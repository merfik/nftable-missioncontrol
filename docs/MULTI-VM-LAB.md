# Multi-VM Lab & Integration Testing Guide

This guide describes a disposable multi-VM lab for validating cluster/mTLS
and remote-terminal changes: one control panel (`main`) plus two managed
nodes. The same layout works on Proxmox, QEMU/libvirt, or any hypervisor that
gives the VMs L2 connectivity.

The maintained lab harness (libvirt profiles, BMC/OOB emulation,
provisioning, smoke checks, fault injection) lives in its own repository:
[dc3lab-mc](https://github.com/merfik/dc3lab-mc).
For the panel-against-live-nodes integration (mTLS enrolment, proxies,
regression history) see `docs/integration/nftmc.md` in that repo.

The `v0.5.1` reference run used three Debian 13 VMs: an existing main panel
(`devil-lab`) and two managed nodes. As a lab shortcut, the same project
directory was copied to the hosts so build inputs, errors and logs could be
compared across machines:

| Host | Role | Address |
|------|------|---------|
| `nftmc-main` | control panel, MariaDB, nginx, web UI | (reference: `devil-lab`) |
| `labtest01` | managed node | `192.168.122.159` |
| `labtest02` | managed node | `192.168.122.161` |

## Recommended Lab Topology (Proxmox / QEMU)

| VM | Role | Example address | Suggested size |
|----|------|-----------------|----------------|
| `nftmc-main` | control panel + web UI | `192.168.122.10` | 2 vCPU, 2 GB RAM, 10 GB disk |
| `labtest01` | managed node | `192.168.122.159` | 2 vCPU, 1–2 GB RAM, 8 GB disk |
| `labtest02` | managed node | `192.168.122.161` | 2 vCPU, 1–2 GB RAM, 8 GB disk |

Requirements:

- Debian 13 (trixie) minimal install. Root SSH disabled; one admin account
  (for example `mike`) with `sudo`.
- All VMs on the same isolated bridge (`vmbr0` on Proxmox, `virbr0` on
  libvirt/QEMU) so `main` can reach each node on TCP 443.
- Static addresses or DHCP reservations. Add the names to `/etc/hosts` on each
  VM, for example:

  ```text
  192.168.122.10  nftmc-main
  192.168.122.159 labtest01
  192.168.122.161 labtest02
  ```

- Snapshot the clean image before bootstrapping and roll back instead of
  repairing a broken VM.

Ports used:

| Port | Where | Purpose |
|------|-------|---------|
| 22/tcp | all VMs | provisioning / admin SSH |
| 80/tcp | main | web UI (and ACME redirect if TLS is enabled) |
| 443/tcp | nodes | nginx mTLS API endpoint used by the main panel |
| — | all VMs | `nftmc-api` has no TCP listener; it uses a Unix socket only |

Proxmox example (adjust VM IDs, bridge and template):

```bash
# On the Proxmox host, from a Debian 13 template (VMID 9000)
qm clone 9000 101 --name nftmc-main
qm clone 9000 102 --name labtest01
qm clone 9000 103 --name labtest02
qm set 101 --ipconfig0 ip=192.168.122.10/24,gw=192.168.122.1
qm set 102 --ipconfig0 ip=192.168.122.159/24,gw=192.168.122.1
qm set 103 --ipconfig0 ip=192.168.122.161/24,gw=192.168.122.1
qm start 101 102 103
```

QEMU/libvirt users can create the same three VMs with `virt-install` on a
host-only bridge, for example:

```bash
virt-install --name labtest01 --memory 2048 --vcpus 2 \
  --disk path=/var/lib/libvirt/images/labtest01.qcow2,size=10 \
  --network bridge=virbr0 \
  --cdrom /var/lib/libvirt/images/debian-13-netinst.iso
```

Repeat for `labtest02` and `nftmc-main`, assigning the addresses above.

## Bootstrapping Local Lab VMs (`provision-dev-vms.sh`)

These helpers are local-only lab scripts. They are intentionally gitignored
and are not included in release artifacts; keep a copy in `deploy/` of your lab
checkout.

Run from a control machine that can SSH to the VMs as an admin user:

```bash
# Creates ~/.ssh/nftmc_dev_rsa if missing, then provisions each VM.
# --admin-user is the existing SSH account; sudo may prompt for its password.
./deploy/provision-dev-vms.sh \
    --admin-user mike \
    --nopasswd-sudo \
    192.168.122.159 192.168.122.161
```

What it does:

1. Generates or reuses an RSA 4096 key pair at `~/.ssh/nftmc_dev_rsa`.
2. Copies `deploy/vm-bootstrap-dev-user.sh` and the public key to each VM.
3. Runs the bootstrap as root (directly if the admin user is `root`, otherwise
   through `sudo`).
4. Creates the local `dev` user, installs `openssh-server`/`sudo`, installs
   `authorized_keys` with `0700`/`0600` permissions, and optionally enables
   passwordless sudo.
5. Verifies key-only login with `BatchMode=yes`.

Options:

| Option | Meaning |
|--------|---------|
| `--user NAME` | Local user to create (default `dev`) |
| `--admin-user NAME` | Existing SSH admin user (default `root`) |
| `--port PORT` | SSH port (default `22`) |
| `--key PATH` | Private key path (default `~/.ssh/nftmc_dev_rsa`) |
| `--nopasswd-sudo` | Passwordless sudo for the new user |

Verify from the control machine:

```bash
ssh -i ~/.ssh/nftmc_dev_rsa dev@192.168.122.159 'sudo -n id'
# uid=0(root) gid=0(root) groups=0(root)
```

### Running the bootstrap directly on a VM

`vm-bootstrap-dev-user.sh` is the VM-side half and can be used on its own:

```bash
# As root on the VM
sudo ./deploy/vm-bootstrap-dev-user.sh --nopasswd-sudo \
    --pubkey-file /tmp/nftmc_dev_rsa.pub

# Or pipe the key in
cat ~/.ssh/nftmc_dev_rsa.pub | sudo ./deploy/vm-bootstrap-dev-user.sh \
    --nopasswd-sudo --pubkey-stdin
```

Options: `--user NAME`, `--pubkey KEY`, `--pubkey-file PATH`,
`--pubkey-stdin`, `--nopasswd-sudo`.

> **Security Note:** Only use `--nopasswd-sudo` on isolated local lab VMs —
> never on production hosts. Keep the lab private key off production systems,
> and remove the `dev` user or key when the lab is torn down.

## Deploying & Enrolling a `main` + `node` Pair

Assumptions: the repository is available on `nftmc-main`, the VMs are
reachable, and `nftmc-main` can reach each node on TCP 443.

### Build Release Artifacts on `main`

```bash
cd ~/nftable-missioncontrol

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure

# Source/deploy tarball
./deploy/make-tarball.sh 0.5.1

# Optional native package (local builder, gitignored)
./deploy/make-deb.sh 0.5.1 1

ls -lh dist/nftable-missioncontrol-0.5.1.tar.gz
```

Artifacts land in `dist/`. The tarball is the simplest way to install both
roles in a lab.

### Install Control Panel on `nftmc-main`

```bash
# Copy the tarball to the main VM (or build directly there)
scp dist/nftable-missioncontrol-0.5.1.tar.gz dev@192.168.122.10:/tmp/

ssh dev@192.168.122.10
tar -xzf /tmp/nftable-missioncontrol-0.5.1.tar.gz -C /tmp
cd /tmp/nftable-missioncontrol-0.5.1

sudo ./deploy/install.sh --role main --yes
sudo ./deploy/updatepasswd.sh      # rotate the admin password
sudo ./deploy/verify.sh
```

`--role main` installs the API, MariaDB database, nginx vhost and web UI. Use
`--tls DOMAIN` if the main panel should obtain a Let's Encrypt certificate.

### Install Managed Nodes (`labtest01`, `labtest02`)

```bash
for h in 192.168.122.159 192.168.122.161; do
  scp -i ~/.ssh/nftmc_dev_rsa \
      dist/nftable-missioncontrol-0.5.1.tar.gz dev@$h:/tmp/

  ssh -i ~/.ssh/nftmc_dev_rsa dev@$h "
      tar -xzf /tmp/nftable-missioncontrol-0.5.1.tar.gz -C /tmp &&
      cd /tmp/nftable-missioncontrol-0.5.1 &&
      sudo ./deploy/install.sh --role node --yes
  "
done
```

`--role node` installs the API, MariaDB, and the node nginx vhost (no web UI).
Check each node:

```bash
ssh -i ~/.ssh/nftmc_dev_rsa dev@192.168.122.159 \
    'systemctl is-active nftmc-api mariadb nginx; sudo /opt/nftmc/bin/nftmc-api --version'
# active / active / active / nftmc-api 0.5.1
```

`/opt/nftmc/bin/nftmc-api` is mode `0750 nftmc:nftmc`, so `--version` needs
`sudo` when run as `dev`.

### Enroll Each Node via mTLS (`cluster.sh`)

On **each node**, create its TLS identity and note the printed SHA-256 pin:

```bash
cd /tmp/nftable-missioncontrol-0.5.1
sudo ./deploy/cluster.sh node init 192.168.122.159   # on labtest01
sudo ./deploy/cluster.sh node init 192.168.122.161   # on labtest02
```

On **main**, register each node with its URL and pin. This also creates a CSR:

```bash
cd /tmp/nftable-missioncontrol-0.5.1     # or the repo checkout
sudo ./deploy/cluster.sh main add labtest01 https://192.168.122.159 "<labtest01 pin>"
sudo ./deploy/cluster.sh main add labtest02 https://192.168.122.161 "<labtest02 pin>"
```

Each command prints the server ID and the CSR path
(`/etc/nftmc/cluster/<id>.csr`).

Copy each CSR to its node and sign it there:

```bash
# On main: CSR is root-only, so scp via sudo
sudo scp -i /home/mike/.ssh/nftmc_dev_rsa \
    /etc/nftmc/cluster/<id>.csr dev@192.168.122.159:/tmp/main-<id>.csr

# On the node
ssh -i ~/.ssh/nftmc_dev_rsa dev@192.168.122.159 \
    'sudo /tmp/nftable-missioncontrol-0.5.1/deploy/cluster.sh \
        node accept /tmp/main-<id>.csr labtest01'
```

The node writes the signed certificate to
`/etc/nftmc/cluster/incoming/labtest01.crt`. That directory is `0700 nftmc`, so
copy the content with `sudo cat` rather than `scp`:

```bash
ssh -i ~/.ssh/nftmc_dev_rsa dev@192.168.122.159 \
    'sudo cat /etc/nftmc/cluster/incoming/labtest01.crt' > /tmp/labtest01.crt

sudo ./deploy/cluster.sh main install-cert <id> /tmp/labtest01.crt
```

Repeat for `labtest02`, then check:

```bash
sudo ./deploy/cluster.sh main status
```

Nodes start as `secondary`; use the UI (Cluster → Promote) or
`POST /api/v1/cluster/servers/{id}/promote` to make one `primary`. `main status`
may show `offline` until the background health check runs; the API `test`
endpoint below triggers it immediately.

## Integration & Smoke-Test Checklist (`v0.5.1` Baseline)

Log in as admin and export a token:

```bash
read -r -s -p 'admin password: ' ADMIN_PASS; echo
TOKEN=$(curl -s -X POST http://127.0.0.1/api/v1/auth/login \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
```

| # | Check | Command | Expected |
|---|-------|---------|----------|
| 1 | Versions match | `sudo /opt/nftmc/bin/nftmc-api --version` on main and nodes | `nftmc-api 0.5.1` everywhere |
| 2 | Host verification | `sudo ./deploy/verify.sh` on main | all checks pass |
| 3 | Nginx syntax | `sudo nginx -t` | syntax OK |
| 4 | Registry/health | `sudo ./deploy/cluster.sh main status` | both nodes `online` |
| 5 | API health test | see below | `success: true`, `status: online` |
| 6 | Proxy allow | `GET /api/v1/cluster/servers/<id>/proxy/network/interfaces` | HTTP 200 with node data |
| 7 | Proxy deny | `GET .../proxy/auth/login`, `GET .../proxy/cluster/servers` | HTTP 403 `Path not allowed` |
| 8 | RBAC viewer | viewer `GET .../proxy/firewall/tables` / `POST` | 200 / 403 |
| 9 | RBAC operator | operator `GET .../proxy/users`, `GET .../terminal` | 403 / 403 |
| 10 | Remote terminal | open the node terminal in the UI | node shell, correct hostname, clean close |
| 11 | Terminal audit | SQL query below | row with node `server_id`, non-zero bytes |
| 12 | Shutdown drain | restart API with a terminal open | fast restart, no zombies |

API health test:

```bash
for id in 1 2; do
  curl -s -X POST -H "Authorization: Bearer $TOKEN" \
      http://127.0.0.1/api/v1/cluster/servers/$id/test
  echo
done
# {"success":true,"status":"online","http_status":200,"latency_ms":12,"error":""}
```

RBAC test users (lab only; remove afterwards):

```bash
VH=$(printf '%s' 'viewerpass' | sudo /opt/nftmc/bin/nftmc-api --hash-password-stdin)
OH=$(printf '%s' 'operatorpass' | sudo /opt/nftmc/bin/nftmc-api --hash-password-stdin)
sudo mariadb nftmc -e "
  INSERT INTO users (tenant_id,username,password_hash,role)
    VALUES (1,'viewer','$VH','viewer');
  INSERT INTO users (tenant_id,username,password_hash,role)
    VALUES (1,'operator','$OH','operator');"
```

Log in as each user to get a token, then replace `<id>` with a node ID:

```bash
# viewer: allowed read, denied mutation
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $VIEWER_TOKEN" \
    http://127.0.0.1/api/v1/cluster/servers/<id>/proxy/firewall/tables       # 200
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "Authorization: Bearer $VIEWER_TOKEN" \
    -H 'Content-Type: application/json' -d '{}' \
    http://127.0.0.1/api/v1/cluster/servers/<id>/proxy/firewall/tables       # 403

# operator: admin-only endpoints denied
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $OPERATOR_TOKEN" \
    http://127.0.0.1/api/v1/cluster/servers/<id>/proxy/users                # 403
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $OPERATOR_TOKEN" \
    "http://127.0.0.1/api/v1/cluster/servers/<id>/terminal?cols=80&rows=24"  # 403
```

Remote terminal: open the node terminal from the Cluster page in the web UI,
or use the WebSocket URL `/api/v1/cluster/servers/<id>/terminal?cols=80&rows=24`
with `Sec-WebSocket-Protocol: bearer.<token>`. Then inspect the audit row:

```bash
sudo mariadb nftmc -e "
  SELECT id,server_id,username,client_ip,status,close_reason,bytes_in,bytes_out
  FROM terminal_sessions ORDER BY id DESC LIMIT 5;"
```

Graceful shutdown drain: keep a local or remote terminal open, then:

```bash
time sudo systemctl restart nftmc-api
systemctl is-active nftmc-api
ps -eo pid,ppid,user,stat,cmd | awk '$4 ~ /Z/'
```

The restart should complete in about a second (the drain is bounded), the
service should be active afterwards, and there should be no zombie `bash`
processes.

Nginx attribution/WebSocket checks:

```bash
sudo nginx -t
grep -nE 'X-Nftmc-Actor|X-Nftmc-Server|proxy_buffering|chunked_transfer_encoding|Sec-WebSocket-Protocol' \
    /etc/nginx/sites-available/nftmc
```

`/api/` and terminal locations should clear `X-Nftmc-Actor`/`X-Nftmc-Server`;
`/api/` should set `proxy_buffering on` and `chunked_transfer_encoding off`;
terminal locations should forward `Sec-WebSocket-Protocol`.

### Common pitfalls

- **`scp: stat local "22"`** — `scp` uses `-P` for the port, `ssh` uses `-p`.
- **Remote terminal returns 401** — nginx must forward
  `Sec-WebSocket-Protocol`, and the API must accept the `bearer.<token>`
  subprotocol on `/api/v1/cluster/servers/{id}/terminal`.
- **Remote terminal closes immediately** — check `journalctl -u nftmc-api` on
  the node. Both sides must run `0.5.1` or newer (older nodes could crash in
  the terminal session audit insert).
- **Cluster `test` returns `Not found`** — `0.5.1` fixes numeric DB values
  being parsed as strings (`json_get_number()`); make sure the main binary is
  current.
- **`scp` cannot read the signed certificate** — `/etc/nftmc/cluster/incoming`
  is `0700 nftmc`; use `ssh ... 'sudo cat ...' > file`.
- **Node stays offline** — verify endpoint URL, certificate pin, TCP 443,
  certificate expiry and clock skew between VMs.

### Reference run (`v0.5.1`, 2026-12-07)

Measured on Debian 13 with `nftmc-api 0.5.1` on main, `labtest01` and
`labtest02`:

- `deploy/verify.sh` on main: **26 passed / 0 warnings / 0 failed** (with two
  servers registered; a fresh main without servers reports 25).
- Cluster API `test`: both nodes `online`, latency 7–12 ms.
- Proxy allow/deny: `network/interfaces` 200; `auth/login` and
  `cluster/servers` 403.
- RBAC: viewer `GET` 200 / `POST` 403 on firewall tables; operator
  `proxy/users` 403 and `terminal` 403.
- Remote terminal: handshake `101`, PTY on `labtest01` (`hostname` printed
  `labtest01`), audit row `server_id=2`, `bytes_in=130`, `bytes_out=153`,
  close reason `client closed`.
- Drain: `systemctl restart nftmc-api` with an active terminal completed in
  **0.23 s**, no leftover `bash`, no zombies.

## Post-Test Cleanup

```bash
# On main: remove registered nodes (also removes local key material)
sudo ./deploy/cluster.sh main remove <id>

# Drop lab-only RBAC users
sudo mariadb nftmc -e "DELETE FROM users WHERE username IN ('viewer','operator')"

# Rotate the admin password if it was shared during testing
sudo ./deploy/updatepasswd.sh

# Remove copied CSRs/certificates from /tmp on main and nodes
rm -f /tmp/*.csr /tmp/*.crt /tmp/labtest0*.crt
```

On the nodes:

```bash
# Optional: remove the installed service and configuration.
# Review uninstall.sh first; it removes files created by install.sh.
sudo ./deploy/uninstall.sh

# Or, if keeping the VMs, remove the lab account and key.
sudo deluser --remove-home dev
```

Finally, stop or roll back the VMs:

```bash
# Proxmox
qm stop 101 102 103
qm rollback 102 clean-debian13

# QEMU/libvirt
virsh destroy labtest01
virsh snapshot-revert labtest01 clean-debian13
```

Keep the `audit_log` / `terminal_sessions` rows unless you are discarding the
whole lab database; they are audit data, not temporary files.
