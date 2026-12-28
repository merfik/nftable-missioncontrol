# Control-Plane High Availability & Database Replication

This document describes the standby control-plane setup for
nftable-missioncontrol: MariaDB asynchronous replication with GTID, a warm
standby panel, and a **manual, fenced** promotion procedure. There is no
automatic failover and no agent on the nodes.

## Topology

```
        clients
          │  DNS/VIP (optional keepalived)
          ▼
┌─────────────────────┐        SSH tunnel (127.0.0.1:3307)        ┌─────────────────────┐
│ primary control     │◄────────────────────────────────────────│ standby control     │
│ plane (nginx + API) │        outbound from standby             │ plane (nginx + API) │
│ MariaDB primary     │  ── GTID / ROW binlog ──────────────────►  │ MariaDB replica     │
│ 127.0.0.1:3306      │                                          │ 127.0.0.1:3306      │
└─────────────────────┘                                          └─────────────────────┘
          │ mTLS
          ▼
   managed nodes (each with its own MariaDB)
```

Design rules:

- MariaDB stays Unix-socket-only on both control-plane hosts. A loopback
  `socat` bridge (`nftmc-replication-bridge.service`, `127.0.0.1:3307`) on the
  primary forwards to the MariaDB socket, and the standby reaches it through
  an **SSH tunnel** bound to `127.0.0.1:3307`. No database port is exposed on
  the network.
- Only the main panel's database is replicated. Each managed node keeps its
  own database.
- The standby runs the same package as the main panel, but its nginx vhost and
  `nftmc-api` are disabled until promotion.

## Requirements

- Two Debian 13 hosts with nftable-missioncontrol installed (`--role main` on
  both; the standby is then put in standby mode).
- SSH key authentication from the standby to the primary's admin account
  (for the tunnel and the initial dump), with sudo rights on the primary.
- The primary's panel health URL reachable from the standby for fencing, for
  example `http://192.168.122.10/api/v1/health/deep` (the deep probe also
  checks MariaDB; the plain `/health` endpoint is liveness only).
- `socat` on the primary (used for the loopback bridge).
- Time synchronization (chrony/systemd-timesyncd) on both hosts.
- Snapshots of both VMs before starting.

## 1. Prepare the standby

Install the panel on the standby as a normal main host, then put it in
standby mode (stops/disables `nftmc-api` and removes the nginx vhost link):

```bash
sudo ./deploy/install.sh --role main --yes
sudo ./deploy/replication.sh standby
```

The standby keeps its own MariaDB running; the panel services stay off.

## 2. Enable replication on the primary

On the primary:

```bash
sudo ./deploy/replication.sh init-primary \
    --primary-url http://192.168.122.10/api/v1/health --yes
sudo ./deploy/replication.sh status
```

This enables `log_bin`, `ROW` binlog format and GTID strict mode, creates a
`repl` user with a random password, and writes `/etc/nftmc/replication.cnf`
(0600). It also installs the loopback bridge
(`nftmc-replication-bridge.service`) when `socat` is available. MariaDB is
restarted once.

## 3. Open the SSH tunnel on the standby

Copy the replication settings to the standby and install the tunnel service:

```bash
# On primary
sudo scp /etc/nftmc/replication.cnf dev@192.168.122.11:/tmp/

# On standby
sudo install -m 0600 -o root -g root /tmp/replication.cnf /etc/nftmc/replication.cnf
sudo ./deploy/replication.sh tunnel dev@192.168.122.10 \
    --port 3307 --remote-port 3307 \
    --ssh-key /home/mike/.ssh/nftmc_dev_rsa --user mike
ss -ltn | grep 3307          # 127.0.0.1:3307
```

The tunnel unit (`nftmc-replication-tunnel.service`) runs `ssh -N -L
127.0.0.1:3307:127.0.0.1:3307` and restarts automatically. `--user` selects the
account the unit runs as (default `root`); use it when the SSH key belongs to a
non-root user.

## 4. Join the standby as a replica

On the standby:

```bash
sudo ./deploy/replication.sh join-replica \
    --primary-ssh dev@192.168.122.10 \
    --primary-url http://192.168.122.10/api/v1/health \
    --ssh-key /home/mike/.ssh/replication \
    --yes
sudo ./deploy/replication.sh status
```

This restarts MariaDB in replica mode (`read_only=1`, relay log, own
`server-id`), dumps `nftmc` from the primary over SSH (with GTID position),
imports it, and starts `CHANGE MASTER ... MASTER_USE_GTID=current_pos`.

Verify:

```bash
sudo ./deploy/replication.sh status
# Replica IO/SQL: Yes / Yes, Seconds behind: 0 (or small)

curl -s http://127.0.0.1/api/v1/health    # only after promotion
```

The API also exposes `GET /api/v1/replication/status` and the Cluster page
shows a "Control-plane replication" card with role, GTID positions, replica
thread state and lag.

## 5. Keep the standby's files in sync

Before promotion, mirror the control-plane files from the primary:

```bash
# On primary
sudo ./deploy/sync-control-plane.sh --ssh-key /home/mike/.ssh/nftmc_dev_rsa dev@192.168.122.11
```

It rsyncs `/etc/nftmc` (except `replication.cnf`), the web root, the nginx
vhost and the systemd unit, then verifies a SHA-256 manifest on the standby.
Use `--dry-run` to preview.

## 6. Optional VIP (keepalived)

`deploy/vip.sh` manages a floating VIP between the two control-plane hosts.
It is **strictly paired with manual promotion**: keepalived only lets a host
hold the VIP while its `nftmc-api` is active, and it never promotes a host.

```bash
# On the primary (configures this host and the standby over SSH)
sudo ./deploy/vip.sh init 192.168.122.240 \
    --peer mike@192.168.122.254 --ssh-key /home/mike/.ssh/nftmc_dev_rsa
sudo ./deploy/vip.sh status
```

- VRRP runs in unicast mode between the two hosts (no multicast dependency).
- Both hosts use `state BACKUP` + `nopreempt`; the active panel host has the
  higher priority.
- A `chk_panel` script fails when `nftmc-api` is inactive, so a standby that
  has not been promoted cannot take the VIP. If the primary dies, the VIP is
  released rather than silently failing over.
- Automatic promotion stays disabled until hardware/hypervisor fencing
  (STONITH) is integrated. The notify hook only logs a reminder.
- Remove with `sudo ./deploy/vip.sh remove`.

## 7. Fencing (STONITH)

Promotion must not happen while the old primary can still write. `fence.sh`
powers it off and verifies the result:

- `command` - any script, with `%ACTION%` replaced by `status|off|on`;
- `redfish` - BMC `ComputerSystem.Reset` (ForceOff/On);
- `ipmi` - `ipmitool` (lanplus) against a BMC.

Configure `/etc/nftmc/fence.cnf` (0600, root):

```bash
FENCE_METHOD=ipmi
FENCE_TIMEOUT=60
FENCE_IPMI_HOST=192.168.1.50
FENCE_IPMI_USER=admin
FENCE_IPMI_PASSWORD=...
FENCE_IPMI_INTERFACE=lanplus
# optional identity guard, checked before any power action
FENCE_IDENTITY_COMMAND="..."
FENCE_IDENTITY_EXPECTED="node1-bmc"
```

`replication.sh promote` runs `fence.sh off` and `verify-off` when that file
exists, and refuses to continue if fencing fails. `--force` skips fencing for a
confirmed-dead host.

Hardening rules:

- Automatic fencing (the auto-failover watchdog) **requires**
  `FENCE_IDENTITY_COMMAND`/`FENCE_IDENTITY_EXPECTED`, so a stale or copied
  `fence.cnf` cannot silently fence the wrong machine. It also refuses when the
  fence identity or `PRIMARY_URL` points at the local host.
- After a successful fence, promotion re-checks that the old primary's health
  URL is unreachable before continuing.
- `fence.sh`, `replication.sh promote/demote` and the watchdog share the
  `/run/nftmc-ha.lock` flock, so two HA operations cannot interleave on one host.
- Promotion rewrites `read_only = 0` in `99-nftmc-replication.cnf` (and demote
  restores `1`), so a promoted primary stays writable after a reboot.
- Before `STOP SLAVE`, promotion waits for the relay log to be applied, keeping
  the data loss bounded to what the primary never shipped.

Residual risks to keep in mind:

- Fencing is followed by a keep-off hold: `fence.sh hold` sets the BMC power
  restore policy where supported and records `/var/lib/nftmc/fence.hold`. The
  watchdog re-fences on every run while the hold is active. Clear it with
  `auto-failover.sh clear-fence` only when rejoining the old primary.
- Replication is asynchronous; some transactions may be lost (RPO).
- One standby is supported. `flock` is host-local, so two standbys must not
  run the watchdog at the same time.

```bash
sudo ./deploy/fence.sh check
sudo ./deploy/fence.sh status
sudo ./deploy/fence.sh off        # powers off and verifies
sudo ./deploy/fence.sh verify-off
sudo ./deploy/fence.sh on
```

### Emulated BMC for testing

The QEMU lab can be mirrored into libvirt with
`/opt/qemu/lab/libvirt-lab.sh` (same disks, MACs and bridges). The Debian
`virtualbmc` package then exposes an IPMI endpoint per domain:

```bash
sudo vbmc add lab-vm8 --port 6238 --username admin --password labpass --address 127.0.0.1
sudo vbmc start lab-vm8
sudo ipmitool -I lanplus -H 127.0.0.1 -p 6238 -U admin -P labpass chassis power status
```

`sushy-tools` (Redfish) is not packaged in Debian 13; install it in a venv if the
Redfish path needs emulation.

> **Automatic failover is still disabled.** Fencing is a prerequisite, not the
> orchestration: promotion stays manual until a quorum/lease design and a
> production STONITH integration are in place.

## 8. Promotion runbook (manual, fenced)

1. **Stop the old primary.** Power off the VM or cut its network. Do not
   promote while it can still write.
2. Confirm it is unreachable: `curl -m 3 http://192.168.122.10/api/v1/health`
   must fail.
3. On the standby, promote:

   ```bash
   sudo ./deploy/replication.sh promote
   ```

   `promote` refuses if the primary health URL answers, unless `--force` is
   given. It stops the replica, clears `read_only`, resets the binary logs,
   enables the nginx vhost and starts `nftmc-api`.

4. Move the DNS record or VIP to the standby.
5. Verify: web login, `sudo ./deploy/verify.sh`, Cluster page shows both nodes.
6. When the old primary returns, **do not start it as a panel**:
   `sudo ./deploy/replication.sh demote --yes`, then rejoin it as a replica
   against the new primary with `join-replica`.
7. **Re-enrol the new primary's cluster certificate on every managed node.**
   Node `client_certs` hold per-panel-host fingerprints, so the promoted
   standby's own key is unknown to the nodes: the first data-plane call
   (rollout export/import) fails with `HTTP 401` while cluster health checks
   still report the fleet online (`/api/v1/health` is unauthenticated). For
   each server id on the new primary:

   ```bash
   # 1. key + CSR (the same material `cluster.sh main add` produces)
   sudo openssl genrsa -out /etc/nftmc/cluster/<id>.key 2048
   sudo chmod 0600 /etc/nftmc/cluster/<id>.key
   sudo openssl req -new -key /etc/nftmc/cluster/<id>.key \
       -subj "/CN=cluster-main/OU=<id>/O=nftable-missioncontrol" \
       -out /etc/nftmc/cluster/<id>.csr
   sudo chown nftmc:nftmc /etc/nftmc/cluster/<id>.key /etc/nftmc/cluster/<id>.csr
   # 2. copy the CSR to the node and sign it there (registers the fingerprint
   #    under the node's cluster-main user):
   #      sudo ./deploy/cluster.sh node accept <id>.csr main
   # 3. copy the signed cert back and install it (verifies the cert/key pair):
   sudo ./deploy/cluster.sh main install-cert <id> <signed>.crt
   ```

   Verify per node: `curl --cert /etc/nftmc/cluster/<id>.crt --key
   /etc/nftmc/cluster/<id>.key https://<node>/api/v1/auth/me` →
   `{"username":"cluster-main","role":"admin",…}`.

A full drill was exercised in the lab: fence the primary (stop panel and
MariaDB), promote the standby, verify health and login, demote the standby,
restore the primary, and rejoin the replica. The fencing check correctly
refused promotion while the primary still answered.

## Guarantees and limits

| Property | Value |
|----------|-------|
| Replication | asynchronous MariaDB primary → replica, GTID, ROW |
| Failover | manual, operator-driven |
| RPO | replication lag at failure time (usually seconds; could be minutes under load) |
| RTO | minutes (fence, promote, move VIP/DNS, verify) |
| Split-brain | prevented by fencing the old primary; `--force` is for a confirmed dead host |
| VIP | optional keepalived VIP, held only by a host with an active panel |
| Fencing | command, Redfish or IPMI; power-off is verified before promotion |
| Automatic failover | disabled; promotion is manual (fencing is required when configured) |
| In-memory terminal sessions | lost on failover |
| Panel logins | preserved (sessions live in the database) |
| Node databases | not replicated; each node owns its data |
| Cluster client certs | per control-plane host; promotion does **not** carry node enrolment — re-enrol the new primary on every node (§8 step 7) |

Galera/synchronous replication and automatic failover are deliberately out of
scope for now.

## Monitoring

- `replication_lag` alert events fire when the replica IO/SQL threads are not
  running or lag exceeds 60 seconds (critical above 300).
- `GET /api/v1/replication/status` returns role, `read_only`, GTID positions,
  master/replica rows and lag.
- SSH tunnel health: `systemctl status nftmc-replication-tunnel`.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `No tunnel on 127.0.0.1:3307` | tunnel unit, SSH key auth, `ss -ltn` |
| `Replication credentials missing` | copy `/etc/nftmc/replication.cnf` from primary |
| IO thread not running | tunnel, `repl` user/password, primary `log_bin`, firewall |
| SQL thread not running | `SHOW REPLICA STATUS\G` last error; duplicate/invalid GTID |
| Lag grows | primary load, `Seconds_Behind_Master`, network through SSH |
| Promote refuses | primary still answers; fence it first |
| Promote fails on RESET MASTER | binary logging must be enabled in the standby config |
| Rollout/push to a node fails with HTTP 401 | new primary's cluster cert not enrolled on the node — §8 step 7 (health checks stay green: `/api/v1/health` is unauthenticated) |
