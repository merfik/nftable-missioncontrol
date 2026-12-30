# Automated Installation

Installation with the scripts in `deploy/` on a freshly installed
**Debian 13 (trixie)** system. If you prefer doing every step yourself, see
[MANUAL-INSTALL.md](MANUAL-INSTALL.md).

## Host roles

| Role | Command | What is installed |
|------|---------|-------------------|
| **main** (control panel) | `install.sh --role main` | `nftmc-api`, MariaDB schema, nginx vhost, web UI, systemd unit, sudoers |
| **node** (managed server) | `install.sh --role node` | `nftmc-api`, MariaDB schema, nginx API-only vhost, systemd unit, sudoers (no web UI) |

Both roles run the same API and own their local nftables state. The `main`
host additionally serves the browser UI and can manage nodes. Nodes are
reachable from the main panel over HTTPS with a client certificate; there is no
agent and no inbound connection from a node to the panel. See
[Add a node](#add-a-node) below.

## Requirements

- Debian 13 minimal install, root access (or `sudo`).
- Internet access to the Debian mirrors (the installer runs `apt-get`).
- The source tree (or release tarball) on the target machine.

## Quick start

```bash
tar -xzf nftable-missioncontrol-2.0.1.tar.gz
cd nftable-missioncontrol-2.0.1

# Control panel
sudo ./deploy/install.sh --role main --yes

# ...or a managed node
sudo ./deploy/install.sh --role node --yes
```

Then:

```bash
sudo ./deploy/updatepasswd.sh          # rotate the admin password
sudo ./deploy/verify.sh                # health checks
```

Open `http://<host>/` and log in as `admin` with the password you just set.

## Add a node

Nodes are enrolled with `deploy/cluster.sh` (installed as
`/opt/nftmc/bin/cluster.sh`). The flow is certificate-based:

```bash
# 1. On the node: create the client CA, TLS certificate and HTTPS vhost.
sudo ./deploy/cluster.sh node init node1.example.com
#    Note the SHA-256 server pin printed at the end.

# 2. On the main panel: register the node and generate its CSR.
sudo ./deploy/cluster.sh main add node1 https://node1.example.com "<pin>"
#    -> CSR at /etc/nftmc/cluster/<id>.csr

# 3. Copy the CSR to the node and sign it.
sudo ./deploy/cluster.sh node accept /path/to/<id>.csr node1
#    -> signed certificate under /etc/nftmc/cluster/incoming/node1.crt

# 4. Copy the certificate back to the main panel and install it.
sudo ./deploy/cluster.sh main install-cert <id> /path/to/node1.crt

# 5. Check status (health is refreshed in the background).
sudo ./deploy/cluster.sh main status
```

The server selector in the panel then lists the node. Selecting it makes the
Firewall, Network, Services, Logs, Diagnostics, Users, Audit and Terminal views
operate on that node through the main panel.

Notes:

- The node's HTTPS certificate is self-signed by default. Either keep the
  PIN (recommended on private networks) or replace it with a certificate from a
  public/private CA and set the pin to empty.
- `node init` enables `mtls_enabled` and writes an nginx vhost that accepts
  client certificates. Port 80 only serves ACME challenges and redirects to
  HTTPS, so the API is never reachable in cleartext.
- Re-run `main status` to see certificate expiry. To remove a node:
  `cluster.sh main remove <id>`; revoke the node-side identity with
  `mtls.sh revoke <fingerprint>` (the certificate label is `cluster-<name>`).

## install.sh options

```
--role main|node   control panel (default) or managed node
--yes, -y          non-interactive
--no-nginx         do not install/configure nginx
--tls DOMAIN       request a Let's Encrypt certificate for DOMAIN
```

Environment variables:

| Variable | Effect |
|----------|--------|
| `ADMIN_PASSWORD` | Set the admin password during install (avoids the default) |

Example unattended install with a password and TLS:

```bash
ADMIN_PASSWORD='change-me-please' sudo -E ./deploy/install.sh \
    --role main --yes --tls panel.example.com
```

## What the installer does

1. Installs packages: `nftables`, `mariadb-server`, `nginx` (unless
   `--no-nginx`), `build-essential`, `cmake`, `pkg-config`, `libmariadb-dev`,
   `libssl-dev`, `libnetfilter-queue-dev`, `libmnl-dev`, `curl`, `openssl`.
2. Creates the unprivileged `nftmc` system user (member of `www-data`) and,
   when a full DPI build is available, the `nftmc-dpi` daemon user.
3. Creates `/opt/nftmc/bin`, `/var/log/nftmc`, `/var/lib/nftmc`,
   `/etc/nftmc`, `/etc/nftmc/cluster` (client keys, `0700`) and, on the main
   host, `/var/www/html/nftmc`.
4. Creates the `nftmc` database and the `nftmc@localhost` MariaDB account with
   `unix_socket` authentication (no passwords on disk), takes a pre-upgrade
   backup on existing databases, then applies `deploy/schema.sql` and the
   version-gated migrations (through schema v16).
5. Builds `nftmc-api` (CMake, Release) and enables `-DENABLE_DPI=ON` when the
   DPI dev libraries are present; installs `/opt/nftmc/bin/nftmc-api` and the
   NFQUEUE-capable `nftmc-dpi` daemon (previous binaries are kept as `.bak`).
6. Installs `/etc/nftmc/api.conf`, `/etc/nftmc-dpi/dpi.conf`, `tmpfiles.d`,
   narrowed `sudoers` rules, the `cluster.sh` helper and the `systemd` units,
   then starts `nftmc-api` (and `nftmc-dpi` when installed).
7. Configures nginx (full vhost on main, API-only on node) and deploys the web
   frontend on main.
8. Installs log rotation for `/var/log/nftmc` and a daily backup timer
   (`nftmc-backup.timer`) that saves the database, the live nftables ruleset
   and the deployment config to `/var/lib/nftmc/backups` (7 kept by default).

The script is **idempotent**: re-running it upgrades the binary and re-applies
configuration without losing the database.

## First login and password

`schema.sql` ships **no default credential**. On a fresh install, `install.sh`
creates the `admin` account with `ADMIN_PASSWORD` if provided, otherwise with
a strong random password printed once at the end of installation. On upgrades
the existing admin password hash is kept unless `ADMIN_PASSWORD` is set (use
it to rotate the password and clear active sessions). Rotate any time with:

```bash
sudo ./deploy/updatepasswd.sh
# or non-interactive:
sudo ./deploy/updatepasswd.sh --user admin --generate
```

`updatepasswd.sh` hashes the password (PBKDF2-HMAC-SHA256, 100k iterations),
updates `users.password_hash` and deletes that user's sessions so every
browser has to log in again.

## Optional DPI daemon

The installer builds and enables `nftmc-dpi` when `libnetfilter-queue-dev` and
`libmnl-dev` are available (they are installed by step 1). A userspace-only
build without NFQUEUE is never installed, so the API's DPI feature gate stays
fail-closed. Verify the daemon with:

```bash
/opt/nftmc/bin/nftmc-dpi --version   # -> nftmc-dpi 2.0.1 (nfqueue)
systemctl status nftmc-dpi
```

See [NFTMC-DPI.md](NFTMC-DPI.md) for policy configuration, NFQUEUE steering and
quarantine setup.

## Verification

```bash
sudo ./deploy/verify.sh
# also test a real login:
sudo ADMIN_PASSWORD='...' ./deploy/verify.sh
```

`verify.sh` is read-only and checks the service, socket ownership/permissions,
API health over the Unix socket, DB access, schema columns, admin account,
sudoers, nginx, unauthenticated request rejection, file permissions and TCP
exposure. It exits non-zero if a check fails.

## TLS

```bash
sudo ./deploy/tls.sh panel.example.com
# or at install time:
sudo ./deploy/install.sh --role main --yes --tls panel.example.com
```

Requires a DNS name pointing at the host and port 80 reachable from the
internet (or use the `standalone` fallback).

## Optional: client-certificate (mTLS) login

Password login stays the default. mTLS can be enabled on top of it (requires
HTTPS). Full details: [MTLS.md](MTLS.md).

```bash
sudo ./deploy/mtls.sh enable          # create client CA, enable nginx verification
sudo ./deploy/mtls.sh issue admin laptop
sudo ./deploy/mtls.sh list
sudo ./deploy/mtls.sh revoke <id|fingerprint>
sudo ./deploy/mtls.sh disable
```

`issue` creates a `.p12` you import into the browser/OS certificate store;
the panel then accepts the certificate in addition to (or instead of) a
password. The API flag is `mtls_enabled` in `/etc/nftmc/api.conf`.

## Upgrading

```bash
git pull            # or extract the new tarball (v2.0.1)
sudo ./deploy/install.sh --role main --yes
sudo ./deploy/verify.sh
```

Upgrades take a pre-upgrade database backup, apply pending schema migrations
(through v16 in 2.0.x), preserve the existing admin password, and refresh the
API, DPI daemon (when built with NFQUEUE), deploy assets and web UI. See
[UPGRADE.md](UPGRADE.md) for rollback details.

## Uninstalling

```bash
sudo ./deploy/uninstall.sh          # keeps DB, user and /var/lib/nftmc
sudo ./deploy/uninstall.sh --purge  # removes everything
```

## Troubleshooting

| Symptom | Check |
|---------|-------|
| `nftmc-api` will not start | `journalctl -u nftmc-api -n 50` |
| 502 from nginx | `ls -la /run/nftmc/`, `sudo ./deploy/verify.sh` |
| Login fails | `SELECT username FROM users;` in `nftmc`, then `updatepasswd.sh` |
| `nft` permission denied | `sudo -u nftmc sudo -n /usr/sbin/nft -c -f /dev/null` |
| MariaDB socket missing | `systemctl status mariadb` |
| Apply returns validation error | `GET /api/v1/firewall/rules/<id>/render`, fix the rule |
