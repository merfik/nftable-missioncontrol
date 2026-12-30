# nftable-missioncontrol

[![CI](https://github.com/merfik/nftable-missioncontrol/actions/workflows/ci.yml/badge.svg)](https://github.com/merfik/nftable-missioncontrol/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Debian](https://img.shields.io/badge/Debian-13_(trixie)-A81D33)](https://www.debian.org/)
[![C](https://img.shields.io/badge/C-17-blue)](https://en.wikipedia.org/wiki/C_(programming_language))
[![Release](https://img.shields.io/badge/release-v2.0.1-green)](https://github.com/merfik/nftable-missioncontrol/releases/tag/v2.0.1)

**Production-grade nftables firewall control plane.** Manage nftables rules and multi-node clusters through a hardened, vanilla-JS web interface, with optional next-generation DPI/NFQUEUE metadata inspection. Built for Debian 13 (Trixie) with security-first architecture.

**Current release: [v2.0.1](https://github.com/merfik/nftable-missioncontrol/releases/tag/v2.0.1)** · [CHANGELOG.md](CHANGELOG.md) · [docs/NFTMC-DPI.md](docs/NFTMC-DPI.md)

---

## Screenshots from the running panel

Captured from a live lab panel managed by [dc3lab-mc](https://github.com/merfik/dc3lab-mc); all screenshots are project-authored from the running UI.

| Rule editor | Cluster servers |
|:---:|:---:|
| ![Add rule visual builder](https://github.com/merfik/nftable-missioncontrol/raw/v2.0.1/docs/images/firewall-editor.png) | ![Cluster servers and replication status](https://github.com/merfik/nftable-missioncontrol/raw/v2.0.1/docs/images/cluster.png) |
| **Web terminal** | **Audit log** |
| ![Web terminal session](https://github.com/merfik/nftable-missioncontrol/raw/v2.0.1/docs/images/terminal.png) | ![Audit log](https://github.com/merfik/nftable-missioncontrol/raw/v2.0.1/docs/images/audit.png) |

| Firewall rules view | |
|:---:|:---|
| ![Firewall rules view](https://github.com/merfik/nftable-missioncontrol/raw/v2.0.1/docs/images/firewall.png) | |

---

## Release artifacts (v2.0.1)

Direct downloads from the [v2.0.1 release](https://github.com/merfik/nftable-missioncontrol/releases/tag/v2.0.1):

| Artifact | Link | SHA-256 |
|:---|:---|:---|
| Source tarball | [nftable-missioncontrol-2.0.1.tar.gz](https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/nftable-missioncontrol-2.0.1.tar.gz) | `a820bce92195cb7ae7a842de06340734fee017589dc1b88e7b9d804dd25b850d` |
| Prebuilt binary tarball (amd64) | [nftable-missioncontrol-2.0.1-linux-amd64.tar.gz](https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/nftable-missioncontrol-2.0.1-linux-amd64.tar.gz) | `c66d698e187db81b091ca5d23185a75c65f95e01cd50d930dd781259682d9075` |
| Debian 13 package (.deb) | [nftable-missioncontrol_2.0.1-1_amd64.deb](https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/nftable-missioncontrol_2.0.1-1_amd64.deb) | `3dae89ee745130a8a512fd733304a45bef4f943863dde2f0330869e9bdf54dd4` |
| Debian source package (.dsc) | [nftable-missioncontrol_2.0.1-1.dsc](https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/nftable-missioncontrol_2.0.1-1.dsc) | `928048314c5aa19684583bf5eaf8f2797c1d882b8cc60bdb5890706dbf0add43` |
| All checksums | [SHA256SUMS](https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/SHA256SUMS) | — |

```bash
# Quick install from the prebuilt binary tarball
tar -xzf nftable-missioncontrol-2.0.1-linux-amd64.tar.gz
cd nftable-missioncontrol-2.0.1-linux-amd64
ADMIN_PASSWORD='...' sudo -E ./deploy/install.sh --role main --yes
```

---

## Social preview

![nftable-missioncontrol social preview](https://raw.githubusercontent.com/merfik/nftable-missioncontrol/main/docs/images/nftmc-social-preview.jpeg)

Share card for announcements (1280×640). Source: [launch/make-social-preview.py](/opt/nft/launch/make-social-preview.py).

---

## Features

### Firewall
- **Web GUI** - Manage nftables tables, chains, and rules through a responsive browser interface
- **Zero TCP Ports** - API and MariaDB communicate exclusively via Unix domain sockets
- **Dry-run Apply** - Validate syntax before applying changes
- **Named Sets & Threat-Intel Feeds** - Timed/interval sets with immutable revisions, provider feeds, allowlists and canary rollout distribution
- **Backup/Restore** - Export/import nftables configuration, named sets and histories

### DPI / NFQUEUE Inspection (v2)
- **AST v2 rules** (`dpi`, `tls_inspect`, `l7_match`, `quarantine`) compile into kernel steering plus a checksummed policy artifact
- **`nftmc-dpi` daemon** dissects TLS ClientHello (SNI, ALPN, JA4), HTTP/1.1 and DNS metadata
- **Quarantine enforcement** via system-owned sets with fail-open (internal + systemd watchdog)
- **Fail-closed feature gate** - live applies of DPI statements are refused unless a registered daemon answers on the control socket

### Cluster & Multi-node
- **Multi-server Cluster** - Manage nodes from one panel over mutual TLS, no agent on the node, outbound-only connections from the main panel
- **Groups & Policy Rollouts** - Group and tag nodes, version firewall policy templates, roll out canary-first with live diff preview, pause, abort and rollback
- **Control-Plane HA** - MariaDB GTID replication over an SSH tunnel with fenced manual promotion; database stays Unix-socket-only
- **Opt-in Failover Watchdog** - promotes a standby only after a verified power fence (BMC identity guard, bounded RPO, shared HA lock); disabled by default

### Access Control & Security
- **Scoped RBAC & Approvals** - Per-node/group role bindings and optional two-person approval for high-impact actions
- **No Default Credential** - Installer generates a random admin password or uses `ADMIN_PASSWORD`
- **Least Privilege** - Runs as unprivileged `nftmc` user; sudo only for `nft` commands
- **Audit Logging** - All changes tracked with actor, action, target, timestamp; SHA-256 hash-chained and exportable with Ed25519 signatures
- **Hashed Sessions & TOTP** - Bearer tokens stored as SHA-256 at rest; optional RFC 6238 MFA with replay protection
- **Scoped Sudo** - Only exact `nft` commands allowed via sudoers

### Operations
- **Web Terminal** - Local and per-node shells with idle timeout, per-user limits and session auditing
- **Operational Alerts** - Node health, certificate expiry, failed applies and configuration drift, delivered to journal, webhook or email channels
- **Fault Isolation** - Bounded request workers and per-node circuit breakers keep one slow or unreachable node from stalling the panel
- **Zero Build Dependencies in Production** - Release `.deb` / prebuilt tarball ship both `nftmc-api` and the NFQUEUE-enabled `nftmc-dpi`

---

## UI/UX

The frontend is a vanilla-JS single-page application (no build step, no npm) served by nginx. Key interaction patterns:

- **Visual rule builder** - compose nftables rules with a guided form instead of hand-writing nft syntax; dry-run validates before any kernel change
- **Cluster dashboard** - real-time node registry, health status, and control-plane replication state at a glance
- **Web terminal** - audited local and per-node shell sessions with idle timeout and per-user limits
- **Audit log browser** - complete, hash-chained audit trail with filter, export and Ed25519 signature verification
- **Rollout canvas** - canary-first policy distribution with live diff preview, pause, abort and one-click rollback
- **Responsive layout** - works on desktop and tablet; dark-mode aware CSS

Navigate from the top-level dashboard to Tables, Chains, Rules, Apply, Cluster, Policies, Approvals, Alerts, Audit Log and Backup/Restore.

---

## Quick Start

### Automated Installation (Recommended)

Full guide: [docs/INSTALL.md](docs/INSTALL.md). Manual step-by-step:
[docs/MANUAL-INSTALL.md](docs/MANUAL-INSTALL.md). DPI daemon guide:
[docs/NFTMC-DPI.md](docs/NFTMC-DPI.md). Multi-VM lab and integration
testing: [docs/MULTI-VM-LAB.md](docs/MULTI-VM-LAB.md) — the lab harness itself
lives in [dc3lab-mc](https://github.com/merfik/dc3lab-mc).

```bash
# 1. Download and extract the release tarball
curl -LO https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/nftable-missioncontrol-2.0.1.tar.gz
tar -xzf nftable-missioncontrol-2.0.1.tar.gz
cd nftable-missioncontrol-2.0.1

# 2. Install the control panel (or: --role node for a managed node).
#    Without ADMIN_PASSWORD a strong random admin password is generated and
#    printed once; with it, that password is used.
ADMIN_PASSWORD='...' sudo -E ./deploy/install.sh --role main --yes

# 3. Rotate the admin password any time
sudo ./deploy/updatepasswd.sh

# 4. Check the installation
sudo ./deploy/verify.sh

# 5. Access the web UI
open http://localhost/
```

The installer will:
- Install required packages (nginx, mariadb-server, nftables, build tools, OpenSSL, DPI headers/libs)
- Create system users `nftmc` (API) and `nftmc-dpi` (inspection daemon, when built)
- Set up MariaDB database with unix_socket authentication, schema and version-gated migrations
- Take a pre-upgrade backup and preserve existing data/admin password on re-runs
- Build `nftmc-api` and the NFQUEUE-enabled `nftmc-dpi` from source
- Configure nginx, systemd, sudoers, and tmpfiles
- Deploy the frontend SPA (main role)
- Start all services

To remove it again: `sudo ./deploy/uninstall.sh` (keep data) or
`sudo ./deploy/uninstall.sh --purge` (remove everything).

### From the Debian .deb package

```bash
curl -LO https://github.com/merfik/nftable-missioncontrol/releases/download/v2.0.1/nftable-missioncontrol_2.0.1-1_amd64.deb
sudo apt install ./nftable-missioncontrol_2.0.1-1_amd64.deb
sudo ADMIN_PASSWORD='...' /usr/share/nftmc/deploy/install.sh --role main --yes
sudo /usr/share/nftmc/deploy/verify.sh
```

---

## Manual Installation

If you prefer to install manually or need customization:

#### Prerequisites

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    nginx mariadb-server nftables \
    build-essential cmake pkg-config libmariadb-dev libssl-dev \
    libnetfilter-queue-dev libmnl-dev openssl
```

#### Create System User

```bash
sudo useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc
sudo usermod -aG www-data nftmc
```

#### Create Directories

```bash
sudo install -d -m 0750 -o nftmc -g nftmc /opt/nftmc/bin
install -d -m 0750 -o nftmc -g adm   /var/log/nftmc
install -d -m 0750 -o root -g www-data /var/www/html/nftmc
```

#### Database Setup

```bash
sudo systemctl enable --now mariadb
for i in {1..30}; do [[ -S /run/mysqld/mysqld.sock ]] && break; sleep 1; done
sudo mariadb -u root <<'EOF'
CREATE DATABASE IF NOT EXISTS nftmc;
CREATE USER IF NOT EXISTS 'nftmc'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON nftmc.* TO 'nftmc'@'localhost';
FLUSH PRIVILEGES;
EOF
```

#### Database Schema

```bash
sudo mariadb -u root nftmc < deploy/schema.sql
```

#### Build & Install Backend

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
sudo install -m 0750 -o nftmc -g nftmc build/services/nftmc-api/nftmc-api /opt/nftmc/bin/nftmc-api
```

#### Install System Components

```bash
sudo install -m 0644 deploy/nftmc-tmpfiles.conf /etc/tmpfiles.d/nftmc.conf
systemd-tmpfiles --create /etc/tmpfiles.d/nftmc.conf
sudo install -m 0440 deploy/nftmc-sudoers /etc/sudoers.d/nftmc
visudo -cf /etc/sudoers.d/nftmc
sudo install -m 0644 deploy/nftmc-api.service /etc/systemd/system/nftmc-api.service
systemctl daemon-reload
systemctl enable --now nftmc-api
sudo install -m 0644 deploy/nginx-nftmc.conf /etc/nginx/sites-available/nftmc
ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
sudo cp -r web/* /var/www/html/nftmc/
chown -R root:www-data /var/www/html/nftmc
find /var/www/html/nftmc -type d -exec chmod 0750 {} \;
find /var/www/html/nftmc -type f -exec chmod 0640 {} \;
systemctl daemon-reload
systemctl enable --now nftmc-api
```

---

## Web Interface

After installation, access the web interface at `http://localhost/`.

### Pages

| Page | What you do there |
|:-----|:------------------|
| **Dashboard** | Overview of tables, chains, rules count |
| **Tables** | Create, edit, delete nftables tables |
| **Chains** | Manage chains with type, hook, priority, policy |
| **Rules** | Full rule editor with nft syntax, comments, position |
| **Apply** | Dry-run validation and atomic apply with ruleset flush |
| **Cluster** | Node registry, remote terminal and control-plane replication status |
| **Policies** | Server groups, tags, versioned policy templates and canary rollouts |
| **Approvals** | Pending two-person requests, approve/reject and scoped role bindings |
| **Alerts** | Event list, notification channels, rules and drift baselines |
| **Audit Log** | Complete audit trail of all changes |
| **Backup/Restore** | Export/import nftables configuration |

### First Login

```
Username: admin
Password: the ADMIN_PASSWORD you set, or the randomly generated password
          printed once by install.sh
```

> **Note**: There is no longer a shipped default password. Set one with
> `ADMIN_PASSWORD='...' sudo -E ./deploy/install.sh --yes`, or let the
> installer generate a random one (shown a single time). Rotate later with
> `deploy/updatepasswd.sh`. Sessions are Bearer tokens stored in the
> `sessions` table (24 h expiry).

---

## API Reference

Base URL: `http://localhost/api/v1`. Full request/response schemas are in
[docs/API.md](docs/API.md).

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health`, `/health/deep` | Liveness and database-aware health |
| POST | `/auth/login`, `/auth/logout` | Session login / logout |
| GET | `/auth/me`, `/auth/sessions` | Current identity and session list |
| GET/POST | `/firewall/tables` | List/create nftables tables |
| GET/POST | `/firewall/tables/:id/chains` | List/create chains |
| GET/POST | `/firewall/chains/:id/rules` | List/create rules (AST or raw) |
| GET/POST | `/firewall/tables/:id/sets` | Named sets and timed elements |
| POST | `/firewall/apply` | Dry-run validate or live apply (`dry_run`) |
| POST | `/firewall/rollback` | Roll back to a previous apply snapshot |
| GET | `/firewall/export` | Export JSON/nft/DPI policy document |
| POST | `/firewall/backup`, `/restore` | Back up / restore nftables config |
| GET/POST | `/feeds` | Threat-intel feeds, revisions, allowlists and rollouts |
| GET/POST | `/cluster/servers` | Enrolled nodes and health status |
| GET/POST | `/groups`, `/tags`, `/templates`, `/rollouts` | Policy rollouts |
| GET/POST | `/alerts`, `/alert-channels`, `/alert-rules` | Operational alerts |
| GET | `/audit`, `/metrics` | Hash-chained audit log, Prometheus metrics |
| GET | `/terminal` (WebSocket) | Audited local/remote shell session |

### Authentication

Include token in Authorization header:

```bash
curl -H "Authorization: Bearer <token>" http://localhost/api/v1/tables
```

---

## Configuration

### Systemd Service

The service runs as `nftmc` user with:
- `RuntimeDirectory=nftmc` (mode 2750, group `www-data`)
- `ProtectSystem=full`, `ProtectHome`, `PrivateTmp`, kernel/clock/control-group restrictions
- `ReadOnlyPaths=/opt/nftmc`, `ReadWritePaths=/var/log/nftmc /run/nftmc /var/lib/nftmc`
- `NoNewPrivileges` left unset because the service invokes `sudo nft`

When built with NFQUEUE support, `nftmc-dpi.service` runs as the dedicated
`nftmc-dpi` user with `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`,
`ProtectSystem=strict`, `Type=notify` and `WatchdogSec=20s`.

### Sudoers

`/etc/sudoers.d/nftmc` (0440):
```
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft -f *
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft -c -f *
```

### tmpfiles

`/etc/tmpfiles.d/nftmc.conf`:
```
d /run/nftmc 2750 nftmc www-data -
```

### nginx

Reverse proxy to Unix socket:
```nginx
location /api/ {
    proxy_pass http://unix:/run/nftmc/nftmc.sock:;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_http_version 1.1;
}
```

### MariaDB

- Database: `nftmc`
- User: `nftmc@localhost` (unix_socket auth)
- No passwords stored on disk

---

## Security

- **Zero TCP Listeners** - API and MariaDB use Unix domain sockets only
- **No Passwords on Disk** - MariaDB auth via `unix_socket` plugin
- **No Default Credential** - Installer generates a random admin password or uses `ADMIN_PASSWORD`
- **Prepared Statements** - All SQL uses `mysql_stmt_*` (no injection)
- **Hashed Sessions & TOTP** - Bearer tokens stored as SHA-256 at rest; optional RFC 6238 MFA with replay protection
- **Scoped Sudo** - Only exact `nft` commands allowed via sudoers
- **Unprivileged Services** - API runs as `nftmc`; DPI daemon runs as `nftmc-dpi` with only `CAP_NET_ADMIN`/`CAP_NET_RAW`
- **DPI Fail-Open** - Queue `bypass`, bounded fail-open queue, internal + systemd watchdog; policy artifact validated by schema and checksum
- **Systemd Hardening** - `ProtectSystem`, `ReadWritePaths`, syscall/address-family restrictions
- **File Permissions** - `0660` sockets, `0750` directories, `0640` sensitive files
- **nginx Security Headers** - CSP, X-Frame-Options, etc.

For the full security model see [docs/SECURITY.md](docs/SECURITY.md).

---

## Backup & Restore

### Backup

```bash
# Via API
curl -H "Authorization: Bearer <token>" http://localhost/api/v1/backup

# Or manually
sudo -u nftmc nft list ruleset > backup.nft
```

### Restore

```bash
# Via API
curl -X POST http://localhost/api/v1/restore \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"nft_script": "table inet filter { chain input { type filter hook input priority 0; policy accept; } }"}'

# Or manually
sudo nft -f backup.nft
```

---

## Troubleshooting

### Service Won't Start

```bash
# Check logs
journalctl -u nftmc-api -f

# Check socket permissions
ls -la /run/nftmc/nftmc.sock
# Should be: srw-rw---- 1 nftmc www-data

# Check MariaDB
systemctl status mariadb
sudo mariadb -u root -e "SELECT 1"
```

### API Returns 502

```bash
# Check if service is running
systemctl status nftmc-api

# Check socket
ls -la /run/nftmc/nftmc.sock

# Test directly
sudo -u www-data curl --unix-socket /run/nftmc/nftmc.sock http://localhost/api/v1/health
```

### Nginx 502 Bad Gateway

```bash
# Check nginx config
nginx -t

# Check socket permissions
ls -la /run/nftmc/
# Should be: drwxr-s--- nftmc www-data

# Fix permissions
chgrp www-data /run/nftmc
chmod 2750 /run/nftmc
systemctl restart nftmc-api
```

### MariaDB Connection Failed

```bash
# Check socket
ls -la /run/mysqld/mysqld.sock

# Test connection
sudo -u nftmc mariadb -u nftmc nftmc -e "SELECT 1"

# Check user
sudo mariadb -u root -e "SELECT User, Host FROM mysql.user WHERE User='nftmc';"
```

---

## Development

### Building

```bash
# Debug build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)

# Release build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

### Running Tests

```bash
# API health
curl -s http://localhost/api/v1/health

# Direct socket test
sudo -u www-data curl --unix-socket /run/nftmc/nftmc.sock http://localhost/api/v1/health

# Full test suite
ctest --test-dir build --output-on-failure
```

### Code Style

- C17 standard
- `-Wall -Wextra -Wpedantic -Werror`
- Core dependencies: `libmariadb`, `libssl`, `pthread`; DPI builds additionally use `libnetfilter_queue` and `libmnl`

---

## Creating a Release

The versions default to `project(... VERSION ...)` in `CMakeLists.txt`
(currently **2.0.1**), or pass an explicit version as the first argument.

```bash
# Source tarball only:
./deploy/make-tarball.sh
# -> dist/nftable-missioncontrol-2.0.1.tar.gz

# Full binary release (Release build, ctest, .deb, prebuilt tarball, source tarball):
./deploy/make-deb.sh

# Debian source package (.dsc / .orig.tar.gz / .debian.tar.xz):
./deploy/make-source-deb.sh

# Checksums for the current version's artifacts:
cat dist/SHA256SUMS
```

Build prerequisites for full DPI packaging on Debian 13:
`build-essential cmake pkg-config libmariadb-dev libssl-dev
libnetfilter-queue-dev libmnl-dev dpkg-dev debhelper rsync`.

---

## File Structure

```
nftable-missioncontrol/
├── CMakeLists.txt
├── LICENSE / README.md / PLAN.md / AGENT.md / CHANGELOG.md
├── services/nftmc-api/
│   ├── core/                 # main.c, rbac.c, ratelimit.c, audit.c
│   ├── modules/
│   │   ├── firewall/         # api.c, nft.c, ast.c, dpi*.c, render.c, sets.c
│   │   ├── network/          # interfaces, routes
│   │   ├── system/           # systemd units, journal
│   │   ├── cluster/          # mTLS proxy, circuit breakers, terminal proxy
│   │   ├── policy/           # groups, templates, canary rollouts
│   │   ├── feeds/            # threat-intel feeds, allowlists, rollouts
│   │   ├── approval/         # scoped RBAC and two-person approvals
│   │   ├── alerts/           # health/drift/expiry alerting
│   │   └── admin/            # users.c, audit.c (viewer endpoints)
│   ├── tests/                # ctest suites
│   ├── auth.c                # login/sessions/mTLS guard
│   └── db.c                  # schema bootstrap
├── services/nftmc-dpi/       # NFQUEUE daemon, dissectors, policy store, watchdog
├── shared/c/                 # json, http, db, config, password, TLS helpers
├── ee/                       # optional extra modules (MIT, like the core)
├── web/                      # vanilla JS SPA (no build step)
│   ├── index.html
│   ├── css/
│   └── js/{app.js,lib/,modules/}
├── deploy/                   # install/verify/updatepasswd/uninstall/mtls/tls
│   ├── install.sh            # main + node installation (API + DPI daemon)
│   ├── verify.sh
│   ├── updatepasswd.sh
│   ├── uninstall.sh
│   ├── mtls.sh / tls.sh
│   ├── fence.sh / replication.sh / vip.sh / auto-failover.sh   # HA tooling
│   ├── schema.sql / migrate_*.sql
│   ├── nftmc-api.service / nftmc-dpi.service / nftmc-sudoers / nftmc-tmpfiles.conf
│   ├── make-tarball.sh / make-deb.sh / make-source-deb.sh
│   └── nginx-nftmc*.conf
├── docs/                     # API, ARCHITECTURE, DEPLOYMENT, SECURITY, INSTALL, NFTMC-DPI, UPGRADE, MTLS, MULTI-VM-LAB, HA-REPLICATION, ROADMAP-2.0, ...
├── docs/images/              # UI screenshots (firewall, firewall-editor, cluster, terminal, audit)
└── dist/                     # generated release tarballs/.deb/source packages (gitignored)
```

---

## License

MIT License - see [LICENSE](LICENSE) and [NOTICE](NOTICE). The project has
been MIT-licensed since its first public release (0.1.0); 0.8.0 consolidates
the former Community/Enterprise split into this single MIT-licensed codebase.
Contributions are accepted under the same terms - see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests
5. Submit a pull request

## Support

- Issues: [GitHub Issues](https://github.com/merfik/nftable-missioncontrol/issues)
- Documentation: See this README and `docs/`
- Roadmap: [docs/ROADMAP-2.0.md](docs/ROADMAP-2.0.md),
  [docs/ROADMAP-1.0.md](docs/ROADMAP-1.0.md) and
  [docs/ROADMAP-AST.md](docs/ROADMAP-AST.md)
- Architecture: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

---

**Built for Debian 13 (Trixie)** | **C17** | **MariaDB** | **nginx** | **nftables**