# nftable-missioncontrol

[![CI](https://github.com/merfik/nftable-missioncontrol/actions/workflows/ci.yml/badge.svg)](https://github.com/merfik/nftable-missioncontrol/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Debian](https://img.shields.io/badge/Debian-13_(trixie)-A81D33)](https://www.debian.org/)
[![C](https://img.shields.io/badge/C-17-blue)](https://en.wikipedia.org/wiki/C_(programming_language))

**Production-grade nftables web GUI** - Manage nftables rules through a modern web interface. Built for Debian 13 (Trixie) with security-first architecture.

![Firewall rules view](docs/images/firewall.png)

## Screenshots

Captured from a lab panel managed by
[dc3lab-mc](https://github.com/merfik/dc3lab-mc); all screenshots are
project-authored from the running UI.

| Rule editor | Cluster servers |
| --- | --- |
| ![Add rule visual builder](docs/images/firewall-editor.png) | ![Cluster servers and replication status](docs/images/cluster.png) |
| **Web terminal** | **Audit log** |
| ![Web terminal session](docs/images/terminal.png) | ![Audit log](docs/images/audit.png) |

## Features

- **Web GUI** - Manage nftables tables, chains, and rules through a responsive browser interface
- **Zero TCP Ports** - API and MariaDB communicate exclusively via Unix domain sockets
- **Least Privilege** - Runs as unprivileged `nftmc` user; sudo only for `nft` commands
- **Audit Logging** - All changes tracked with actor, action, target, timestamp
- **Backup/Restore** - Export/import nftables configuration
- **Dry-run Apply** - Validate syntax before applying changes
- **Multi-server Cluster** - Manage nodes from one panel over mutual TLS, with
  no agent on the node and outbound-only connections from the main panel
- **Groups & Policy Rollouts** - Group and tag nodes, version firewall policy
  templates, and roll them out canary-first with a live diff preview, pause,
  abort and rollback
- **Scoped RBAC & Approvals** - Per-node/group role bindings and optional
  two-person approval for high-impact actions
- **Operational Alerts** - Node health, certificate expiry, failed applies and
  configuration drift, delivered to journal, webhook or email channels
- **Control-Plane HA** - MariaDB GTID replication over an SSH tunnel with
  fenced manual promotion; the database stays Unix-socket-only
- **Opt-in Failover Watchdog** - `deploy/auto-failover.sh` promotes a standby
  only after a verified power fence (BMC identity guard, bounded RPO, shared
  HA lock); disabled by default, no split-brain fallback
- **Fault Isolation** - Bounded request workers and per-node circuit breakers
  keep one slow or unreachable node from stalling the panel
- **Web Terminal** - Local and per-node shells with idle timeout, per-user
  limits and session auditing
- **Zero Build Dependencies in Production** - Only runtime libraries required

## Architecture

```
┌─────────────┐     HTTPS/HTTP     ┌─────────────┐     Unix Socket     ┌──────────────────┐
│   Browser   │ ──────────────────► │    nginx    │ ──────────────────► │  nftmc-api (C)  │
└─────────────┘                     └─────────────┘                     └────────┬─────────┘
                                                                                │
                        ┌─────────────────┐     Unix Socket     ┌──────────────▼─────────┐
                        │    MariaDB      │ ◄──────────────────► │    libmariadb (C)      │
                        └─────────────────┘                     └────────────────────────┘
                                                                          │
                                                                          ▼
                                                                ┌──────────────────┐
                                                                │      nft         │ (via sudo)
                                                                └──────────────────┘
```

## Quick Start

### Automated Installation (Recommended)

Full guide: [docs/INSTALL.md](docs/INSTALL.md). Manual step-by-step:
[docs/MANUAL-INSTALL.md](docs/MANUAL-INSTALL.md). Multi-VM lab and integration
testing: [docs/MULTI-VM-LAB.md](docs/MULTI-VM-LAB.md) — the lab harness itself
lives in [dc3lab-mc](https://github.com/merfik/dc3lab-mc).

```bash
# 1. Download and extract
tar -xzf nftable-missioncontrol-0.10.0.tar.gz
cd nftable-missioncontrol-0.10.0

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
- Install required packages (nginx, mariadb-server, nftables, build tools, OpenSSL)
- Create system user `nftmc` with proper permissions
- Set up MariaDB database with unix_socket authentication
- Build the C API from source
- Configure nginx, systemd, sudoers, and tmpfiles
- Deploy the frontend SPA (main role)
- Start all services

To remove it again: `sudo ./deploy/uninstall.sh` (keep data) or
`sudo ./deploy/uninstall.sh --purge` (remove everything).

### Manual Installation

If you prefer to install manually or need customization:

#### Prerequisites

```bash
# Install required packages
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    nginx mariadb-server nftables \
    build-essential cmake pkg-config libmariadb-dev libssl-dev openssl
```

#### Create System User

```bash
# Create service user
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
# Start MariaDB
sudo systemctl enable --now mariadb

# Wait for socket
for i in {1..30}; do [[ -S /run/mysqld/mysqld.sock ]] && break; sleep 1; done

# Create database and user
sudo mariadb -u root <<'EOF'
CREATE DATABASE IF NOT EXISTS nftmc;
CREATE USER IF NOT EXISTS 'nftmc'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON nftmc.* TO 'nftmc'@'localhost';
FLUSH PRIVILEGES;
EOF
```

#### Database Schema

```bash
# Apply schema
sudo mariadb -u root nftmc < deploy/schema.sql
```

#### Build Backend

```bash
# Build from source
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)

# Install binary
sudo install -m 0750 -o nftmc -g nftmc build/nftmc-api /opt/nftmc/bin/nftmc-api
```

#### Install System Components

```bash
# Wrapper script
sudo install -m 0750 -o nftmc -g nftmc deploy/nftmc-api-wrapper /opt/nftmc/bin/nftmc-api-wrapper

# tmpfiles config
sudo install -m 0644 deploy/nftmc-tmpfiles.conf /etc/tmpfiles.d/nftmc.conf
systemd-tmpfiles --create /etc/tmpfiles.d/nftmc.conf

# sudoers (validate with visudo)
sudo install -m 0440 deploy/nftmc-sudoers /etc/sudoers.d/nftmc
visudo -cf /etc/sudoers.d/nftmc

# systemd service
sudo install -m 0644 deploy/nftmc-api.service /etc/systemd/system/nftmc-api.service
systemctl daemon-reload
systemctl enable --now nftmc-api

# nginx configuration
sudo install -m 0644 deploy/nginx-nftmc.conf /etc/nginx/sites-available/nftmc
ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

# Frontend
sudo cp -r web/* /var/www/html/nftmc/
chown -R root:www-data /var/www/html/nftmc
find /var/www/html/nftmc -type d -exec chmod 0750 {} \;
find /var/www/html/nftmc -type f -exec chmod 0640 {} \;

# Reload and start
systemctl daemon-reload
systemctl enable --now nftmc-api
```

## Web Interface

After installation, access the web interface at `http://localhost/`.

### Features

- **Dashboard** - Overview of tables, chains, rules count
- **Tables** - Create, edit, delete nftables tables
- **Chains** - Manage chains with type, hook, priority, policy
- **Rules** - Full rule editor with nft syntax, comments, position
- **Apply** - Dry-run validation and atomic apply with ruleset flush
- **Cluster** - Node registry, remote terminal and control-plane replication status
- **Policies** - Server groups, tags, versioned policy templates and canary rollouts
- **Approvals** - Pending two-person requests, approve/reject and scoped role bindings
- **Alerts** - Event list, notification channels, rules and drift baselines
- **Audit Log** - Complete audit trail of all changes
- **Backup/Restore** - Export/import nftables configuration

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

## API Reference

Base URL: `http://localhost/api/v1`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check |
| POST | `/auth/login` | Login (returns token) |
| GET | `/tables` | List tables |
| POST | `/tables` | Create table |
| GET | `/tables/:id` | Get table |
| PUT | `/tables/:id` | Update table |
| DELETE | `/tables/:id` | Delete table |
| GET | `/chains` | List chains |
| POST | `/chains` | Create chain |
| GET | `/chains/:id` | Get chain |
| PUT | `/chains/:id` | Update chain |
| DELETE | `/chains/:id` | Delete chain |
| GET | `/rules` | List rules |
| POST | `/rules` | Create rule |
| GET | `/rules/:id` | Get rule |
| PUT | `/rules/:id` | Update rule |
| DELETE | `/rules/:id` | Delete rule |
| POST | `/apply` | Apply ruleset (`dry_run`: true/false) |
| GET | `/audit` | Audit log (last 1000) |
| GET | `/backup` | Export nftables config |
| POST | `/restore` | Restore from backup |

### Authentication

Include token in Authorization header:

```bash
curl -H "Authorization: Bearer <token>" http://localhost/api/v1/tables
```

## Configuration

### Systemd Service

The service runs as `nftmc` user with:
- `RuntimeDirectory=nftmc` (mode 0750)
- `ProtectSystem=full`
- `ReadWritePaths=/opt/nftmc /var/log/nftmc`
- `NoNewPrivileges` disabled (required for sudo nft)

### Sudoers

`/etc/sudoers.d/nftmc` (0440):
```
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft -f *
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft -c -f *
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft flush ruleset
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

## Security

- **Zero TCP Listeners** - API and MariaDB use Unix domain sockets only
- **No Passwords on Disk** - MariaDB auth via `unix_socket` plugin
- **Prepared Statements** - All SQL uses `mysql_stmt_*` (no injection)
- **Scoped Sudo** - Only exact `nft` commands allowed via sudoers
- **Unprivileged Service** - Runs as `nftmc` user, no capabilities
- **Systemd Hardening** - `ProtectSystem=full`, `ReadWritePaths` restricted
- **File Permissions** - `0660` socket, `0750` directories, `0640` files
- **nginx Security Headers** - CSP, X-Frame-Options, etc.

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
```

### Code Style

- C17 standard
- `-Wall -Wextra -Wpedantic -Werror=format-security`
- No external dependencies beyond `libmariadb`, `libssl` and `pthread`

## Creating a Release

```bash
# From repo root
./deploy/make-tarball.sh 0.10.0

# Output: dist/nftable-missioncontrol-0.10.0.tar.gz
```

## File Structure

```
nftable-missioncontrol/
├── CMakeLists.txt
├── LICENSE / README.md / PLAN.md / AGENT.md / CHANGELOG.md
├── services/nftmc-api/
│   ├── core/                 # main.c, rbac.c, ratelimit.c, audit.c
│   ├── modules/
│   │   ├── firewall/         # api.c, nft.c, ast.c, render.c
│   │   ├── network/          # interfaces, routes
│   │   ├── system/           # systemd units, journal
│   │   └── admin/            # users.c, audit.c (viewer endpoints)
│   ├── tests/                # ctest suites
│   ├── auth.c                # login/sessions/mTLS guard
│   └── db.c                  # schema bootstrap
├── shared/c/                 # json, http, db, config, password helpers
├── ee/                       # optional extra modules (MIT, like the core)
├── web/                      # vanilla JS SPA (no build step)
│   ├── index.html
│   ├── css/
│   └── js/{app.js,lib/,modules/}
├── deploy/                   # install/verify/updatepasswd/uninstall/mtls/tls
│   ├── install.sh            # main + node installation
│   ├── verify.sh
│   ├── updatepasswd.sh
│   ├── uninstall.sh
│   ├── mtls.sh
│   ├── tls.sh
│   ├── fence.sh / replication.sh / vip.sh / auto-failover.sh   # HA tooling
│   ├── schema.sql / migrate_*.sql
│   ├── nftmc-api.service / nftmc-sudoers / nftmc-tmpfiles.conf
│   └── nginx-nftmc*.conf
├── docs/                     # API, ARCHITECTURE, DEPLOYMENT, SECURITY, INSTALL, MANUAL-INSTALL, MTLS, MULTI-VM-LAB, HA-REPLICATION, EXTENSIONS, ROADMAP-1.0, ROADMAP-AST
└── dist/                     # generated tarballs
```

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
- Roadmap: [docs/ROADMAP-1.0.md](docs/ROADMAP-1.0.md) and
  [docs/ROADMAP-AST.md](docs/ROADMAP-AST.md)
- Architecture: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

---

**Built for Debian 13 (Trixie)** | **C17** | **MariaDB** | **nginx** | **nftables**