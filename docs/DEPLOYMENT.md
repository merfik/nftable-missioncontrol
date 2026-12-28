# Deployment Guide

> **Legacy (v1) content.** For current deployment use
> [INSTALL.md](INSTALL.md) (automated) or
> [MANUAL-INSTALL.md](MANUAL-INSTALL.md) (step by step). The sections below
> are kept for historical reference.

## Overview

This guide covers deploying nftable-missioncontrol on a fresh Debian 13 (Trixie) system. The system is designed for enterprise environments with security-first architecture.

## Requirements

### Target System
- **OS**: Debian 13 (Trixie) or compatible
- **Architecture**: x86_64 (amd64)
- **Memory**: Minimum 512 MB RAM (1 GB recommended)
- **Disk**: 2 GB free space
- **Network**: Port 80 (HTTP) accessible

### Required Packages (installed by installer)
```
nginx                  # Reverse proxy
mariadb-server         # Database (unix_socket auth)
nftables               # Firewall backend
build-essential        # Build tools (gcc, make)
cmake                  # Build system (3.16+)
pkg-config             # Library detection
libmariadb-dev         # MariaDB C connector headers
```

## Installation Methods

### Method 1: Automated Installer (Recommended)

```bash
# 1. Extract package
tar -xzf nftable-missioncontrol-0.1.0.tar.gz
cd nftable-missioncontrol-0.1.0

# 2. Run as root
sudo ./deploy/install.sh

# Verify
curl http://localhost/api/v1/health   # /health requires no authentication
```

The installer handles everything: packages, users, database, build, services, nginx, frontend.

### Method 2: Manual Installation

For environments requiring customization or where automated install isn't suitable.

## Step-by-Step Manual Deployment

### 1. Prepare System

```bash
# Update package index
sudo apt-get update

# Install required packages
sudo apt-get install -y --no-install-recommends \
    nginx mariadb-server nftables \
    build-essential cmake pkg-config libmariadb-dev
```

### 2. Create Service User

```bash
# Create unprivileged service user
id -u nftmc >/dev/null 2>&1 || \
    useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc

# Add to www-data group for socket access
usermod -aG www-data nftmc
```

### 3. Create Directory Structure

```bash
# Application binaries
sudo install -d -m 0750 -o nftmc -g nftmc /opt/nftmc/bin

# Logs
sudo install -d -m 0750 -o nftmc -g adm /var/log/nftmc

# Frontend web root
sudo install -d -m 0750 -o root -g www-data /var/www/html/nftmc
```

### 4. MariaDB Setup

```bash
# Start and enable
sudo systemctl enable --now mariadb

# Wait for socket
for i in {1..30}; do
    [[ -S /run/mysqld/mysqld.sock ]] && break
    sleep 1
done

# Create database and user
sudo mariadb -u root <<'EOF'
CREATE DATABASE IF NOT EXISTS nftmc;
CREATE USER IF NOT EXISTS 'nftmc'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON nftmc.* TO 'nftmc'@'localhost';
FLUSH PRIVILEGES;
EOF
```

### 4. Database Schema

```bash
# Apply schema from package
sudo mariadb -u root nftmc < deploy/schema.sql
```

### 5. Build Backend

```bash
# Configure and build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)

# Install binary
sudo install -m 0750 -o nftmc -g nftmc build/nftmc-api /opt/nftmc/bin/nftmc-api
```

### 6. Install System Components

#### Wrapper Script
```bash
sudo install -m 0750 -o nftmc -g nftmc \
    deploy/nftmc-api-wrapper /opt/nftmc/bin/nftmc-api-wrapper
```

#### tmpfiles Configuration
```bash
sudo install -m 0644 deploy/nftmc-tmpfiles.conf /etc/tmpfiles.d/nftmc.conf
systemd-tmpfiles --create /etc/tmpfiles.d/nftmc.conf
```

#### Sudoers Configuration
```bash
sudo install -m 0440 deploy/nftmc-sudoers /etc/sudoers.d/nftmc
visudo -cf /etc/sudoers.d/nftmc  # Validate syntax
```

#### Systemd Service
```bash
sudo install -m 0644 deploy/nftmc-api.service /etc/systemd/system/nftmc-api.service
systemctl daemon-reload
systemctl enable --now nftmc-api
```

### 6. nginx Configuration

```bash
# Install site configuration
sudo install -m 0644 deploy/nginx-nftmc.conf /etc/nginx/sites-available/nftmc

# Enable site
sudo ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc

# Disable default site (if exists)
sudo rm -f /etc/nginx/sites-enabled/default

# Test and reload
nginx -t
systemctl reload nginx
```

### 7. Deploy Frontend

```bash
# Copy frontend assets
cp -r web/* /var/www/html/nftmc/

# Set permissions
chown -R root:www-data /var/www/html/nftmc
find /var/www/html/nftmc -type d -exec chmod 0750 {} \;
find /var/www/html/nftmc -type f -exec chmod 0640 {} \;
```

### 7. Final Verification

```bash
# Wait for socket
for i in {1..10}; do
    [[ -S /run/nftmc/nftmc.sock ]] && break
    sleep 1
done

# Test API
sudo -u www-data curl -fsS --unix-socket /run/nftmc/nftmc.sock \
    http://localhost/api/v1/health

# Check services
systemctl is-active nftmc-api nginx mariadb
```

## Post-Installation

### Verify Installation

```bash
# Health check
curl -s http://localhost/api/v1/health

# Login and test
TOKEN=$(curl -s -X POST http://localhost/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"user":"admin"}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/tables
```

### Access Web UI

Open browser to `http://<server-ip>/`

### Check Logs

```bash
# API logs
journalctl -u nftmc-api -f

# nginx logs
tail -f /var/log/nginx/access.log /var/log/nginx/error.log

# MariaDB
journalctl -u mariadb -f
```

## Upgrade Procedure

```bash
# 1. Backup database
sudo mariadb-dump -u root nftmc > backup_$(date +%F).sql

# 2. Extract new version
tar -xzf nftable-missioncontrol-<new_version>.tar.gz
cd nftable-missioncontrol-<new_version>

# 3. Run installer (idempotent)
sudo ./deploy/install.sh

# 4. Verify
systemctl status nftmc-api
curl -H "Authorization: Bearer <token>" http://localhost/api/v1/health
```

## Uninstall

```bash
# Run uninstaller (add --purge to also drop the database, the nftmc user
# and /var/lib/nftmc)
sudo ./deploy/uninstall.sh [--purge]

# Or manually:
systemctl stop nftmc-api
systemctl disable nftmc-api
rm -f /etc/systemd/system/nftmc-api.service
systemctl daemon-reload

nginx -t && systemctl reload nginx
rm -f /etc/nginx/sites-enabled/nftmc
rm -f /etc/nginx/sites-available/nftmc
rm -f /etc/tmpfiles.d/nftmc.conf
rm -f /etc/sudoers.d/nftmc
rm -f /opt/nftmc/bin/nftmc-api
rm -f /opt/nftmc/bin/nftmc-api-wrapper
rm -rf /opt/nftmc
rm -rf /var/www/html/nftmc
rm -rf /var/log/nftmc
userdel nftmc
systemctl daemon-reload
```

## Security Checklist

- [ ] MariaDB uses unix_socket authentication (no passwords)
- [ ] API only accessible via Unix socket (no TCP)
- [ ] Service runs as unprivileged `nftmc` user
- [ ] sudoers limited to exact nft commands
- [ ] Socket permissions 0660 (nftmc:www-data)
- [ ] Web root permissions 0750/0640 (root:www-data)
- [ ] nginx security headers configured
- [ ] systemd hardening enabled
- [ ] nginx default site removed

## Backup & Recovery

### Database Backup
```bash
# Full dump
sudo mariadb-dump -u root nftmc > nftmc_backup_$(date +%F).sql

# Restore
sudo mariadb -u root nftmc < backup_2024-01-15.sql
```

### Configuration Backup
```bash
# Backup configs
tar -czf config_backup_$(date +%F).tar.gz \
    /etc/nginx/sites-available/nftmc \
    /etc/systemd/system/nftmc-api.service \
    /etc/sudoers.d/nftmc \
    /etc/tmpfiles.d/nftmc.conf
```

## Performance Tuning

### MariaDB
```ini
# /etc/mysql/mariadb.conf.d/99-nftmc.cnf
[mysqld]
innodb_buffer_pool_size = 256M
max_connections = 100
```

### nginx
```nginx
# /etc/nginx/nginx.conf
worker_processes auto;
worker_connections 1024;

# In server block
proxy_buffering off;
proxy_request_buffering off;
```

## Monitoring

### Health Checks
```bash
#!/bin/bash
# /usr/local/bin/nftmc-health-check

TOKEN=$(curl -s -X POST http://localhost/api/v1/auth/login \
    -H "Content-Type: application/json" -d '{"user":"admin"}' | jq -r .token)

curl -sf -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/health > /dev/null \
    && echo "OK" || echo "FAIL"
```

### Prometheus Metrics (Optional)
Add to nginx:
```nginx
location /metrics {
    stub_status;
    allow 127.0.0.1;
    deny all;
}
```

## Scaling Considerations

- **Scale out, not up**: add nodes rather than sharing one host. Each node runs
  its own `nftmc-api`, MariaDB and nftables; the main panel proxies to nodes
  over mTLS (see [Cluster](#cluster)).
- **Database**: MariaDB handles concurrent connections via connection pooling.
- **Proxy latency**: proxied calls are synchronous with `cluster_timeout_ms`
  (default 3000). A slow/unreachable node delays only its own request; health
  is cached by the background checker.
- **File descriptors**: increase limits for high concurrency:
  ```bash
  # /etc/security/limits.d/nftmc.conf
  nftmc soft nofile 65535
  nftmc hard nofile 65535
  ```

### Cluster

The main panel connects **outbound** to each node's nginx; nodes need no
inbound route to the panel and run no agent.

```bash
# On the node
sudo ./deploy/cluster.sh node init node1.example.com

# On the main panel
sudo ./deploy/cluster.sh main add node1 https://node1.example.com "<pin>"

# Copy the CSR to the node, sign it, copy the certificate back
sudo ./deploy/cluster.sh node accept <id>.csr node1
sudo ./deploy/cluster.sh main install-cert <id> node1.crt

sudo ./deploy/cluster.sh main status
```

Health is refreshed every `cluster_health_interval` seconds; `promote` is
manual. There is no automatic failover, VIP or database replication.

## Support Matrix

| Component | Version | Notes |
|-----------|---------|-------|
| Debian | 13 (Trixie) | Tested |
| MariaDB | 10.11+ | unix_socket auth |
| nginx | 1.26+ | Unix socket proxy |
| nftables | 1.1+ | Kernel 5.10+ |
| OpenSSL | 3.x | Outbound TLS for cluster (`libssl-dev`) |
| GCC | 12+ | C17 standard |
| CMake | 3.16+ | Build system |

## Known Limitations

1. **Failover is manual** - health reporting plus `promote`; no keepalived/VRRP,
   VIP management, automatic promotion or database/config replication.
2. **Nodes keep separate state** - the cluster is a registry plus proxy, not a
   distributed database.
3. **`nftmc-api` has no TCP listener** - nginx on each node exposes it.
4. **MariaDB only** - no PostgreSQL support.