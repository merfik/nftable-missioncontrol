#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# nftable-missioncontrol installer
#
# Usage:
#   sudo ./deploy/install.sh [--role main|node] [--yes] [--no-nginx] [--tls DOMAIN]
#
# Roles:
#   main - full control panel (API + MariaDB + nginx + web UI) on this host
#   node - managed node (API + MariaDB + optional nginx API proxy, no web UI)
#
# Environment:
#   ADMIN_PASSWORD   set the admin password non-interactively
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

ROLE="main"
ASSUME_YES=0
WITH_NGINX=1
TLS_DOMAIN=""

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }
die() { log_error "$*"; exit 1; }

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --role main|node   Install the control panel (main) or a managed node (default: main)
  --yes, -y          Do not ask for confirmation
  --no-nginx         Do not install/configure nginx
  --tls DOMAIN       Obtain a Let's Encrypt certificate for DOMAIN (main only)
  -h, --help         Show this help

Environment:
  ADMIN_PASSWORD     Set the admin password non-interactively

Examples:
  sudo ./deploy/install.sh --role main --yes
  sudo ./deploy/install.sh --role node --yes
  ADMIN_PASSWORD='s3cret' sudo -E ./deploy/install.sh --yes
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role)      ROLE="${2:-}"; shift 2 ;;
        --role=*)    ROLE="${1#*=}"; shift ;;
        --main)      ROLE="main"; shift ;;
        --node)      ROLE="node"; shift ;;
        --yes|-y)    ASSUME_YES=1; shift ;;
        --no-nginx)  WITH_NGINX=0; shift ;;
        --tls)       TLS_DOMAIN="${2:-}"; shift 2 ;;
        -h|--help)   usage; exit 0 ;;
        *)           log_error "Unknown option: $1"; usage; exit 1 ;;
    esac
done

[[ "$ROLE" == "main" || "$ROLE" == "node" ]] || die "--role must be 'main' or 'node'"
[[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"

# Source-tree install (git checkout / source tarball) compiles nftmc-api from
# source. The prebuilt-binary tarball ships bin/nftmc-api next to its
# deploy/web trees, and the .deb installs the binary to /opt/nftmc/bin with
# its deploy/web trees under /usr/share/nftmc; both skip the build.
SOURCE_TREE=0
if [[ -f "$PKG_ROOT/CMakeLists.txt" ]]; then
    SOURCE_TREE=1
elif [[ -x /opt/nftmc/bin/nftmc-api || -x "$PKG_ROOT/bin/nftmc-api" || -d "$PKG_ROOT/web" ]]; then
    SOURCE_TREE=0
else
    die "Source tree not found at $PKG_ROOT (and no prebuilt binary at /opt/nftmc/bin/nftmc-api or $PKG_ROOT/bin/nftmc-api)"
fi

if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    if [[ "${ID:-}" != "debian" || "${VERSION_ID:-}" != "13" ]]; then
        log_warn "Target is Debian 13 (trixie); found ${PRETTY_NAME:-unknown}. Continuing anyway."
    fi
fi

if [[ $ASSUME_YES -eq 0 ]]; then
    echo "This will install nftable-missioncontrol on this host."
    echo "  role:          $ROLE"
    echo "  nginx:         $([[ $WITH_NGINX -eq 1 ]] && echo yes || echo no)"
    echo "  web frontend:  $([[ $ROLE == main ]] && echo yes || echo no)"
    read -r -p "Continue? [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }
fi

log_info "Installing nftable-missioncontrol (role: $ROLE)"

# ---------- packages ----------
log_info "Installing packages..."
apt-get update
PKGS=(nftables mariadb-server build-essential cmake pkg-config libmariadb-dev libssl-dev libnetfilter-queue-dev libmnl-dev libndpi-dev curl openssl)
[[ $WITH_NGINX -eq 1 ]] && PKGS+=(nginx)
apt-get install -y --no-install-recommends "${PKGS[@]}"

# ---------- user & directories ----------
log_info "Creating service user and directories..."
if ! id -u nftmc >/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc
fi
usermod -aG www-data nftmc

install -d -m 0750 -o nftmc -g nftmc /opt/nftmc/bin
install -d -m 0750 -o nftmc -g adm   /var/log/nftmc
install -d -m 0750 -o nftmc -g nftmc /var/lib/nftmc
install -d -m 0750 -o root  -g nftmc /etc/nftmc
install -d -m 0700 -o nftmc -g nftmc /etc/nftmc/cluster
if [[ "$ROLE" == "main" ]]; then
    install -d -m 0750 -o root -g www-data /var/www/html/nftmc
fi

# ---------- database ----------
log_info "Configuring MariaDB..."
systemctl enable --now mariadb
for _ in {1..30}; do [[ -S /run/mysqld/mysqld.sock ]] && break; sleep 1; done
[[ -S /run/mysqld/mysqld.sock ]] || die "MariaDB socket /run/mysqld/mysqld.sock not ready"

mariadb -u root <<'SQL'
CREATE DATABASE IF NOT EXISTS nftmc CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'nftmc'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON nftmc.* TO 'nftmc'@'localhost';
FLUSH PRIVILEGES;
SQL

# ---------- migration runner (version-gated) ----------
# schema_migrations records which migrations have been applied, so upgrades
# run each migration exactly once and re-running install.sh is a safe no-op.
mariadb -u root nftmc <<'SQL'
CREATE TABLE IF NOT EXISTS schema_migrations (
  id INT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL UNIQUE,
  applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
SQL

# Pre-upgrade safety net: if this database already holds tables, take a
# compressed dump before touching the schema. Keeps the 5 most recent.
TABLE_COUNT=$(mariadb -u root -N -B -e \
    "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='nftmc'")
if [[ "${TABLE_COUNT:-0}" -gt 0 ]]; then
    BACKUP_DIR=/var/lib/nftmc/backups
    install -d -m 0750 -o nftmc -g nftmc "$BACKUP_DIR" 2>/dev/null || \
        install -d -m 0750 "$BACKUP_DIR"
    STAMP=$(date -u +%Y%m%dT%H%M%SZ)
    BACKUP_FILE="$BACKUP_DIR/pre-upgrade-$STAMP.sql.gz"
    log_info "Existing database detected; backing up to $BACKUP_FILE"
    if mariadb-dump -u root nftmc 2>/dev/null | gzip > "$BACKUP_FILE"; then
        chown nftmc:nftmc "$BACKUP_FILE" 2>/dev/null || true
        chmod 0640 "$BACKUP_FILE"
        # Prune to the 5 most recent pre-upgrade backups.
        find "$BACKUP_DIR" -maxdepth 1 -name 'pre-upgrade-*.sql.gz' \
            -printf '%T@ %p\n' 2>/dev/null | sort -rn | tail -n +6 | \
            cut -d' ' -f2- | xargs -r rm -f
    else
        log_warn "Pre-upgrade backup failed; continuing (schema is unchanged on no-op runs)"
        rm -f "$BACKUP_FILE"
    fi
fi

log_info "Applying database schema..."
mariadb -u root nftmc < "$SCRIPT_DIR/schema.sql"

# Version-gated migrations: apply each pending migration in order and record
# it. Migrations are also written to be individually idempotent, but the
# schema_migrations gate is what makes upgrades deterministic and re-runnable.
MIG_LOG=$(mktemp)
MIGRATIONS=(
    migrate_v2_rules_columns.sql
    migrate_v2_client_certs.sql
    migrate_v3_audit_ip.sql
    migrate_v4_sessions.sql
    migrate_v5_totp.sql
    migrate_v6_cluster.sql
    migrate_v7_groups_policies.sql
    migrate_v8_rbac_approvals.sql
    migrate_v9_alerts.sql
    migrate_v10_approval_votes.sql
    migrate_v11_named_sets.sql
    migrate_v12_threat_feeds.sql
    migrate_v13_rollout_auto_rollback.sql
    migrate_v14_audit_hash_chain.sql
    migrate_v15_sessions_hashed_tokens.sql
    migrate_v16_dpi_system_sets.sql
    migrate_v17_dpi_flow_verdicts.sql
    migrate_v18_dpi_app_profiles.sql
    migrate_v19_dpi_ca.sql
    migrate_v20_dpi_profiles.sql
    migrate_v21_dpi_signatures.sql
    migrate_v22_dpi_events.sql
    migrate_v23_firewall_baseline_v3.sql
)
for migration in "${MIGRATIONS[@]}"; do
    APPLIED=$(mariadb -u root nftmc -N -B -e \
        "SELECT COUNT(*) FROM schema_migrations WHERE name='$migration'")
    if [[ "${APPLIED:-1}" -ne 0 ]]; then
        continue
    fi
    log_info "Applying migration $migration"
    if ! mariadb -u root nftmc < "$SCRIPT_DIR/$migration" 2>"$MIG_LOG"; then
        log_error "Migration $migration failed:"
        cat "$MIG_LOG" >&2 || true
        rm -f "$MIG_LOG"
        die "Aborting install: fix the database schema (see above) and re-run"
    fi
    mariadb -u root nftmc -e \
        "INSERT INTO schema_migrations (name) VALUES ('$migration')"
done
rm -f "$MIG_LOG"

# The database-aware readiness probe runs SHOW REPLICA STATUS; on MariaDB
# >= 11.8 that needs the SLAVE MONITOR privilege, and without it the probe
# logs an access-denied error every cycle on non-replication installs.
# Non-fatal: older MariaDB versions use a different privilege model.
mariadb -u root -e "GRANT SLAVE MONITOR ON *.* TO 'nftmc'@'localhost';" 2>/dev/null \
    || log_info "SLAVE MONITOR grant skipped (unsupported MariaDB version)"

# ---------- build & install ----------
if [[ $SOURCE_TREE -eq 1 ]]; then
    log_info "Building nftmc-api from source..."
    BUILD_DIR="$PKG_ROOT/build-install"
    CMAKE_ARGS=(-DCMAKE_BUILD_TYPE=Release)
    if pkg-config --exists libnetfilter_queue libmnl 2>/dev/null; then
        CMAKE_ARGS+=(-DENABLE_DPI=ON)
        log_info "DPI/NFQUEUE build dependencies found; enabling full nftmc-dpi"
        if pkg-config --exists libndpi 2>/dev/null; then
            CMAKE_ARGS+=(-DENABLE_NDPI=ON)
            log_info "nDPI build dependency found; enabling application detection"
        else
            log_warn "libndpi-dev missing; nftmc-dpi will be built without nDPI application detection"
        fi
    else
        log_warn "libnetfilter-queue-dev/libmnl-dev missing; nftmc-dpi will be built without NFQUEUE and not installed"
    fi
    cmake -S "$PKG_ROOT" -B "$BUILD_DIR" "${CMAKE_ARGS[@]}"
    cmake --build "$BUILD_DIR" -j"$(nproc)"
    BIN="$BUILD_DIR/services/nftmc-api/nftmc-api"
    [[ -x "$BIN" ]] || die "Build did not produce $BIN"

    if [[ -x /opt/nftmc/bin/nftmc-api ]]; then
        cp -a /opt/nftmc/bin/nftmc-api /opt/nftmc/bin/nftmc-api.bak
        log_info "Previous binary saved as /opt/nftmc/bin/nftmc-api.bak"
    fi
    install -m 0750 -o nftmc -g nftmc "$BIN" /opt/nftmc/bin/nftmc-api
else
    if [[ -x "$PKG_ROOT/bin/nftmc-api" ]]; then
        # Pre-compiled binary tarball: install the shipped binary.
        log_info "Installing prebuilt binary from $PKG_ROOT/bin/nftmc-api..."
        if [[ -x /opt/nftmc/bin/nftmc-api ]]; then
            cp -a /opt/nftmc/bin/nftmc-api /opt/nftmc/bin/nftmc-api.bak
            log_info "Previous binary saved as /opt/nftmc/bin/nftmc-api.bak"
        fi
        install -m 0750 -o nftmc -g nftmc "$PKG_ROOT/bin/nftmc-api" /opt/nftmc/bin/nftmc-api
    elif [[ -x /opt/nftmc/bin/nftmc-api ]]; then
        log_info "Using prebuilt binary already installed at /opt/nftmc/bin/nftmc-api"
    else
        die "Prebuilt binary missing: expected $PKG_ROOT/bin/nftmc-api or /opt/nftmc/bin/nftmc-api"
    fi
    chown nftmc:nftmc /opt/nftmc/bin/nftmc-api
    chmod 0750 /opt/nftmc/bin/nftmc-api
fi

# ---------- nftmc-dpi daemon (ROADMAP-2.0 Milestone 2) ----------
# Installed only when the build/package ships an NFQUEUE-capable daemon
# (`nftmc-dpi --version` reports "(nfqueue)"). Source-tree builds enable
# ENABLE_DPI automatically when the dev libraries are available; DPI packages
# place the full binary in bin/. A userspace-only skeleton is never installed,
# so the control plane's feature gate stays closed rather than accepting DPI
# rules that cannot be enforced.
DPI_BIN=""
DPI_CANDIDATES=()
[[ -n "${BUILD_DIR:-}" ]] && DPI_CANDIDATES+=("$BUILD_DIR/services/nftmc-dpi/nftmc-dpi")
DPI_CANDIDATES+=("$PKG_ROOT/bin/nftmc-dpi" "/opt/nftmc/bin/nftmc-dpi")
for candidate in "${DPI_CANDIDATES[@]}"; do
    [[ -x "$candidate" ]] || continue
    DPI_VERSION=$("$candidate" --version 2>/dev/null || true)
    if [[ "$DPI_VERSION" == *"(nfqueue)"* ]]; then
        DPI_BIN="$candidate"
        break
    fi
    log_info "Skipping DPI candidate $candidate: lacks NFQUEUE support (${DPI_VERSION:-unknown})"
done
if [[ -n "$DPI_BIN" ]]; then
    log_info "Installing nftmc-dpi daemon..."
    id -u nftmc-dpi >/dev/null 2>&1 || \
        useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc-dpi
    # Group nftmc: read the API's policy artifact (nftmc:nftmc 0640).
    usermod -aG nftmc nftmc-dpi
    if [[ "$DPI_BIN" != "/opt/nftmc/bin/nftmc-dpi" ]]; then
        if [[ -x /opt/nftmc/bin/nftmc-dpi ]]; then
            cp -a /opt/nftmc/bin/nftmc-dpi /opt/nftmc/bin/nftmc-dpi.bak
        fi
        install -m 0755 -o root -g root "$DPI_BIN" /opt/nftmc/bin/nftmc-dpi
    else
        chown root:root /opt/nftmc/bin/nftmc-dpi
        chmod 0755 /opt/nftmc/bin/nftmc-dpi
    fi
    install -d -m 0755 -o root -g root /etc/nftmc-dpi
    if [[ ! -f /etc/nftmc-dpi/dpi.conf ]]; then
        install -m 0644 "$SCRIPT_DIR/nftmc-dpi.conf" /etc/nftmc-dpi/dpi.conf
    fi
    # Policy artifact directory (the API writes dpi_policy.json here on apply;
    # the daemon reads it at startup and on pushes).
    install -d -m 0750 -o nftmc -g nftmc /var/lib/nftmc/dpi
    install -m 0644 "$SCRIPT_DIR/nftmc-dpi.service" \
        /etc/systemd/system/nftmc-dpi.service
    systemctl daemon-reload
    systemctl enable nftmc-dpi
    systemctl restart nftmc-dpi
    sleep 1
    systemctl is-active --quiet nftmc-dpi || \
        log_warn "nftmc-dpi failed to start (journalctl -u nftmc-dpi)"
    log_info "nftmc-dpi enabled (control socket /run/nftmc-dpi/control.sock)"
fi
[[ -n "${BUILD_DIR:-}" ]] && rm -rf "$BUILD_DIR"

# ---------- configuration ----------
log_info "Installing configuration..."
if [[ ! -f /etc/nftmc/api.conf ]]; then
    install -m 0640 -o nftmc -g nftmc "$SCRIPT_DIR/api.conf" /etc/nftmc/api.conf
else
    log_info "Keeping existing /etc/nftmc/api.conf"
fi
install -m 0644 "$SCRIPT_DIR/nftmc-tmpfiles.conf" /etc/tmpfiles.d/nftmc.conf
systemd-tmpfiles --create /etc/tmpfiles.d/nftmc.conf

log_info "Installing sudoers rules..."
install -m 0440 -o root -g root "$SCRIPT_DIR/nftmc-sudoers" /etc/sudoers.d/nftmc
visudo -cf /etc/sudoers.d/nftmc >/dev/null || die "sudoers validation failed"

# Optional mTLS snippet for the TLS vhost (keep an existing managed file).
install -d -m 0755 /etc/nginx/snippets
if [[ ! -f /etc/nginx/snippets/nftmc-mtls.conf ]]; then
    install -m 0644 "$SCRIPT_DIR/nginx-mtls.conf" /etc/nginx/snippets/nftmc-mtls.conf
fi

# ---------- cluster management helper ----------
install -m 0750 -o nftmc -g nftmc "$SCRIPT_DIR/cluster.sh" /opt/nftmc/bin/cluster.sh

# ---------- systemd ----------
log_info "Installing systemd service..."
install -m 0644 "$SCRIPT_DIR/nftmc-api.service" /etc/systemd/system/nftmc-api.service
systemctl daemon-reload
systemctl enable nftmc-api
systemctl restart nftmc-api
sleep 1
systemctl is-active --quiet nftmc-api || die "nftmc-api failed to start (journalctl -u nftmc-api)"

# ---------- scheduled backups & log rotation ----------
log_info "Installing scheduled backups and log rotation..."
install -m 0750 -o nftmc -g nftmc "$SCRIPT_DIR/backup.sh" /opt/nftmc/bin/backup.sh
install -m 0644 "$SCRIPT_DIR/nftmc-backup.service" /etc/systemd/system/nftmc-backup.service
install -m 0644 "$SCRIPT_DIR/nftmc-backup.timer" /etc/systemd/system/nftmc-backup.timer
install -m 0644 "$SCRIPT_DIR/nftmc-logrotate.conf" /etc/logrotate.d/nftmc
systemctl daemon-reload
systemctl enable --now nftmc-backup.timer

# ---------- nginx ----------
if [[ $WITH_NGINX -eq 1 ]]; then
    log_info "Configuring nginx..."
    systemctl enable --now nginx
    if [[ -f /etc/nginx/sites-available/nftmc ]] && grep -q 'ssl_certificate' /etc/nginx/sites-available/nftmc; then
        log_info "Keeping existing TLS nginx vhost (re-run deploy/tls.sh to regenerate it)"
    elif [[ "$ROLE" == "main" ]]; then
        install -m 0644 "$SCRIPT_DIR/nginx-nftmc.conf" /etc/nginx/sites-available/nftmc
    else
        install -m 0644 "$SCRIPT_DIR/nginx-nftmc-node.conf" /etc/nginx/sites-available/nftmc
    fi
    ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc
    if [[ -L /etc/nginx/sites-enabled/default ]]; then
        rm -f /etc/nginx/sites-enabled/default
    fi
    nginx -t || die "nginx configuration test failed"
    systemctl reload nginx 2>/dev/null || systemctl restart nginx
fi

# ---------- frontend ----------
if [[ "$ROLE" == "main" ]]; then
    log_info "Deploying web frontend..."
    rm -rf /var/www/html/nftmc/*
    cp -r "$PKG_ROOT/web/." /var/www/html/nftmc/
    chown -R root:www-data /var/www/html/nftmc
    find /var/www/html/nftmc -type d -exec chmod 0750 {} +
    find /var/www/html/nftmc -type f -exec chmod 0640 {} +
fi

# ---------- admin password ----------
# Never leave the well-known admin/admin credential in place: use
# ADMIN_PASSWORD when provided, otherwise generate a strong random password
# and print it exactly once.
#
# schema.sql ships no default credential, so the admin row is created here on
# a fresh install. On re-runs/upgrades an existing admin hash is kept unless
# ADMIN_PASSWORD is set: silently resetting the password (and dropping all
# sessions) on every re-run would lock operators out of their own panel.
GENERATED_PW=""
set_admin_password() {
    local hash="$1"
    mariadb -u root nftmc -e "INSERT INTO users (tenant_id,username,password_hash,role)
        VALUES (1,'admin','$hash','admin')
        ON DUPLICATE KEY UPDATE password_hash=VALUES(password_hash), role='admin';
        DELETE FROM sessions;"
}
ADMIN_EXISTS=$(mariadb -u root nftmc -N -B -e \
    "SELECT 1 FROM users WHERE username='admin' LIMIT 1" 2>/dev/null || true)
if [[ -n "${ADMIN_PASSWORD:-}" ]]; then
    log_info "Setting admin password from ADMIN_PASSWORD..."
    # stdin, not argv: process arguments are world-readable via /proc.
    HASH=$(printf '%s' "$ADMIN_PASSWORD" | /opt/nftmc/bin/nftmc-api --hash-password-stdin)
    set_admin_password "$HASH"
elif [[ "$ADMIN_EXISTS" == "1" ]]; then
    log_info "Admin user exists; keeping the current admin password (set ADMIN_PASSWORD to change it)."
else
    GENERATED_PW=$(openssl rand -hex 12)
    log_warn "ADMIN_PASSWORD not set: generating a random admin password."
    HASH=$(printf '%s' "$GENERATED_PW" | /opt/nftmc/bin/nftmc-api --hash-password-stdin)
    set_admin_password "$HASH"
fi

# ---------- TLS ----------
if [[ -n "$TLS_DOMAIN" ]]; then
    log_info "Requesting TLS certificate for $TLS_DOMAIN..."
    "$SCRIPT_DIR/tls.sh" "$TLS_DOMAIN"
fi

log_info "Installation complete!"
echo
echo "  Web UI:   http://$(hostname -f 2>/dev/null || echo localhost)/"
echo "  API:      http://localhost/api/v1/health"
if [[ -n "$GENERATED_PW" ]]; then
    echo "  Login:    admin / ${GENERATED_PW}"
    echo "            ^ generated once, shown only now - store it and rotate"
    echo "              with: sudo ./deploy/updatepasswd.sh"
elif [[ -n "${ADMIN_PASSWORD:-}" ]]; then
    echo "  Login:    admin / <ADMIN_PASSWORD> (rotate with deploy/updatepasswd.sh)"
else
    echo "  Login:    admin / <existing password> (rotate with deploy/updatepasswd.sh)"
fi
echo "  Verify:   sudo ./deploy/verify.sh"
echo "  Node:     sudo ./deploy/install.sh --role node --yes"
echo "  mTLS:     sudo ./deploy/mtls.sh enable   (optional, needs HTTPS)"
