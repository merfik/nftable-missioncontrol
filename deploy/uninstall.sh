#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# nftable-missioncontrol uninstaller
#
# Usage: sudo ./deploy/uninstall.sh [--purge] [--yes]
#
# Without --purge the database, the nftmc user and /var/lib/nftmc (backups)
# are kept. With --purge everything is removed.
#
set -euo pipefail

PURGE=0
ASSUME_YES=0

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --purge     Also remove the database, the nftmc user and /var/lib/nftmc
  --yes, -y   Do not ask for confirmation
  -h, --help  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge)   PURGE=1; shift ;;
        --yes|-y)  ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *)         die "Unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"

if [[ $ASSUME_YES -eq 0 ]]; then
    echo "This will remove nftable-missioncontrol from this host."
    [[ $PURGE -eq 1 ]] && echo "  --purge: the database, nftmc user and /var/lib/nftmc WILL be deleted." \
                       || echo "  Database, nftmc user and /var/lib/nftmc will be kept."
    read -r -p "Continue? [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 1; }
fi

log_info "Stopping services..."
systemctl stop nftmc-api 2>/dev/null || true
systemctl disable nftmc-api 2>/dev/null || true
systemctl stop nftmc-backup.timer 2>/dev/null || true
systemctl disable nftmc-backup.timer 2>/dev/null || true
rm -f /etc/systemd/system/nftmc-api.service
rm -f /etc/systemd/system/nftmc-backup.service /etc/systemd/system/nftmc-backup.timer
rm -f /etc/logrotate.d/nftmc
systemctl daemon-reload

log_info "Removing nginx site..."
rm -f /etc/nginx/sites-enabled/nftmc /etc/nginx/sites-available/nftmc
rm -f /etc/nginx/snippets/nftmc-mtls.conf
if command -v nginx >/dev/null; then
    nginx -t >/dev/null 2>&1 && systemctl reload nginx 2>/dev/null || true
fi

log_info "Removing files..."
rm -f /etc/sudoers.d/nftmc
rm -f /etc/tmpfiles.d/nftmc.conf
rm -rf /etc/nftmc
rm -rf /opt/nftmc
rm -rf /var/www/html/nftmc
rm -rf /var/log/nftmc

if [[ $PURGE -eq 1 ]]; then
    log_info "Purging data..."
    mariadb -u root -e "DROP DATABASE IF EXISTS nftmc; DROP USER IF EXISTS 'nftmc'@'localhost';" 2>/dev/null || true
    rm -rf /var/lib/nftmc
    userdel nftmc 2>/dev/null || true
else
    log_warn "Kept database 'nftmc', user 'nftmc' and /var/lib/nftmc. Use --purge to remove them."
fi

log_info "Uninstall complete."
