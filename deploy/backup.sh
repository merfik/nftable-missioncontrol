#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# nftable-missioncontrol backup
# Dumps the database, the live nftables ruleset and the deployment config.
#
# Usage: sudo backup.sh
# Environment: BACKUP_ROOT (default /var/lib/nftmc/backups)
#              BACKUP_KEEP (default 7)
#              AUDIT_KEEP_DAYS (default 180; 0 disables pruning)
#
set -euo pipefail

BACKUP_ROOT="${BACKUP_ROOT:-/var/lib/nftmc/backups}"
KEEP="${BACKUP_KEEP:-7}"
DB_NAME="${DB_NAME:-nftmc}"
STAMP="$(date +%Y%m%d-%H%M%S)"
DEST="$BACKUP_ROOT/$STAMP"

[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
[[ "$KEEP" =~ ^[0-9]+$ ]] || { echo "BACKUP_KEEP must be a number" >&2; exit 1; }
command -v mariadb-dump >/dev/null || { echo "mariadb-dump not found" >&2; exit 1; }

install -d -m 0700 -o root -g root "$BACKUP_ROOT" "$DEST"

# The database dump is the critical artifact: fail the backup without it.
if ! mariadb-dump -u root --single-transaction --routines --triggers --events "$DB_NAME" \
        | gzip > "$DEST/db.sql.gz"; then
    echo "ERROR: database dump failed" >&2
    exit 1
fi
[[ -s "$DEST/db.sql.gz" ]] || { echo "ERROR: database dump is empty" >&2; exit 1; }

RULESET_OK=1
if ! /usr/sbin/nft list ruleset > "$DEST/ruleset.nft" 2>/dev/null; then
    RULESET_OK=0
    echo "WARN: 'nft list ruleset' failed; ruleset backup incomplete" >&2
fi

CONFIG_OK=1
if ! tar -czf "$DEST/config.tar.gz" -C / \
        etc/nftmc \
        etc/nginx/sites-available/nftmc \
        etc/systemd/system/nftmc-api.service 2>/dev/null; then
    CONFIG_OK=0
    echo "WARN: config archive failed; config.tar.gz incomplete" >&2
fi

# Checksums: a missing hash tool or unreadable artifact must be noticed.
( cd "$DEST" && sha256sum db.sql.gz > SHA256SUMS )
if [[ $RULESET_OK -eq 1 ]]; then
    ( cd "$DEST" && sha256sum ruleset.nft >> SHA256SUMS )
fi
if [[ $CONFIG_OK -eq 1 ]]; then
    ( cd "$DEST" && sha256sum config.tar.gz >> SHA256SUMS )
fi
chmod 0600 "$DEST"/*

# Audit retention: keep the trail bounded (default 180 days). Report the
# pruned row count instead of pruning silently.
AUDIT_KEEP_DAYS="${AUDIT_KEEP_DAYS:-180}"
if [[ "$AUDIT_KEEP_DAYS" =~ ^[0-9]+$ && "$AUDIT_KEEP_DAYS" -gt 0 ]]; then
    DELETED=$(mariadb -u root "$DB_NAME" -N -B -e \
        "DELETE FROM audit_log WHERE created_at < NOW() - INTERVAL $AUDIT_KEEP_DAYS DAY; SELECT ROW_COUNT();" 2>/dev/null) || \
        { echo "WARN: audit retention prune failed" >&2; DELETED=""; }
    if [[ -n "${DELETED:-}" ]]; then
        echo "audit_log: pruned ${DELETED} row(s) older than ${AUDIT_KEEP_DAYS} day(s)"
    fi
fi

# Retention: keep the newest $KEEP backups. NUL-safe find/sort/xargs so
# paths with spaces or newlines cannot delete anything unintended.
if [[ "$KEEP" -gt 0 ]]; then
    find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\0' 2>/dev/null \
        | sort -zrn \
        | tail -z -n +$((KEEP + 1)) \
        | sed -z 's/^[^ ]* //' \
        | xargs -0 -r rm -rf --
fi

echo "[$(date -Is)] backup written to $DEST (keeping $KEEP)"
