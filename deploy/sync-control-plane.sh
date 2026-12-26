#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Remote commands intentionally expand local values on the client side.
# shellcheck disable=SC2029
#
# Mirror control-plane state from the active panel to a standby host.
#
# Usage:
#   sudo ./deploy/sync-control-plane.sh [--dry-run] [--ssh-key PATH] <user@standby-host>
#   sudo ./deploy/sync-control-plane.sh [--dry-run] --dest /tmp/standby-mirror
#
# Syncs /etc/nftmc (except the host-specific replication.cnf), the web root,
# the nginx vhost and the systemd unit, then verifies a SHA-256 manifest on the
# remote host.
#
set -euo pipefail

DRY_RUN=0
DEST=""
TARGET=""
SSH_KEY=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --dest) DEST="${2:-}"; shift 2 ;;
        --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
        -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
        -*) echo "Unknown option: $1" >&2; exit 1 ;;
        *) TARGET="$1"; shift ;;
    esac
done

[[ ${EUID} -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
[[ -n "$DEST" || -n "$TARGET" ]] || { echo "Usage: $0 [--dry-run] <user@standby-host> | --dest DIR" >&2; exit 1; }
command -v rsync >/dev/null || { echo "rsync not found" >&2; exit 1; }

# Validate the SSH target: it is interpolated into ssh/scp/rsync commands.
if [[ -n "$TARGET" ]]; then
    re_target='^[A-Za-z0-9._@:%=-]+$|^\[[0-9A-Fa-f:]+\](:[0-9]+)?$'
    [[ "$TARGET" =~ $re_target ]] || { echo "Invalid target host" >&2; exit 1; }
    [[ "$TARGET" != -* ]] || { echo "Invalid target host (must not start with '-')" >&2; exit 1; }
fi
if [[ -n "$SSH_KEY" ]]; then
    [[ "$SSH_KEY" == /* && -f "$SSH_KEY" ]] || { echo "Invalid --ssh-key path" >&2; exit 1; }
    re_unsafe='[[:space:]"'"'"'\\]'
    if [[ "$SSH_KEY" =~ $re_unsafe ]]; then echo "Invalid --ssh-key path" >&2; exit 1; fi
fi
# --dest is mirrored with rsync --delete: require an absolute path and refuse
# system roots, so a typo cannot delete unrelated files.
if [[ -n "$DEST" ]]; then
    [[ "$DEST" == /* ]] || { echo "--dest must be an absolute path" >&2; exit 1; }
    DEST=$(realpath -m "$DEST")
    case "$DEST" in
        /|/bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/libx32|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var)
            echo "--dest refuses system directories (got $DEST)" >&2; exit 1 ;;
    esac
fi

GREEN='\033[0;32m'; NC='\033[0m'
log() { echo -e "${GREEN}[INFO]${NC} $*"; }

# Host-key policy: pin via NFTMC_KNOWN_HOSTS when provided; otherwise
# accept-new (TOFU) with a warning (this channel carries config and runs
# root commands on the standby).
if [[ -n "${NFTMC_KNOWN_HOSTS:-}" ]]; then
    [[ -f "$NFTMC_KNOWN_HOSTS" ]] || { echo "NFTMC_KNOWN_HOSTS not found: $NFTMC_KNOWN_HOSTS" >&2; exit 1; }
    SSH_OPTS=(-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$NFTMC_KNOWN_HOSTS")
else
    SSH_OPTS=(-o StrictHostKeyChecking=accept-new)
    log "SSH host keys are accepted on first use (TOFU); set NFTMC_KNOWN_HOSTS to pin them"
fi
[[ -n "$SSH_KEY" ]] && SSH_OPTS+=(-i "$SSH_KEY")
RSYNC_SSH="ssh ${SSH_OPTS[*]}"

REMOTE_SUDO=""
if [[ -n "$TARGET" && "$TARGET" != root@* ]]; then REMOTE_SUDO="sudo "; fi
RSYNC_PATH="rsync"
[[ -n "$REMOTE_SUDO" ]] && RSYNC_PATH="sudo rsync"

RSYNC=(rsync -a --checksum --delete --itemize-changes --rsync-path="$RSYNC_PATH")
[[ $DRY_RUN -eq 1 ]] && RSYNC+=(--dry-run --verbose)
# Host-specific key material and state must NOT be mirrored to the standby:
# it would overwrite the standby's own identity and --delete would remove
# standby-local files. Anchored to the /etc/nftmc transfer root.
EXCLUDES=(--exclude 'replication.cnf' --exclude 'vip.cnf' --exclude '*.sock' --exclude '*.pid'
          --exclude '/cluster/' --exclude '/mtls/' --exclude '/tls/'
          --exclude '/fence.cnf' --exclude '/backups/')

sync_path() {
    local src="$1" rel="$2"
    if [[ -n "$DEST" ]]; then
        local dst="$DEST/$rel"
        [[ $DRY_RUN -eq 1 ]] || mkdir -p "$dst"
        "${RSYNC[@]}" "${EXCLUDES[@]}" "$src" "$dst"
    else
        "${RSYNC[@]}" "${EXCLUDES[@]}" -e "$RSYNC_SSH" "$src" "$TARGET:/$rel"
    fi
}

log "Syncing control-plane state$([[ $DRY_RUN -eq 1 ]] && echo ' (dry run)')"
sync_path /etc/nftmc/ etc/nftmc/
sync_path /var/www/html/nftmc/ var/www/html/nftmc/
sync_path /etc/nginx/sites-available/nftmc etc/nginx/sites-available/nftmc
sync_path /etc/systemd/system/nftmc-api.service etc/systemd/system/nftmc-api.service

if [[ -n "$DEST" ]]; then
    if [[ $DRY_RUN -eq 1 ]]; then log "Dry run complete"; else log "Local mirror written to $DEST"; fi
    exit 0
fi
[[ $DRY_RUN -eq 1 ]] && { log "Dry run complete"; exit 0; }

log "Verifying remote checksums..."
MANIFEST=$(mktemp)
trap 'rm -f "$MANIFEST"' EXIT
(
    cd /
    find etc/nftmc var/www/html/nftmc etc/nginx/sites-available/nftmc \
         etc/systemd/system/nftmc-api.service -type f \
         ! -name 'replication.cnf' ! -name 'vip.cnf' ! -name 'fence.cnf' \
         ! -name '*.sock' ! -name '*.pid' \
         ! -path 'etc/nftmc/cluster/*' ! -path 'etc/nftmc/mtls/*' ! -path 'etc/nftmc/tls/*' \
         -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum
) > "$MANIFEST"
# Unpredictable remote name (the old PID-based name was guessable).
REMOTE_MANIFEST="/tmp/nftmc-manifest.$(openssl rand -hex 8)"
scp -q "${SSH_OPTS[@]}" "$MANIFEST" "$TARGET:$REMOTE_MANIFEST"
if ssh "${SSH_OPTS[@]}" "$TARGET" "cd / && ${REMOTE_SUDO}sha256sum -c '$REMOTE_MANIFEST' >/dev/null; rc=\$?; ${REMOTE_SUDO}rm -f '$REMOTE_MANIFEST'; exit \$rc"; then
    log "Standby matches the primary ($(wc -l < "$MANIFEST") files)"
else
    echo "Checksum verification failed on $TARGET" >&2
    exit 1
fi
