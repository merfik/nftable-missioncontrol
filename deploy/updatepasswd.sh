#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Change a nftable-missioncontrol user password.
#
# Usage:
#   sudo ./deploy/updatepasswd.sh [--user NAME] [--password PW | --generate]
#
# Without --password/--generate the password is read interactively.
#
set -euo pipefail

USER_NAME="admin"
PASSWORD=""
GENERATE=0
BIN="/opt/nftmc/bin/nftmc-api"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --user NAME       Account to update (default: admin)
  --password PW     New password (prefer interactive input; visible in history)
  --generate        Generate a random password and print it once
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)     USER_NAME="${2:-}"; shift 2 ;;
        --user=*)   USER_NAME="${1#*=}"; shift ;;
        --password) PASSWORD="${2:-}"; shift 2 ;;
        --password=*) PASSWORD="${1#*=}"; shift ;;
        --generate) GENERATE=1; shift ;;
        -h|--help)  usage; exit 0 ;;
        *)          die "Unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"
[[ "$USER_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || die "Invalid user name"
[[ -x "$BIN" ]] || die "nftmc-api not found at $BIN (is it installed?)"

if [[ $GENERATE -eq 1 && -z "$PASSWORD" ]]; then
    PASSWORD=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-16)
    log_warn "Generated password (shown once): $PASSWORD"
fi

if [[ -z "$PASSWORD" ]]; then
    read -r -s -p "New password for '$USER_NAME': " PASSWORD; echo
    read -r -s -p "Repeat password: " CONFIRM; echo
    [[ "$PASSWORD" == "$CONFIRM" ]] || die "Passwords do not match"
fi

[[ ${#PASSWORD} -ge 8 ]] || die "Password must be at least 8 characters"

# Pass the password on stdin: argv is world-readable via /proc/<pid>/cmdline.
HASH=$(printf '%s' "$PASSWORD" | "$BIN" --hash-password-stdin)
[[ -n "$HASH" ]] || die "Failed to hash password"

ROWS=$(mariadb -N -B -u root nftmc -e \
    "UPDATE users SET password_hash='$HASH' WHERE username='$USER_NAME'; SELECT ROW_COUNT();")
[[ "$ROWS" == "1" ]] || die "User '$USER_NAME' not found"

# Force re-login everywhere for that user.
mariadb -u root nftmc -e \
    "DELETE s FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username='$USER_NAME'"

printf '%s' "$PASSWORD" | "$BIN" --check-password-stdin "$HASH" || die "Hash self-check failed"
log_info "Password updated for '$USER_NAME' (active sessions invalidated)."
