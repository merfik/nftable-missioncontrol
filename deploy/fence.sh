#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Power fencing for control-plane promotion.
#
# A standby must never be promoted until the old primary is confirmed powered
# off. This script performs the fence and verifies the result. It is called by
# `replication.sh promote` before the database is promoted.
#
# Usage:
#   sudo ./deploy/fence.sh status
#   sudo ./deploy/fence.sh off
#   sudo ./deploy/fence.sh on
#   sudo ./deploy/fence.sh verify-off
#   sudo ./deploy/fence.sh hold          # best-effort keep-off policy
#   sudo ./deploy/fence.sh release-hold
#   sudo ./deploy/fence.sh check
#
# Configuration: /etc/nftmc/fence.cnf (0600, root), or FENCE_CONFIG=<path>.
#
#   FENCE_METHOD=command|redfish|ipmi
#   FENCE_TIMEOUT=30
#
#   # command backend: %ACTION% is replaced by status|off|on
#   FENCE_COMMAND="/opt/qemu/lab/fence-vm.sh 1 %ACTION%"
#
#   # optional identity guard, run before any power action
#   FENCE_IDENTITY_COMMAND="curl -s .../redfish/v1/Systems/1 | ...hostname"
#   FENCE_IDENTITY_EXPECTED="node1-bmc"
#
#   # redfish
#   FENCE_REDFISH_URL="https://bmc.example"
#   FENCE_REDFISH_SYSTEM="1"
#   FENCE_REDFISH_USER="admin"
#   FENCE_REDFISH_PASSWORD="..."
#   FENCE_REDFISH_INSECURE=1        # self-signed BMC certificate
#
#   # ipmi (ipmitool)
#   FENCE_IPMI_HOST="192.168.1.50"
#   FENCE_IPMI_PORT="623"          # optional, for emulated BMCs
#   FENCE_IPMI_USER="admin"
#   FENCE_IPMI_PASSWORD="..."
#   FENCE_IPMI_INTERFACE="lanplus"
#
set -euo pipefail

CONF="${FENCE_CONFIG:-/etc/nftmc/fence.cnf}"
HA_LOCK="/run/nftmc-ha.lock"
HOLD_FILE="${FENCE_HOLD_FILE:-/var/lib/nftmc/fence.hold}"

FENCE_METHOD=""
FENCE_TIMEOUT="30"
FENCE_COMMAND=""
FENCE_IDENTITY_COMMAND=""
FENCE_IDENTITY_EXPECTED=""
FENCE_REDFISH_URL=""
FENCE_REDFISH_SYSTEM="1"
FENCE_REDFISH_USER=""
FENCE_REDFISH_PASSWORD=""
FENCE_REDFISH_INSECURE="0"
FENCE_IPMI_HOST=""
FENCE_IPMI_PORT=""
FENCE_IPMI_USER=""
FENCE_IPMI_PASSWORD=""
FENCE_IPMI_INTERFACE="lanplus"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die()  { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

check_conf_perms() {
    local file="$1" owner mode
    owner=$(stat -c %U "$file" 2>/dev/null || echo unknown)
    mode=$(stat -c %a "$file" 2>/dev/null || echo 777)
    [[ "$owner" == "root" ]] || die "$file must be owned by root (is $owner)"
    (( (8#$mode & 8#022) == 0 )) || die "$file must not be group/other writable (mode $mode)"
}

acquire_ha_lock() {
    [[ "${NFTMC_HA_LOCK_HELD:-0}" == "1" ]] && return 0
    exec 8>"$HA_LOCK"
    flock -n 8 || die "another HA operation is running"
    export NFTMC_HA_LOCK_HELD=1
}

load_conf() {
    [[ ${EUID} -eq 0 ]] || die "Run as root (sudo)."
    [[ -f "$CONF" ]] || die "No fencing configuration at $CONF"
    [[ ! -L "$CONF" ]] || die "$CONF must not be a symlink"
    check_conf_perms "$CONF"
    # shellcheck disable=SC1090
    source "$CONF"
    [[ -n "$FENCE_METHOD" ]] || die "FENCE_METHOD is not set in $CONF"
    [[ "$FENCE_TIMEOUT" =~ ^[0-9]+$ ]] || die "FENCE_TIMEOUT must be numeric"
    case "$FENCE_METHOD" in
        command) [[ -n "$FENCE_COMMAND" ]] || die "FENCE_COMMAND is required" ;;
        redfish)
            [[ -n "$FENCE_REDFISH_URL" && -n "$FENCE_REDFISH_USER" ]] || \
                die "FENCE_REDFISH_URL and FENCE_REDFISH_USER are required" ;;
        ipmi)
            [[ -n "$FENCE_IPMI_HOST" && -n "$FENCE_IPMI_USER" ]] || \
                die "FENCE_IPMI_HOST and FENCE_IPMI_USER are required" ;;
        *) die "Unknown FENCE_METHOD: $FENCE_METHOD" ;;
    esac
}

check_identity() {
    [[ -n "$FENCE_IDENTITY_COMMAND" ]] || return 0
    local actual
    actual=$(eval "$FENCE_IDENTITY_COMMAND" 2>/dev/null || true)
    [[ "$actual" == "$FENCE_IDENTITY_EXPECTED" ]] || \
        die "BMC identity mismatch (got '$actual', expected '$FENCE_IDENTITY_EXPECTED'); refusing to fence"
}

run_command_backend() {
    local action="$1"
    [[ -n "$FENCE_COMMAND" ]] || die "FENCE_COMMAND is not set"
    local cmd="${FENCE_COMMAND//%ACTION%/$action}"
    timeout "$FENCE_TIMEOUT" bash -c "$cmd"
}

redfish_curl() {
    local method="$1" url="$2" data="${3:-}"
    local cfg
    cfg=$(mktemp) || die "mktemp failed"
    chmod 0600 "$cfg"
    local user_esc pass_esc
    user_esc=$(printf '%s' "$FENCE_REDFISH_USER" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
    pass_esc=$(printf '%s' "$FENCE_REDFISH_PASSWORD" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
    printf 'user = "%s:%s"\n' "$user_esc" "$pass_esc" > "$cfg"

    local args=(--config "$cfg" -sS --max-time "$FENCE_TIMEOUT"
        -H 'Content-Type: application/json' -X "$method")
    if [[ "$FENCE_REDFISH_INSECURE" == "1" ]]; then
        args+=(-k)
        warn "Redfish TLS verification DISABLED (FENCE_REDFISH_INSECURE=1) - BMC traffic can be intercepted"
    fi
    [[ -n "$data" ]] && args+=(-d "$data")
    local out rc=0
    out=$(curl "${args[@]}" "$url") || rc=$?
    rm -f "$cfg"
    printf '%s' "$out"
    return "$rc"
}

redfish_status() {
    local out
    out=$(redfish_curl GET "${FENCE_REDFISH_URL%/}/redfish/v1/Systems/${FENCE_REDFISH_SYSTEM}") || \
        die "Redfish power query failed"
    local power
    power=$(printf '%s' "$out" | grep -o '"PowerState"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')
    case "$power" in
        On) echo on ;;
        Off) echo off ;;
        *) echo unknown ;;
    esac
}

redfish_action() {
    local reset="$1"
    redfish_curl POST \
        "${FENCE_REDFISH_URL%/}/redfish/v1/Systems/${FENCE_REDFISH_SYSTEM}/Actions/ComputerSystem.Reset" \
        "{\"ResetType\":\"${reset}\"}" >/dev/null || die "Redfish reset failed"
}

ipmi() {
    command -v ipmitool >/dev/null || die "ipmitool is not installed"
    local port_args=()
    [[ -n "$FENCE_IPMI_PORT" ]] && port_args=(-p "$FENCE_IPMI_PORT")
    IPMI_PASSWORD="$FENCE_IPMI_PASSWORD" ipmitool \
        -I "$FENCE_IPMI_INTERFACE" -H "$FENCE_IPMI_HOST" "${port_args[@]}" \
        -N 2 -R 1 -U "$FENCE_IPMI_USER" -E "$@"
}

ipmi_status() {
    local out
    out=$(ipmi chassis power status 2>/dev/null) || die "IPMI power query failed"
    case "$out" in
        *" on"*) echo on ;;
        *" off"*) echo off ;;
        *) echo unknown ;;
    esac
}

power_status() {
    case "$FENCE_METHOD" in
        command) run_command_backend status ;;
        redfish) redfish_status ;;
        ipmi) ipmi_status ;;
        *) die "Unknown FENCE_METHOD: $FENCE_METHOD" ;;
    esac
}

power_off() {
    local state
    state=$(power_status 2>/dev/null || echo unknown)
    if [[ "$state" == "off" ]]; then
        log "Already powered off"
        return 0
    fi
    case "$FENCE_METHOD" in
        command) run_command_backend off ;;
        redfish) redfish_action ForceOff ;;
        ipmi) ipmi chassis power off >/dev/null 2>&1 || true ;;
    esac
}

power_on() {
    case "$FENCE_METHOD" in
        command) run_command_backend on ;;
        redfish) redfish_action On ;;
        ipmi) ipmi chassis power on >/dev/null 2>&1 || true ;;
    esac
}

verify_off() {
    local deadline=$((SECONDS + FENCE_TIMEOUT))
    while (( SECONDS < deadline )); do
        if [[ "$(power_status 2>/dev/null || true)" == "off" ]]; then
            log "Fence verified: target is powered off"
            return 0
        fi
        sleep 2
    done
    die "Target did not power off within ${FENCE_TIMEOUT}s"
}

power_hold() {
    install -d -m 0700 "$(dirname "$HOLD_FILE")"
    local detail="method=${FENCE_METHOD}"
    case "$FENCE_METHOD" in
        command)
            if run_command_backend hold >/dev/null 2>&1; then detail+=" command=hold";
            else warn "command backend does not support a hold action"; fi ;;
        ipmi)
            if ipmi chassis policy always-off >/dev/null 2>&1; then detail+=" policy=always-off";
            else warn "BMC rejected the always-off power policy"; fi ;;
        redfish)
            if redfish_curl PATCH "${FENCE_REDFISH_URL%/}/redfish/v1/Systems/${FENCE_REDFISH_SYSTEM}" \
                    '{"PowerRestorePolicy":"Off"}' >/dev/null 2>&1; then detail+=" policy=Off";
            else warn "BMC rejected the Redfish PowerRestorePolicy"; fi ;;
    esac
    printf '%s %s\n' "$(date -Is)" "$detail" > "$HOLD_FILE"
    chmod 0600 "$HOLD_FILE"
    log "Fence hold recorded ($detail)"
}

power_release_hold() {
    case "$FENCE_METHOD" in
        command) run_command_backend release >/dev/null 2>&1 || true ;;
        ipmi) ipmi chassis policy previous >/dev/null 2>&1 || warn "could not restore the BMC power policy" ;;
        redfish)
            redfish_curl PATCH "${FENCE_REDFISH_URL%/}/redfish/v1/Systems/${FENCE_REDFISH_SYSTEM}" \
                '{"PowerRestorePolicy":"LastState"}' >/dev/null 2>&1 || \
                warn "could not restore the Redfish PowerRestorePolicy" ;;
    esac
    rm -f "$HOLD_FILE"
    log "Fence hold released"
}

cmd_check() {
    log "Fence configuration: method=$FENCE_METHOD timeout=${FENCE_TIMEOUT}s"
    check_identity
    local state
    state=$(power_status)
    log "Target power state: $state"
    [[ "$state" == "off" ]] || warn "Target is '$state'; a fence would power it off"
}

case "${1:-}" in
    status)
        load_conf; check_identity; power_status ;;
    off|on)
        load_conf; acquire_ha_lock; check_identity
        if [[ "$1" == "off" ]]; then power_off; verify_off; else power_on; fi ;;
    verify-off)
        load_conf; check_identity; verify_off ;;
    hold)
        load_conf; acquire_ha_lock; power_hold ;;
    release-hold)
        load_conf; acquire_ha_lock; power_release_hold ;;
    check)
        load_conf; cmd_check ;;
    *)
        sed -n '2,50p' "$0"
        exit 1 ;;
esac
