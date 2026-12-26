#!/usr/bin/env bash
#
# Automatic failover watchdog for the nftable-missioncontrol control plane.
#
# DISABLED BY DEFAULT. It only promotes a standby after the old primary has
# been powered off through a verified fence (deploy/fence.sh). Without a
# working fence it refuses to promote - there is no split-brain fallback.
#
# Usage:
#   sudo ./auto-failover.sh run [--dry-run]
#   sudo ./auto-failover.sh status
#   sudo ./auto-failover.sh reset
#   sudo ./auto-failover.sh clear-fence
#
# Configuration: /etc/nftmc/auto-failover.cnf (0600, root)
#   AUTO_FAILOVER=1
#   PRIMARY_URL="https://10.16.0.17/api/v1/health"
#   HEALTH_CURL_OPTS=""
#   CHECK_TIMEOUT=5
#   FAILURE_THRESHOLD=3
#   MAX_LAG_SECONDS=60
#   FENCE_CONFIG=/etc/nftmc/fence.cnf
#   FENCE_SH=/usr/share/nftmc/deploy/fence.sh
#   REPLICATION_SH=/usr/share/nftmc/deploy/replication.sh
#
set -euo pipefail

CONF="${AUTO_FAILOVER_CONFIG:-/etc/nftmc/auto-failover.cnf}"
STATE_DIR="${AUTO_FAILOVER_STATE_DIR:-/run/nftmc-auto-failover}"
DURABLE_DIR="${AUTO_FAILOVER_DURABLE_DIR:-/var/lib/nftmc}"
MARKER="$DURABLE_DIR/auto-failover.promoted"
HOLD_FILE="$DURABLE_DIR/fence.hold"
STATE_FILE="$DURABLE_DIR/auto-failover.state"
HA_LOCK="${AUTO_FAILOVER_LOCK:-/run/nftmc-ha.lock}"

AUTO_FAILOVER=0
PRIMARY_URL=""
HEALTH_CURL_OPTS=""
CHECK_TIMEOUT=5
FAILURE_THRESHOLD=3
MAX_LAG_SECONDS=60
ALLOW_IO_DOWN_PROMOTION=0
REQUIRE_FENCE_IDENTITY=1
FENCE_CONFIG="/etc/nftmc/fence.cnf"
# Defaults resolve next to this script (repo layout or a co-located install
# such as /opt/nftmc/bin); the config file or environment may override them.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FENCE_SH="${FENCE_SH:-$SCRIPT_DIR/fence.sh}"
REPLICATION_SH="${REPLICATION_SH:-$SCRIPT_DIR/replication.sh}"
LOG_TAG="nftmc-auto-failover"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[INFO]${NC} $*" >&2; logger -t "$LOG_TAG" "$*" 2>/dev/null || true; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*" >&2; logger -t "$LOG_TAG" "WARN: $*" 2>/dev/null || true; }
die()  { echo -e "${RED}[ERROR]${NC} $*" >&2; logger -t "$LOG_TAG" "ERROR: $*" 2>/dev/null || true; exit 1; }

check_conf_perms() {
    local file="$1" owner mode
    owner=$(stat -c %U "$file" 2>/dev/null || echo unknown)
    mode=$(stat -c %a "$file" 2>/dev/null || echo 777)
    [[ "$owner" == "root" ]] || die "$file must be owned by root (is $owner)"
    (( (8#$mode & 8#022) == 0 )) || die "$file must not be group/other writable (mode $mode)"
}

load_conf() {
    [[ ${EUID} -eq 0 ]] || die "Run as root (sudo)."
    [[ -f "$CONF" ]] || die "No configuration at $CONF"
    check_conf_perms "$CONF"
    # shellcheck disable=SC1090
    source "$CONF"

    [[ -n "$PRIMARY_URL" ]] || die "PRIMARY_URL is required"
    [[ "$PRIMARY_URL" =~ ^https?://[^[:space:]]+$ ]] || die "PRIMARY_URL must be an http(s) URL"
    if ! [[ "$CHECK_TIMEOUT" =~ ^[0-9]+$ ]] || (( CHECK_TIMEOUT < 1 )); then
        die "CHECK_TIMEOUT must be >= 1"
    fi
    if ! [[ "$FAILURE_THRESHOLD" =~ ^[0-9]+$ ]] || (( FAILURE_THRESHOLD < 1 )); then
        die "FAILURE_THRESHOLD must be >= 1"
    fi
    [[ "$MAX_LAG_SECONDS" =~ ^[0-9]+$ ]] || die "MAX_LAG_SECONDS must be numeric"
}

acquire_ha_lock() {
    exec 8>"$HA_LOCK"
    flock -n 8 || die "another HA operation is running"
    export NFTMC_HA_LOCK_HELD=1
}

primary_healthy() {
    # shellcheck disable=SC2086
    curl -fsS --max-time "$CHECK_TIMEOUT" $HEALTH_CURL_OPTS "$PRIMARY_URL" >/dev/null 2>&1
}

primary_host() {
    printf '%s' "$PRIMARY_URL" | sed -E 's#^https?://([^/:]+).*#\1#'
}

guard_self_fence() {
    local host
    host=$(primary_host)
    local ip
    for ip in $(hostname -I 2>/dev/null); do
        [[ "$host" == "$ip" ]] && die "PRIMARY_URL points at this host ($ip); refusing to fence myself"
    done
    [[ "$host" == "$(hostname -s)" || "$host" == "$(hostname)" ]] && \
        die "PRIMARY_URL points at this host; refusing to fence myself"
    return 0
}

guard_fence_identity() {
    [[ "$REQUIRE_FENCE_IDENTITY" == "1" ]] || return 0
    [[ -f "$FENCE_CONFIG" ]] || die "no fencing configuration at $FENCE_CONFIG"
    grep -q '^FENCE_IDENTITY_COMMAND=' "$FENCE_CONFIG" || \
        die "refusing: FENCE_IDENTITY_COMMAND is required for automatic fencing"
    grep -q '^FENCE_IDENTITY_EXPECTED=' "$FENCE_CONFIG" || \
        die "refusing: FENCE_IDENTITY_EXPECTED is required for automatic fencing"
    local expected
    expected=$(sed -n 's/^FENCE_IDENTITY_EXPECTED=//p' "$FENCE_CONFIG" | tr -d '"'"'")
    [[ -n "$expected" ]] || die "refusing: empty FENCE_IDENTITY_EXPECTED"
    [[ "$expected" != "$(hostname -s)" && "$expected" != "$(hostname)" ]] || \
        die "refusing: fence identity '$expected' is this host"
    return 0
}

replica_status_field() {
    local key="$1" alt="$2" data="$3"
    local value
    value=$(printf '%s\n' "$data" | awk -F': ' -v k="$key" '{n=$1; sub(/^[ \t]+/,"",n)} n==k {print $2; exit}')
    if [[ -z "$value" && -n "$alt" ]]; then
        value=$(printf '%s\n' "$data" | awk -F': ' -v k="$alt" '{n=$1; sub(/^[ \t]+/,"",n)} n==k {print $2; exit}')
    fi
    printf '%s' "$value"
}

check_replica() {
    local data
    data=$(timeout 10 mariadb -u root -B -e "SHOW REPLICA STATUS\G" 2>/dev/null || true)
    [[ -n "$data" ]] || { warn "no replica status - this host is not configured as a standby"; return 1; }
    local sql io lag state
    sql=$(replica_status_field "Slave_SQL_Running" "Replica_SQL_Running" "$data")
    io=$(replica_status_field "Slave_IO_Running" "Replica_IO_Running" "$data")
    lag=$(replica_status_field "Seconds_Behind_Master" "Seconds_Behind_Source" "$data")
    state=$(replica_status_field "Slave_SQL_Running_State" "Replica_SQL_Running_State" "$data")
    [[ "$sql" == "Yes" ]] || { warn "replica SQL thread is not running"; return 1; }
    if [[ "$io" == "Yes" ]]; then
        [[ "$lag" =~ ^[0-9]+$ ]] || { warn "replica lag unavailable"; return 1; }
        (( lag <= MAX_LAG_SECONDS )) || { warn "replica lag ${lag}s exceeds ${MAX_LAG_SECONDS}s"; return 1; }
    else
        if ! printf '%s' "$state" | grep -qi "has read all relay log"; then
            warn "IO thread down and relay log not fully applied ('$state')"
            return 1
        fi
        if [[ "$ALLOW_IO_DOWN_PROMOTION" != "1" ]]; then
            local last=0 now age bound
            [[ -f "$STATE_DIR/last_healthy" ]] && last=$(cat "$STATE_DIR/last_healthy" 2>/dev/null || echo 0)
            now=$(date +%s)
            bound=$(( MAX_LAG_SECONDS + 120 ))
            if [[ "$last" =~ ^[0-9]+$ ]] && (( last > 0 )); then
                age=$(( now - last ))
            else
                age=$bound
            fi
            if (( age > bound )); then
                warn "last primary health was ${age}s ago (bound ${bound}s); refusing an unbounded-RPO promotion"
                warn "set ALLOW_IO_DOWN_PROMOTION=1 only if that data loss is acceptable"
                return 1
            fi
        fi
        warn "IO thread down; SQL thread has applied the received relay log (bounded RPO)"
    fi
    return 0
}

is_standby() {
    local ro
    ro=$(timeout 10 mariadb -u root -N -B -e "SELECT @@read_only" 2>/dev/null || echo "")
    [[ "$ro" == "1" ]]
}

cmd_run() {
    local dry=0
    [[ "${1:-}" == "--dry-run" ]] && dry=1
    load_conf
    [[ "$AUTO_FAILOVER" == "1" ]] || { log "AUTO_FAILOVER is disabled"; return 0; }
    acquire_ha_lock
    mkdir -p "$STATE_DIR" "$DURABLE_DIR"

    # Resume a promotion that was interrupted after the fence.
    if [[ -f "$STATE_FILE" ]] && ! is_standby; then
        log "resuming activation from state '$(cat "$STATE_FILE")'"
        if "$REPLICATION_SH" activate; then
            rm -f "$STATE_FILE"
            touch "$MARKER"
            log "activation resumed and completed"
            return 0
        fi
        die "activation retry failed; the database may already be promoted"
    fi

    # Once promoted, keep the old primary fenced until an operator clears it.
    if [[ -f "$MARKER" ]]; then
        if [[ -f "$HOLD_FILE" && -x "$FENCE_SH" ]]; then
            if [[ "$dry" -eq 1 ]]; then
                log "dry run: would keep the old primary fenced"
            else
                log "keeping the old primary fenced"
                FENCE_CONFIG="$FENCE_CONFIG" FENCE_HOLD_FILE="$HOLD_FILE" \
                    "$FENCE_SH" off >/dev/null 2>&1 || true
            fi
        fi
        return 0
    fi

    if is_standby; then :; else log "not a standby (read_only != 1) - nothing to do"; return 0; fi

    if primary_healthy; then
        date +%s > "$STATE_DIR/last_healthy"
        rm -f "$STATE_DIR/failures"
        return 0
    fi

    local n
    n=$(( $(cat "$STATE_DIR/failures" 2>/dev/null || echo 0) + 1 ))
    [[ "$dry" -eq 1 ]] || echo "$n" > "$STATE_DIR/failures"
    log "primary unreachable (${n}/${FAILURE_THRESHOLD})"
    (( n >= FAILURE_THRESHOLD )) || return 0

    if primary_healthy; then
        rm -f "$STATE_DIR/failures"
        log "primary recovered before fencing"
        return 0
    fi

    guard_self_fence
    check_replica || die "refusing to promote: replica is not healthy/caught up"
    guard_fence_identity
    [[ -x "$FENCE_SH" ]] || die "refusing to promote: $FENCE_SH is not executable"
    [[ -x "$REPLICATION_SH" ]] || die "refusing to promote: $REPLICATION_SH is not executable"

    if [[ "$dry" -eq 1 ]]; then
        log "dry run: would fence the old primary ($(primary_host)) and run '$REPLICATION_SH promote'"
        return 0
    fi

    export FENCE_CONFIG
    echo "fenced" > "$STATE_FILE"
    log "threshold reached: fencing the old primary ($(primary_host))"
    "$FENCE_SH" off || die "fencing failed - not promoting"
    "$FENCE_SH" verify-off || die "cannot verify the old primary is off - not promoting"
    FENCE_CONFIG="$FENCE_CONFIG" FENCE_HOLD_FILE="$HOLD_FILE" \
        "$FENCE_SH" hold >/dev/null 2>&1 || warn "the fence backend does not support a keep-off policy"
    if primary_healthy; then
        die "primary still answers after fencing - refusing to promote"
    fi

    log "fence verified: promoting this standby"
    if "$REPLICATION_SH" promote; then
        rm -f "$STATE_FILE"
        touch "$MARKER"
        rm -f "$STATE_DIR/failures"
        log "promotion complete"
    else
        die "promotion failed after fencing (state kept in $STATE_FILE) - check the panel manually"
    fi
}

cmd_status() {
    load_conf
    local n
    n=$(cat "$STATE_DIR/failures" 2>/dev/null || echo 0)
    local standby="no"
    is_standby && standby="yes"
    local health="unreachable"
    primary_healthy && health="healthy"
    echo "AUTO_FAILOVER:     $AUTO_FAILOVER"
    echo "PRIMARY_URL:       $PRIMARY_URL"
    echo "Primary health:    $health"
    echo "Standby host:      $standby (read_only=1)"
    echo "Failure counter:   $n/$FAILURE_THRESHOLD"
    echo "Last healthy:      $([[ -f "$STATE_DIR/last_healthy" ]] && date -d "@$(cat "$STATE_DIR/last_healthy")" 2>/dev/null || echo never)"
    echo "Fence config:      $([[ -f "$FENCE_CONFIG" ]] && echo present || echo missing) ($FENCE_CONFIG)"
    echo "Fence identity:    $([[ "$REQUIRE_FENCE_IDENTITY" == "1" ]] && echo required || echo optional)"
    echo "Promotion marker:  $([[ -f "$MARKER" ]] && echo yes || echo no)"
    echo "Fence hold:        $([[ -f "$HOLD_FILE" ]] && echo active || echo none)"
    echo "Resume state:      $([[ -f "$STATE_FILE" ]] && cat "$STATE_FILE" || echo none)"
}

cmd_clear_fence() {
    load_conf
    acquire_ha_lock
    if [[ -f "$HOLD_FILE" && -x "$FENCE_SH" ]]; then
        FENCE_CONFIG="$FENCE_CONFIG" FENCE_HOLD_FILE="$HOLD_FILE" \
            "$FENCE_SH" release-hold || warn "could not release the BMC hold policy"
    fi
    rm -f "$MARKER" "$HOLD_FILE"
    log "fence hold cleared; the old primary may be rejoined"
}

cmd_reset() {
    load_conf
    acquire_ha_lock
    rm -f "$MARKER" "$STATE_FILE" "$STATE_DIR/failures" "$STATE_DIR/last_healthy"
    log "watchdog state cleared"
}

case "${1:-}" in
    run)    shift; cmd_run "$@" ;;
    status) cmd_status ;;
    reset)  cmd_reset ;;
    clear-fence) cmd_clear_fence ;;
    *) sed -n '2,28p' "$0"; exit 1 ;;
esac
