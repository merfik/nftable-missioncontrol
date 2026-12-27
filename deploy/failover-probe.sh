#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Synthetic failover probe for the v1.0.0 HA gate (docs/FAILOVER-SLO.md).
#
# Polls the panel's deep health endpoint on an interval, records latency and
# availability to a JSONL file, and verifies that an authenticated session
# survives the whole window without re-login. Enforces the SLO:
#   - max gap between consecutive successful polls <= --max-gap (default 10s)
#   - zero re-logins (a 401 on the session endpoint is a failure)
#
# Usage:
#   sudo ./deploy/failover-probe.sh --url https://nftmc-panel \
#       --interval 1 --duration 300 --user admin --password "$PW" \
#       --out /tmp/failover-probe.jsonl
set -euo pipefail

URL="https://localhost"
INTERVAL=1
DURATION=300
USER="admin"
PASSWORD=""
OUT="/tmp/failover-probe.jsonl"
MAX_GAP=10
TLS_INSECURE=0

usage() { grep '^# ' "$0" | sed 's/^# //'; exit 1; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --url) URL="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --duration) DURATION="$2"; shift 2 ;;
        --user) USER="$2"; shift 2 ;;
        --password) PASSWORD="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --max-gap) MAX_GAP="$2"; shift 2 ;;
        --insecure) TLS_INSECURE=1; shift ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1" >&2; usage ;;
    esac
done
[[ -n "$PASSWORD" ]] || { echo "--password required" >&2; exit 1; }

CURL_OPTS=(-sS -m 5 -o /dev/null -w '%{http_code} %{time_total}')
[[ $TLS_INSECURE -eq 1 ]] && CURL_OPTS+=(-k)

log() { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }

# Login once; the session token must survive the whole window.
TOKEN=$(curl -sS -m 5 ${TLS_INSECURE:+-k} -X POST "$URL/api/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"$USER\",\"password\":\"$PASSWORD\"}" \
    | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[[ -n "$TOKEN" ]] || { echo "login failed" >&2; exit 1; }
log "logged in as $USER; probing $URL every ${INTERVAL}s for ${DURATION}s"

: > "$OUT"
START=$(date +%s)
END=$((START + DURATION))
FAILURES=0
RELOGINS=0
MAX_GAP_OBS=0
LAST_OK=$(date +%s.%N)
TICK=0

while :; do
    NOW=$(date +%s)
    (( NOW >= END )) && break
    TICK=$((TICK + 1))
    TS=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)

    # Availability: deep health (no auth).
    read -r CODE LATENCY <<<"$(curl "${CURL_OPTS[@]}" "$URL/health/deep" || echo "000 0")"
    OK=0
    if [[ "$CODE" == "200" ]]; then OK=1; fi

    # Session survival: authenticated endpoint; 401 means the session died.
    SESS=$(curl -sS -m 5 ${TLS_INSECURE:+-k} -o /dev/null -w '%{http_code}' \
        -H "Authorization: Bearer $TOKEN" "$URL/api/v1/auth/me" || echo "000")
    SESS_OK=0
    if [[ "$SESS" == "200" ]]; then SESS_OK=1
    elif [[ "$SESS" == "401" ]]; then RELOGINS=$((RELOGINS + 1)); fi

    NOWS=$(date +%s.%N)
    # Gap = time since the last successful poll. Update the maximum on EVERY
    # tick (not just successes): during an outage this grows, and an outage
    # still in progress when the probe ends is captured as the final gap.
    GAP=$(awk -v a="$NOWS" -v b="$LAST_OK" 'BEGIN{printf "%.3f", a-b}')
    if (( $(awk -v g="$GAP" -v m="$MAX_GAP_OBS" 'BEGIN{print (g>m)?1:0}') )); then
        MAX_GAP_OBS=$GAP
    fi
    if (( OK == 1 && SESS_OK == 1 )); then
        LAST_OK=$NOWS
    else
        FAILURES=$((FAILURES + 1))
    fi

    printf '{"ts":"%s","tick":%d,"health":%s,"session":%s,"ok":%d,"latency":%s,"gap":%s}\n' \
        "$TS" "$TICK" "$CODE" "$SESS" "$((OK && SESS_OK))" "$LATENCY" "$GAP" >> "$OUT"

    sleep "$INTERVAL"
done

# Trailing outage: if the last polls were failing, the gap since the last
# success keeps growing until the probe ends; report it explicitly.
ENDS=$(date +%s.%N)
TRAILING=$(awk -v a="$ENDS" -v b="$LAST_OK" 'BEGIN{printf "%.3f", a-b}')
DOWN_AT_END=0
if (( $(awk -v g="$TRAILING" -v m="$INTERVAL" 'BEGIN{print (g>m*1.5+2)?1:0}') )); then
    DOWN_AT_END=1
fi

log "probe finished: $TICK ticks, $FAILURES failed, $RELOGINS re-logins, max_gap=${MAX_GAP_OBS}s"
if (( DOWN_AT_END )); then
    log "WARNING: probe ended while the service was still down (trailing outage ${TRAILING}s)"
fi
printf '%s\n' "{\"summary\":{\"ticks\":$TICK,\"failures\":$FAILURES,\"relogins\":$RELOGINS,\"max_gap_s\":$MAX_GAP_OBS,\"slo_max_gap_s\":$MAX_GAP,\"down_at_end\":$DOWN_AT_END,\"trailing_outage_s\":$TRAILING}}" >> "$OUT"

VIOLATION=0
if (( $(awk -v g="$MAX_GAP_OBS" -v m="$MAX_GAP" 'BEGIN{print (g>m)?1:0}') )); then
    echo "SLO VIOLATION: max gap ${MAX_GAP_OBS}s > ${MAX_GAP}s" >&2
    VIOLATION=1
fi
if (( RELOGINS > 0 )); then
    echo "SLO VIOLATION: $RELOGINS re-login(s); sessions must survive" >&2
    VIOLATION=1
fi
if (( VIOLATION )); then exit 1; fi
log "SLO met: max_gap=${MAX_GAP_OBS}s <= ${MAX_GAP}s, relogins=0"
