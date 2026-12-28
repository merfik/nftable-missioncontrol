#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Webhook SSRF-protection smoke test.
#
# Verifies that the alert-channel API rejects webhook targets that are not
# https:// or that point at loopback / link-local addresses, and that the API
# remains healthy afterwards (regression test for the webhook SSRF fixes and
# for C-02, where webhook delivery could crash the API).
#
# Requires: a running nftmc-api on its Unix socket with MariaDB and an admin
# token in NFTMC_TOKEN.
#
set -euo pipefail

SOCK="${NFTMC_SOCK:-/run/nftmc/nftmc.sock}"
API_BASE="http://localhost/api/v1"

RED='\033[0;31m'; GREEN='\033[0;32m'; NC='\033[0m'
pass() { echo -e "${GREEN}[PASS]${NC} $*"; }
fail() { echo -e "${RED}[FAIL]${NC} $*" >&2; exit 1; }

TOKEN="${NFTMC_TOKEN:-}"
if [[ -z "$TOKEN" ]]; then
    echo "SKIP: set NFTMC_TOKEN to run webhook smoke test"
    exit 0
fi

curl_sock() {
    curl -sS --unix-socket "$SOCK" -H "Authorization: Bearer $TOKEN" "$@"
}

check_rejected() {
    local name="$1" target="$2"
    local body code
    code=$(curl_sock -o /tmp/nftmc-webhook-smoke.out -w "%{http_code}" \
        -H "Content-Type: application/json" \
        -X POST "$API_BASE/alert-channels" \
        -d "{\"name\":\"$name\",\"kind\":\"webhook\",\"target\":\"$target\"}")
    body=$(cat /tmp/nftmc-webhook-smoke.out)
    [[ "$code" == "400" ]] || fail "$name: expected HTTP 400 for '$target', got $code ($body)"
}

# Plain HTTP is never allowed for webhook delivery.
check_rejected "smoke-webhook-http" "http://127.0.0.1:19876/hook"
# HTTPS to loopback, link-local metadata service, and IPv6 loopback must be
# blocked by the SSRF validator.
check_rejected "smoke-webhook-loopback" "https://127.0.0.1:19876/hook"
check_rejected "smoke-webhook-metadata" "https://169.254.169.254/latest/meta-data/"
check_rejected "smoke-webhook-ipv6" "https://[::1]:19876/hook"
rm -f /tmp/nftmc-webhook-smoke.out

BODY=$(curl_sock "$API_BASE/alert-channels")
if echo "$BODY" | grep -q 'smoke-webhook-'; then
    fail "a smoke-webhook channel was unexpectedly created"
fi

CODE=$(curl_sock -o /dev/null -w "%{http_code}" "$API_BASE/health")
[[ "$CODE" == "200" ]] || fail "API unhealthy after webhook validation ($CODE)"

pass "webhook SSRF protection: http/loopback/link-local targets rejected, API healthy (C-02 regression)"
