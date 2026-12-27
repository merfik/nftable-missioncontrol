#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Regression test for replication.sh's vip_control().
#
# Bug: vip_control() silently returned 0 whenever vip.sh was not co-located
# with replication.sh. When a VIP was configured that meant a promotion could
# complete (database writable, API up) while the VIP never moved, leaving
# clients pointed at the dead primary with no indication anything was wrong.
#
# The corrected behaviour this test pins down:
#   - VIP configured + vip.sh missing    -> warn, vip.sh NOT invoked
#   - no VIP configured + vip.sh missing -> silent no-op (pure replication)
#   - vip.sh present + VIP configured    -> vip.sh invoked
#   - vip.sh present + no VIP + action!=set-priority -> vip.sh NOT invoked
#   - vip.sh present + no VIP + set-priority          -> vip.sh invoked
#
# Each case copies replication.sh into a throwaway directory (so SCRIPT_DIR
# and the vip.sh lookup are fully controlled), sources it, and calls
# vip_control() in a subshell. No root and no /etc access required.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC="$REPO_ROOT/deploy/replication.sh"
[[ -f "$SRC" ]] || { echo "cannot find $SRC" >&2; exit 1; }

PASS=0
FAIL=0
pass() { echo "ok - $1"; PASS=$((PASS + 1)); }
fail() { echo "not ok - $1"; FAIL=$((FAIL + 1)); }

# run_case <action> <with_vip_sh:0|1> <with_vip_cnf:0|1>
# Populates CASE_OUT / CASE_RC / CASE_CALLED for the parent to assert on.
run_case() {
    local action="$1" with_vip_sh="$2" with_vip_cnf="$3"
    local tmp rc=0
    tmp="$(mktemp -d)"
    cp "$SRC" "$tmp/replication.sh"
    if [[ "$with_vip_sh" == "1" ]]; then
        {
            echo '#!/usr/bin/env bash'
            echo "echo invoked >> '$tmp/marker'"
        } > "$tmp/vip.sh"
        chmod +x "$tmp/vip.sh"
    fi
    [[ "$with_vip_cnf" == "1" ]] && : > "$tmp/vip.cnf"

    (
        # shellcheck disable=SC1091
        source "$tmp/replication.sh"
        # VIP_CONF is read by vip_control() from the sourced script.
        # shellcheck disable=SC2034
        VIP_CONF="$tmp/vip.cnf"
        vip_control "$action"
    ) > "$tmp/stdout" 2>&1 || rc=$?

    CASE_OUT="$(cat "$tmp/stdout")"
    CASE_RC="$rc"
    CASE_CALLED="no"
    [[ -f "$tmp/marker" ]] && CASE_CALLED="yes"
    rm -rf "$tmp"
}

# 1. VIP configured but vip.sh missing -> must warn and not invoke vip.sh.
run_case activate 0 1
if [[ "$CASE_RC" == "0" && "$CASE_CALLED" == "no" && "$CASE_OUT" == *"SKIPPED"* ]]; then
    pass "vip.sh missing + VIP configured warns and skips (exit 0)"
else
    fail "vip.sh missing + VIP configured warns and skips (rc=$CASE_RC called=$CASE_CALLED out=$CASE_OUT)"
fi

# 2. No VIP configured and vip.sh missing -> silent no-op (pure replication).
run_case activate 0 0
if [[ "$CASE_RC" == "0" && "$CASE_CALLED" == "no" && -z "$CASE_OUT" ]]; then
    pass "vip.sh missing + no VIP is a silent no-op"
else
    fail "vip.sh missing + no VIP is a silent no-op (rc=$CASE_RC called=$CASE_CALLED out=$CASE_OUT)"
fi

# 3. vip.sh present + VIP configured -> vip.sh is invoked.
run_case activate 1 1
if [[ "$CASE_RC" == "0" && "$CASE_CALLED" == "yes" && "$CASE_OUT" != *"SKIPPED"* ]]; then
    pass "vip.sh present + VIP configured invokes vip.sh"
else
    fail "vip.sh present + VIP configured invokes vip.sh (rc=$CASE_RC called=$CASE_CALLED out=$CASE_OUT)"
fi

# 4. vip.sh present + no VIP + non-set-priority action -> not invoked.
run_case activate 1 0
if [[ "$CASE_RC" == "0" && "$CASE_CALLED" == "no" ]]; then
    pass "vip.sh present + no VIP skips non-set-priority action"
else
    fail "vip.sh present + no VIP skips non-set-priority action (rc=$CASE_RC called=$CASE_CALLED)"
fi

# 5. vip.sh present + no VIP + set-priority -> still invoked (priority is set
#    before the VIP exists on a freshly initialized standby).
run_case set-priority 1 0
if [[ "$CASE_RC" == "0" && "$CASE_CALLED" == "yes" ]]; then
    pass "vip.sh present + no VIP still invokes vip.sh for set-priority"
else
    fail "vip.sh present + no VIP still invokes vip.sh for set-priority (rc=$CASE_RC called=$CASE_CALLED)"
fi

echo "1..$((PASS + FAIL))"
echo "# pass=$PASS fail=$FAIL"
[[ "$FAIL" == "0" ]] || exit 1
exit 0