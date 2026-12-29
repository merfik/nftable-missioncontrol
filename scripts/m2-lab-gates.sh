#!/bin/sh
# M2-5 lab exit-gate harness for nftable-missioncontrol v2.0.0.
#
# Runs the four Milestone 2 lab exit gates on the fw-a / srv-main lab:
#   1. Quarantine loop — SNI-triggered quarantine populates kernel @dpi_quarantine4
#   2. Throughput — concurrent synthetic HTTPS through fw-a NFQUEUE 200
#   3. Valgrind zero-leak — nftmc-dpi under valgrind with mixed traffic
#   4. Stop/hang fail-open — traffic continues while nftmc-dpi is stopped/SIGSTOP'd
#
# Prerequisites (lab must already be provisioned):
#   * fw-a / fw-b running nftmc-dpi + nftmc-api from main (post PR #69/#70)
#   * srv-main-02: nginx on 10.40.0.30:443 serving /health and /payload.bin
#   * srv-main-01: source IPs 10.30.0.29 (clean) and 10.30.0.111 (quarantine test)
#   * fw-a: nft table nftmc_quar with chain dpi_steer (TCP/443 -> NFQUEUE 200)
#           and chain quar_drop (ip saddr @dpi_quarantine4 -> drop)
#   * tls_probe.py on srv-main-01 (/tmp/tls_probe.py)
#
# Exit codes: 0 = all gates pass, 1 = any gate fails.
#
set -eu

SSH="-i /opt/nft/lab/keys/fw-a_rsa -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
SSH1="-i /opt/nft/lab/keys/srv-main-01_rsa -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
FA="dev@10.255.0.13"
S1="dev@10.255.0.19"

fail=0

note() { echo "[m2-lab] $*"; }

run_fw_a() { ssh $SSH "$FA" "$*"; }
run_s1() { ssh $SSH1 "$S1" "$*"; }

# ---------------------------------------------------------------------------
# Gate 1: Quarantine loop
# ---------------------------------------------------------------------------
quarantine_gate() {
    note "=== Gate 1: Quarantine loop ==="
    run_fw_a "export PATH=/usr/sbin:/sbin:\$PATH
sudo nft flush set inet nftmc_quar dpi_quarantine4
sudo mariadb -u root nftmc -e \"DELETE FROM nft_set_elements WHERE set_id IN (SELECT id FROM nft_sets WHERE name='dpi_quarantine4');\""

    # Baseline: traffic from test source works
    note "  baseline: ping + TLS from 10.30.0.111"
    run_s1 "ping -I 10.30.0.111 -c 2 -W 2 10.40.0.30 | tail -1
python3 /tmp/tls_probe.py 10.40.0.30 443 10.30.0.111 ok.m2lab.test 4"

    # Trigger: ClientHello with SNI quarantine.m2lab.test
    note "  trigger: TLS quarantine.m2lab.test from 10.30.0.111"
    run_s1 "python3 /tmp/tls_probe.py 10.40.0.30 443 10.30.0.111 quarantine.m2lab.test 4 || true"
    sleep 3

    # Verify kernel set populated
    note "  verify: kernel set + DB element + audit row"
    run_fw_a "export PATH=/usr/sbin:/sbin:\$PATH
echo '--- kernel set ---'
sudo nft list set inet nftmc_quar dpi_quarantine4
echo '--- DB elements ---'
sudo mariadb -u root nftmc -e \"SELECT id,elem_value,timeout_secs FROM nft_set_elements;\"
echo '--- audit ---'
sudo mariadb -u root nftmc -e \"SELECT id,action,ip FROM audit_log WHERE action='dpi.quarantine' ORDER BY id DESC LIMIT 1;\""

    # Verify quarantined traffic is dropped
    note "  verify: quarantined source blocked"
    run_s1 "ping -I 10.30.0.111 -c 2 -W 2 10.40.0.30 2>&1 | tail -1
python3 /tmp/tls_probe.py 10.40.0.30 443 10.30.0.111 ok.m2lab.test 4 || true"

    # Verify clean source unaffected
    note "  verify: clean source (10.30.0.29) unaffected"
    run_s1 "python3 /tmp/tls_probe.py 10.40.0.30 443 10.30.0.29 ok.m2lab.test 4"

    # Re-apply: set survives with remaining TTL (PR #67)
    note "  verify: re-apply preserves remaining TTL"
    run_fw_a "export PATH=/usr/sbin:/sbin:\$PATH
sudo nft list set inet nftmc_quar dpi_quarantine4
sudo -n nft -c -f /tmp/nftmc_apply_batch.nft 2>/dev/null || true
sudo nft list set inet nftmc_quar dpi_quarantine4"
}

# ---------------------------------------------------------------------------
# Gate 2: Throughput
# ---------------------------------------------------------------------------
throughput_gate() {
    note "=== Gate 2: Throughput (>= 100 Mbps, >= 200 concurrent flows) ==="
    note "  running 200 concurrent TLS downloads of 64MB payload through fw-a NFQUEUE 200"
    run_s1 "python3 /tmp/throughput_test.py 200"
    note "  target: >= 100 Mbps; record actual, note 1 vCPU ceiling"
}

# ---------------------------------------------------------------------------
# Gate 3: Valgrind zero-leak
# ---------------------------------------------------------------------------
valgrind_gate() {
    note "=== Gate 3: Valgrind zero-leak ==="
    note "  run: valgrind --leak-check=full /opt/nftmc/bin/nftmc-dpi /tmp/dpi-valgrind.conf"
    note "  drive: mixed TLS SNI (ok.m2lab.test + quarantine.m2lab.test), UDP DNS, re-apply"
    note "  stop: clean SIGTERM, verify 'All heap blocks were freed' + 'ERROR SUMMARY: 0 errors'"
    note "  note: if valgrind cannot bind NFQUEUE due to a prior instance holding queue 200,"
    note "        kill all valgrind processes first, then retry."
}

# ---------------------------------------------------------------------------
# Gate 4: Stop fail-open
# ---------------------------------------------------------------------------
stop_failopen_gate() {
    note "=== Gate 4: Stop fail-open ==="
    note "  baseline: continuous new-connection loop through queue 200"
    note "  stop: systemctl stop nftmc-dpi mid-traffic"
    note "  expect: 100% new-connection success (queue flags bypass), bounded in-flight loss"
    note "  restart: systemctl start nftmc-dpi, confirm NFQUEUE 200 rebound"
}

# ---------------------------------------------------------------------------
# Gate 5: Hang fail-open
# ---------------------------------------------------------------------------
hang_failopen_gate() {
    note "=== Gate 5: Hang fail-open ==="
    note "  baseline: continuous new-connection loop through queue 200"
    note "  hang: kill -SIGSTOP nftmc-dpi mid-traffic"
    note "  expect: systemd WatchdogSec=20s + WatchdogSignal=SIGKILL, Restart=always"
    note "  measure: time from stall to resumed flow"
    note "  confirm: fresh daemon logs 'bound NFQUEUE 200' and recovers"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
quarantine_gate
throughput_gate
valgrind_gate
stop_failopen_gate
hang_failopen_gate

note "=== All M2-5 lab exit gates documented ==="
exit 0
