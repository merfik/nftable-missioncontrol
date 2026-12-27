# Failover SLO and chaos-matrix gate (v1.0.0)

This document defines the **service-level objective measured before the v1.0.0
HA gate** and the exact procedure used to prove it on the tier3-dc lab. The
automatic failover tooling (`deploy/auto-failover.sh`, `fence.sh`,
`replication.sh`, `vip.sh`) is **opt-in and fence-gated**; nothing promotes a
secondary unless fencing is verified first.

## SLO (set before the gate)

| # | Objective | Target | Measured by |
|---|-----------|--------|-------------|
| 1 | Browser sessions survive a failover **without re-login** | 0 re-logins per scenario | probe session cookie still valid after promotion |
| 2 | Bounded API interruption | **≤ 10 s** of consecutive failed/unavailable polls | `deploy/failover-probe.sh` max success gap |
| 3 | WebSocket terminals reconnect | reconnect within **30 s** | terminal client backoff + probe WS tick |
| 4 | Zero split-brain | 0 scenarios with two writable primaries | promotion only after verified fence; audit/VIP check |
| 5 | Zero duplicate / lost writes | 0 write-audit diffs across the window | pre/post `audit_log` hash-chain diff |

Interruption target **N = 10 seconds**. The probe treats a poll as failed when
`/health/deep` is unreachable, non-200, or reports `db:unavailable`; the SLO
fails if the gap between two consecutive successful polls exceeds 10 s.

Because objective 1 requires sessions to survive, the probe **must not** be
allowed to silently re-login: a 401 after the initial login is a scenario
failure, not a recoverable event. (If a future design accepts re-login, this
becomes an explicit retry/reconnect deliverable and the target changes.)

## Measurement harness

`deploy/failover-probe.sh` runs a synthetic probe loop:

```bash
sudo ./deploy/failover-probe.sh \
    --url https://nftmc-panel \
    --interval 1 --duration 300 \
    --user admin --password "$PW" \
    --out /tmp/failover-probe.jsonl
```

Each tick appends `{ts, status, latency_ms, ok}` to the JSONL output and keeps
a session token in memory. At the end it prints and enforces:

- `max_gap_s` — longest run of consecutive failed polls (must be ≤ 10)
- `failures` — total failed polls
- `relogins` — must be 0 (sessions survived)
- exit status non-zero when any SLO is violated

Run the probe **continuously across the whole chaos matrix**, not just around
each event, so gaps are attributed to the correct scenario.

## Chaos matrix (four scenarios)

Each scenario runs the probe for the full window and records the outcome
against the SLO table above.

1. **Promote after verified fence + power-cut** — fence the primary
   (`fence.sh`), power-cut it, confirm the fence, then promote. Expect:
   promotion succeeds, `max_gap_s ≤ 10`, `relogins = 0`, no split-brain.
2. **Refuse promotion when fencing fails** — make fencing fail (e.g. block the
   fence path); `auto-failover.sh` must **refuse** to promote. Expect: no
   promotion, primary remains authoritative, no duplicate writes.
3. **Primary alive but isolated (partition)** — cut the network between primary
   and secondaries while the primary stays up. Expect: the isolated primary is
   fenced/ demoted (VIP moves), no split-brain, `relogins = 0`.
4. **Returning old primary stays fenced** — restore the old primary after
   promotion. Expect: it does **not** auto-resume as primary; it stays fenced
   until manually rejoined; no duplicate writes.

## Pass criteria

The v1.0.0 HA gate passes only when **all four scenarios** meet every SLO row
and the published chaos/soak report (`docs/CHAOS-SOAK-REPORT.md`) shows:

- `max_gap_s ≤ 10` in every window
- `relogins = 0` in every window
- zero split-brain and zero write-audit diffs
- terminal reconnect ≤ 30 s observed at least once per scenario

Results, probe JSONL files and the fence/promotion logs are attached to the
report. Any breach is a release blocker.
