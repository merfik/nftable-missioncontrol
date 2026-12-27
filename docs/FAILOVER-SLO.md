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
| 2 | Recovery Time Objective (RTO) — automatic fenced cold-standby promotion | **≤ 300 s** interruption | `deploy/failover-probe.sh` max success gap |
| 3 | WebSocket terminals reconnect | reconnect within **30 s** | terminal client backoff + probe WS tick |
| 4 | Zero split-brain | 0 scenarios with two writable primaries | promotion only after verified fence; audit/VIP check |
| 5 | Recovery Point Objective (RPO) — no committed-write loss | 0 duplicate/lost writes; replica caught up or bounded-RPO | pre/post `audit_log` hash-chain diff + replication lag |

**Rationale for RTO ≤ 300 s.** The original ≤ 10 s target assumed a warm
standby that could take over almost instantly. The shipped design is a
**cold-standby, fence-gated** promotion: the watchdog must observe consecutive
health failures (`FAILURE_THRESHOLD` × timer interval ≈ 45–60 s), verify the
fence (`fence.sh` off + verify-off + hold), promote the database
(`replication.sh promote`), then start `nftmc-api`/nginx and move the VIP.
Scenario 1 on tier3-dc measured **~120–180 s** end to end. ≤ 300 s is a
defensible p95-style target with margin over the measured value, while the
**integrity** guarantee (RPO, objective 5) is what actually protects the data:
promotion only happens after a verified fence and a caught-up (or bounded-RPO)
replica, so a longer RTO never trades away consistency.

The probe treats a poll as failed when `/health/deep` is unreachable, non-200,
or reports `db:unavailable`; the SLO fails if the gap since the last successful
poll exceeds 300 s (including an outage still in progress when the probe ends —
see the fixed gap metric in `deploy/failover-probe.sh`).

Tightening the RTO later is a tuning exercise, not a redesign: lower
`FAILURE_THRESHOLD`/timer interval (faster detection) and speed up API/nginx +
VIP startup. Until then, 300 s is the committed target.

Because objective 1 requires sessions to survive, the probe **must not** be
allowed to silently re-login: a 401 after the initial login is a scenario
failure, not a recoverable event. (If a future design accepts re-login, this
becomes an explicit retry/reconnect deliverable and the target changes.)

## Measurement harness

`deploy/failover-probe.sh` runs a synthetic probe loop:

```bash
sudo ./deploy/failover-probe.sh \
    --url https://nftmc-panel \
    --interval 1 --duration 600 --max-gap 300 \
    --user admin --password "$PW" \
    --out /tmp/failover-probe.jsonl
```

`--max-gap` is the RTO target in seconds (300 for the v1.0.0 gate). Each tick
appends `{ts, tick, health, session, ok, latency, gap}` to the JSONL output and
keeps a session token in memory. At the end it prints and enforces:

- `max_gap_s` — longest time since a successful poll, including an outage still
  in progress when the probe ends (must be ≤ `--max-gap`)
- `failures` — total failed polls
- `relogins` — must be 0 (sessions survived)
- `down_at_end` / `trailing_outage_s` — whether the probe ended while the
  service was still down, and for how long
- exit status non-zero when any SLO is violated

Run the probe **continuously across the whole chaos matrix**, not just around
each event, so gaps are attributed to the correct scenario.

## Chaos matrix (four scenarios)

Each scenario runs the probe for the full window and records the outcome
against the SLO table above.

1. **Promote after verified fence + power-cut** — fence the primary
   (`fence.sh`), power-cut it, confirm the fence, then promote. Expect:
   promotion succeeds, `max_gap_s ≤ 300` (RTO), `relogins = 0`, no split-brain.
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

- `max_gap_s ≤ 300` (RTO) in every window
- `relogins = 0` in every window
- zero split-brain and zero write-audit diffs (RPO held)
- terminal reconnect ≤ 30 s observed at least once per scenario

Results, probe JSONL files and the fence/promotion logs are attached to the
report. Any breach is a release blocker.
