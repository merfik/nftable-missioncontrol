# Threat-intel hit-count telemetry — design spike (v0.10.0)

This document records the v0.10.0 design spike for feed **hit-count
telemetry** (tracking issue #11): whether nftables can report per-element
hit counts, what polling a large set costs, and the overhead budget any
future implementation must respect.

## 1. Does nftables support per-element counters?

**No.** nftables set elements support expiration (`timeout`), flags
(`interval`, `constant`) and comments, but **not** per-element hit counters.
Attempting element-level counter syntax is a parse error:

```
# nft -c -f (stdin)
table inet spike2 {
 set s { type ipv4_addr; elements = { 1.2.3.4 counter } }
}
/dev/stdin:2:47-53: Error: missing statement in set declaration
```

Counters in nftables are **rule-level** statements (`counter`, `limit`). A
rule that matches a set (e.g. `ip saddr @blocked drop counter`) reports
**aggregate** hits for the whole rule — it cannot attribute hits to individual
set elements. Per-element hit counts are therefore not obtainable from the
kernel data plane with current nftables (verified on nft 1.1.x, Debian 13).

## 2. What can be measured instead

| Signal | Mechanism | Granularity | Cost |
|--------|-----------|-------------|------|
| Aggregate set usage | `counter` statement on rules referencing the set | per rule, not per element | ~zero (kernel) |
| Set membership drift | differential `nft -j list` polling | per element (added/removed) | polling cost (below) |
| Per-element hits | **not supported** | — | — |

Membership drift is already covered by the configuration-drift alerting
(`servers.config_checksum`); a dedicated per-element poll would duplicate it
at real cost, so it is **not** recommended as a hit-count substitute.

## 3. Polling benchmark (50k-element set)

Measured on the `mmr-a` lab node (Debian 13, nft 1.1.3, idle VM) with a
50,000-element `interval` `ipv4_addr` set:

| Command | Wall time (5 runs) | Output size |
|---------|--------------------|-------------|
| `nft -j list table inet spike` | 0.40 / 0.40 / 0.46 / 0.47 / 0.47 s | 846 KB JSON |
| `nft list table inet spike` | 0.60 / 0.55 / 0.59 s | 946 KB text |

Observations:

- JSON export is slightly faster and smaller than text at this size and is
  the only machine-readable option.
- Cost scales roughly linearly with element count; a 50k set is already
  sub-second, so a 60 s poll interval keeps overhead negligible.
- Parsing ~1 MB of JSON per poll is the dominant CPU cost; a streaming parser
  (or `jq`-free C parsing via the existing JSON library) keeps it bounded.

## 4. Overhead budget for any future telemetry

If hit/membership telemetry is added later, it must respect:

- **Poll interval ≥ 60 s** per node (panel-initiated, outbound-only proxy).
- **One `nft -j list table` per node per interval** — no per-element queries.
- **Expected response < 2 MB** at the 65536-element set cap; abort and alert
  if a single poll exceeds 2 s wall time or 50 MB RSS.
- **Aggregate rule counters preferred** over polling: they are kernel-side and
  cost nothing to read. Per-element attribution is out of scope until nftables
  adds it upstream.
- Telemetry must never block the rollout/apply path; run it on the existing
  background alert tick.

## 5. Decision for v0.10.0

- **No live per-element hit telemetry** (unsupported by nftables).
- Ship this design spike + benchmark as the operator reference.
- Recommend rule-level `counter` statements for operators who want aggregate
  set-usage visibility; document the pattern in the operator runbook.
- Revisit if upstream nftables adds set-element counters or eBPF-based
  per-element accounting becomes practical.
