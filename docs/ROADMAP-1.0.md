# Roadmap to v1.0.0

Status as of **v1.0.0** (2026-12-27). This roadmap tracks the milestones up to
the v1.0.0 GA release; the HA chaos/soak gate passed on tier3-dc (see
[CHAOS-SOAK-REPORT.md](CHAOS-SOAK-REPORT.md)). every milestone has an explicit validation
gate run against the [dc3lab-mc](https://github.com/merfik/dc3lab-mc) lab
harness (tier3-dc unless noted). Tracking issues and detailed tasks live in the
[issue tracker](https://github.com/merfik/nftable-missioncontrol/issues) and
the repository Milestones.

Already shipped in v0.8.0 and **not** repeated below:

- Clean public v0.8.0 release with verified tarball artifact
- Post-install fixes (`MYSQL_NO_DATA` handling, strict `Content-Length`,
  `verify.sh` login check)
- Structured AST rule renderer + raw-override path (`expr` / `expr_raw` /
  `render_error` schema, `/render` preview endpoint, `nft -c` dry-run before
  apply) and the per-module static-lib split — see
  [ROADMAP-AST.md](ROADMAP-AST.md) for the design; the remaining piece is
  first-class named sets
- Cluster groups (`server_groups`) and canary rollouts with manual
  pause / abort / rollback
- Opt-in, fence-gated automatic failover tooling (`deploy/auto-failover.sh`,
  `fence.sh`, `replication.sh`) — disabled by default

Shipped in v0.8.1:

- GitHub Actions CI (build, `ctest`, `bash -n`, `shellcheck`, JS syntax)
- JSON integer serialization (plain digits, never exponential notation)
- Adversarial cluster endpoint / fingerprint / proxy-allowlist tests
- Prepared-statement binding crash fix (16 integer-ID call sites)
- README screenshots

Shipped in v0.9.0:

- First-class named nftables sets: storage/revisions, AST `@set` references,
  renderer, apply/reconcile/rollback, backup/rollout support, CRUD API and
  minimal UI
- Named-set hardening and deterministic fuzz tests
- Web terminal paste/framing/close hardening (bracketed paste, fragmented
  messages, PTY backlog, CLOSE status codes)

Shipped in v0.9.5:

- Threat-intel feed core: storage/revisions, SSRF-safe fetchers, pure parser
  with never-block filtering, admin CRUD/fetch/revision/rollback API,
  rollout apply through the canary rollout engine, tenant allowlists,
  domain resolver feeds and provider connectors (Spamhaus DROP, abuse.ch
  Auth-Key) plus a minimal Feeds UI

Shipped in v0.10.0:

- Feed operations: rollout auto-rollback on failure budget, Feed Manager UI
  polish (enable/disable, freshness/error badges, revision deltas), hit-count
  telemetry design spike + 50k benchmark and the threat-intel operator
  runbook

Shipped in v1.0.0:

- Native Debian 13 `.deb` packaging, hash-chained + signed audit exports,
  version-gated migration runner with pre-upgrade backup, failover SLO +
  chaos/probe tooling, feed parser fuzz + security sign-off, and
  documentation reconciliation. The 12-node chaos matrix + soak gate is
  defined and pending a tier3-dc lab run.

---

## v0.8.1 — Patch: CI gate and quick fixes

**Status:** shipped 2026-12-26.

**Goal:** put an automated gate in place before larger work, and clear the
small known defects.

- GitHub Actions CI: build + `ctest` + `bash -n` + `shellcheck` on push/PR
  ([#3](https://github.com/merfik/nftable-missioncontrol/issues/3))
- JSON integers serialize as plain digits, never exponential notation
  ([#1](https://github.com/merfik/nftable-missioncontrol/issues/1))
- Finish cluster validation tests: proxy suffix allowlist and certificate
  fingerprint adversarial cases (existing `test_cluster.c` already covers
  endpoint validation, proxy targets and RBAC)
  ([#4](https://github.com/merfik/nftable-missioncontrol/issues/4))
- Fix or allowlist `shellcheck` findings surfaced by CI
- Optional: UI screenshots / demo in the README
  ([#2](https://github.com/merfik/nftable-missioncontrol/issues/2))

**Validation gate:** GitHub Actions green on `main` (build, all `ctest` suites,
shellcheck). `deploy/verify.sh` passes on a lab panel VM with an enrolled node
(see `docs/integration/nftmc.md` in dc3lab-mc). `verify.sh` needs a live
panel + node, so it runs on the lab, not in hosted CI.

---

## v0.9.0 — Named sets and full set AST

**Status:** shipped 2026-12-27.

**Goal:** make nftables sets first-class objects across the API, database,
renderer, apply/rollback path and rollout engine. The existing AST renderer
only supports inline anonymous sets (`{"set": [...]}`); named sets with
dedicated definitions, element management and revisions do not exist yet.

Design and decomposition: issue
[#5](https://github.com/merfik/nftable-missioncontrol/issues/5) (RFC).

- Database migration: named set definitions (table, name, type, flags,
  interval/timeout, revision) and element storage
- AST schema: set-definition node, `@set` references, validation/allowlist
  for names, types, timeouts, element formats and maximum element count
- Apply/reconcile: render set definitions before chains/rules; incremental
  element diffs with dry-run preview; snapshot and rollback support
- Backup/restore and rollout engine support for sets
- Hardening: malformed CIDR / element corpus, fuzz tests, `render_error`
  attribution for set failures
- Terminal paste/ANSI hardening
  ([#6](https://github.com/merfik/nftable-missioncontrol/issues/6))

**Validation gate:** unit/golden/fuzz tests + `nft -c -f` validation of every
rendered set; create → preview → dry-run → apply → rollback exercised on a
panel with enrolled nodes; existing firewall rule CRUD and AST behaviour
unchanged.

---

## v0.9.5 — Threat-intel core

**Status:** shipped 2026-12-27 (auto-rollback deferred to v0.10.0).

**Goal:** ingest external threat-intel feeds and distribute the resulting IP
sets through the existing group/canary rollout mechanism. The panel fetches,
validates and stores feeds; nodes receive sets over the existing outbound-only
mTLS proxy — no node egress and no agent required.

- Feed connectors: Spamhaus DROP/EDROP, Abuse.ch Feodo/URLhaus (auth
  credentials configurable), custom URL and local file feeds. Verify each
  provider's current terms of service and authentication requirements before
  implementation; make attribution/credentials configurable.
- Fetcher hardening (feeds are untrusted input): HTTPS only, block
  private/link-local targets (SSRF guard), redirect/size/time limits,
  conditional GET (`ETag` / `If-Modified-Since`), IPv4 + IPv6, dedup, element
  caps, fuzz-tested parsers
- Domain-to-IP resolver: explicit refresh/TTL policy; labelled lower-trust
  than IP feeds because shared/CDN addresses can over-block
- Database: feeds, revisions, element snapshots; **keep last good revision**
  when a fetch fails (never apply an empty set on error); revision pinning
  and rollback
- Apply through existing node-group rollouts; built-in **never-block
  allowlist** protecting management/OOB/loopback ranges from a feed containing
  our own addresses
- Feed Manager UI; auto-rollback on failure threshold (or defer auto-rollback
  to v0.10.0 if needed)

**Validation gate on tier3-dc:** 50k+ CIDRs across enrolled nodes; mid-rollout
`net-drop` / `power-cut` / `link-down` via `fault.sh` verifies circuit breakers
and recovery; simulated fetch failure keeps the last good revision; never-block
allowlist holds; RSS/memory caps asserted on 512 MB–1 GB node VMs.

---

## v0.10.0 — Feed operations and telemetry

**Status:** shipped 2026-12-27.

**Goal:** finish the operational surface around threat intel.

- Feed Manager polish: revision history, diffs, enable/disable, freshness and
  error visibility
- Hit-count telemetry: first verify nftables per-element counter support and
  polling cost at 50k elements (differential `nft -j` polling vs rule-level
  counters) and set an overhead budget
- Auto-rollback on failure threshold, if not landed in v0.9.5
- Threat-intel operator documentation and runbook

**Validation gate:** UI end-to-end flow; telemetry overhead benchmark on
50k-element sets; rollback drill.

---

## v1.0.0 — GA

**Status:** software released 2026-12-27; HA chaos/soak gate pending a
tier3-dc lab run (see docs/FAILOVER-SLO.md and docs/CHAOS-SOAK-REPORT.md).

**Goal:** production-ready packaging, auditability, upgrades and chaos-tested
HA.

- Native Debian 13 `.deb` packaging verified and documented
  ([#7](https://github.com/merfik/nftable-missioncontrol/issues/7))
- Signed audit-log exports: hash-chained audit rows (migration + backfill),
  JSONL/CSV export, detached signature (Ed25519 or RSA via OpenSSL), `verify`
  CLI and key-handling documentation (on-host keys protect against database
  tampering, not host compromise)
- Upgrade path: version-gated migration runner, pre-upgrade backup, `UPGRADE`
  documentation and an automated v0.8.0 → v1.0.0 upgrade test
- HA failover chaos matrix (auto-failover is opt-in and fence-gated): promote
  after verified fence + power-cut; refuse promotion when fencing fails; no
  split-brain when the primary is alive but isolated; returning old primary
  stays fenced
- Soak on the 12-node tier3-dc lab with defined duration and metrics (RSS/FD
  stability, periodic rollouts/feed syncs); lab prerequisites: enrol all nodes
  and raise RAM for node VMs that run the nftmc node role
- Define the failover SLO before the gate: browser sessions survive without
  re-login, bounded API interruption (≤ N seconds, set in the milestone
  issue), WebSocket terminals reconnect, zero split-brain and zero duplicate
  writes — measured by a synthetic probe loop plus audit diff. If truly zero
  dropped requests is required, add an explicit retry/reconnect deliverable
  to this milestone.
- Documentation cleanup: reconcile `PLAN.md` status with the shipped
  replication/auto-failover scripts; publish the chaos/soak report
- Security sign-off: fuzz feed parsers, set/AST renderer and review Debian
  maintainer scripts and audit-signing key handling

**Validation gate:** 12-node tier3-dc soak + four-scenario failover matrix pass
against the defined SLO, with published results.

---

## Milestone map

| Milestone | Scope | Issues |
|---|---|---|
| v0.8.1 | CI, JSON int fix, cluster tests, shellcheck | tracking [#8](https://github.com/merfik/nftable-missioncontrol/issues/8) · [#1](https://github.com/merfik/nftable-missioncontrol/issues/1) [#2](https://github.com/merfik/nftable-missioncontrol/issues/2) [#3](https://github.com/merfik/nftable-missioncontrol/issues/3) [#4](https://github.com/merfik/nftable-missioncontrol/issues/4) |
| v0.9.0 | Named sets AST/storage/apply/rollback (+ #6 terminal hardening) | tracking [#9](https://github.com/merfik/nftable-missioncontrol/issues/9) · RFC [#5](https://github.com/merfik/nftable-missioncontrol/issues/5) · [#6](https://github.com/merfik/nftable-missioncontrol/issues/6) |
| v0.9.5 | Threat-intel core: feeds, resolver, revisions, gated rollouts | tracking [#10](https://github.com/merfik/nftable-missioncontrol/issues/10) |
| v0.10.0 | Feed Manager UI, hit-count telemetry, auto-rollback | tracking [#11](https://github.com/merfik/nftable-missioncontrol/issues/11) |
| v1.0.0 | `.deb`, signed audit exports, upgrade path, chaos-tested HA, soak | tracking [#12](https://github.com/merfik/nftable-missioncontrol/issues/12) · [#7](https://github.com/merfik/nftable-missioncontrol/issues/7) |
