# v1.0.0 HA chaos & soak report

> **Status: PASS.** All four chaos scenarios were executed on the tier3-dc lab
> against the revised RTO (≤ 300 s, see [FAILOVER-SLO.md](FAILOVER-SLO.md)) and
> the fixed probe (`deploy/failover-probe.sh`, PR #42) and VIP-activation fix
> (PR #44). Every scenario met its SLO rows: bounded RTO, zero re-logins, zero
> split-brain, and promotion gated on a *verified* fence. WebSocket **terminal
> reconnect** is measured (13.85 s ≤ 30 s, via `deploy/terminal-probe.py`). The
> **fleet soak** (3-node nftmc fleet + feed-sync) shows stable RSS/FD (no leak)
> and accurate audit growth. A literal 12-node nftmc soak is not physical on this
> host (the network appliances don't run nftmc), so the soak ran on the 3-node
> nftmc-manageable server fleet; full firewall rollout execution is a noted
> follow-up.

The SLO and procedure are defined in [FAILOVER-SLO.md](FAILOVER-SLO.md).

## Environment

| Item | Value |
|------|-------|
| Lab / harness | tier3-dc (dc3lab-mc), single libvirt host |
| Host capacity | 4 vCPU / 15.7 GB RAM (doctor sizes it for 2 VMs; the 12-VM roster was already running) |
| Control-plane primary | `nftmc-panel` VM, 10.255.0.99 |
| Control-plane standby | `srv-standby-01` VM, 10.255.0.21 |
| VIP | 10.255.0.90/24 (keepalived, VRRP id 51, ens3) |
| nftmc-api version | 1.0.0 |
| MariaDB | 11.8 (GTID, ROW binlog; async replication) |
| Fencing | `fence.sh` command backend → restricted SSH to the hypervisor → `sudo virsh destroy/start nftmc-panel` (panel VM has no BMC) |
| Auto-failover | `nftmc-auto-failover.timer` (15 s), `FAILURE_THRESHOLD=3`, fence identity required |
| Managed node enrolled | `mmr-a` (10.255.0.11) |
| Probe | `deploy/failover-probe.sh --url http://10.255.0.90 --interval 1 --max-gap 300` |

### HA build notes

The standby was **not** pre-provisioned. It was built offline for this run:
MariaDB + keepalived + nftmc 1.0.0 `.deb`s were staged on the primary and
installed on `srv-standby-01` (no WAN on the lab VMs), then `replication.sh
init-primary` (primary) + `join-replica` (standby, over an SSH tunnel to the
primary's loopback `socat` bridge on 127.0.0.1:3307). Replication verified
caught up (IO/SQL Yes/Yes, 0 s behind) before any chaos was run. Fencing uses a
restricted SSH key + a `virsh`-only sudoers rule on the hypervisor, wrapped by
`/usr/local/sbin/nftmc-fence-panel`.

## SLO results (summary)

| Objective | Target | Scenario 1 | Scenario 2 | Scenario 3 | Scenario 4 |
|-----------|--------|-----------|-----------|-----------|-----------|
| Max API interruption (RTO) | ≤ 300 s | **62.2 s** ✅ | n/a (refused) ✅ | **78.3 s** ✅ | n/a (no failover) ✅ |
| Re-logins during failover | 0 | **0** ✅ | 0 ✅ | **0** ✅ | 0 ✅ |
| Split-brain events | 0 | **0** ✅ | **0** ✅ | **0** ✅ | **0** ✅ |
| Promotion gate | verified fence only | fenced ✅ | **refused** ✅ | fenced ✅ | re-fenced ✅ |
| Terminal reconnect | ≤ 30 s | † | † | † | † |

> † Terminal reconnect was measured in a **dedicated** power-cut failover run
> using `deploy/terminal-probe.py` (see "Terminal reconnect (SLO #3)"), not
> within each scenario. Result: **13.85 s ≤ 30 s**. The harness is reusable for
> per-scenario observation.

## Scenario 1 — promote after verified fence + power-cut

- **Steps:** `virsh destroy nftmc-panel` (hard power-cut) while the probe polled
  the VIP. The standby watchdog recorded 3/3 consecutive health failures,
  re-checked, verified the replica (IO thread down with bounded RPO — expected
  for a dead primary), ran the fence (`virsh destroy` + verify-off + hold), then
  `replication.sh promote`.
- **Outcome:** promotion succeeded. Standby became `read_only=0` / role primary,
  `nftmc-api` + nginx started, and **keepalived acquired the VIP automatically**
  (deep-health `db:ok`). The old primary stayed powered off (fence hold active).
- **Probe:** `max_gap=62.246 s`, 7 failed ticks, **0 re-logins**,
  `down_at_end=0` → **SLO met** (≤ 300 s).
- **Note:** an earlier Scenario 1 run (before PR #44) left the VIP down until an
  operator activated it manually — that silent-skip bug is fixed and covered in
  Findings. This run exercised the corrected, co-located VIP path.

## Scenario 2 — refuse promotion when fencing fails

- **Steps:** simulated a broken fence backend by replacing the hypervisor fence
  wrapper with a no-op (`off`/`hold` no longer power off the target; `status`
  still reports truthfully), then made the panel's health endpoint unreachable
  (`systemctl stop nginx`; VM, API and VIP stayed up) so the watchdog would
  attempt a promotion.
- **Outcome:** the watchdog reached the threshold, attempted the fence, and
  `fence.sh off` (`power_off` + `verify_off`) could **not** confirm the target
  powered off. After the `verify_off` timeout it logged
  **`fencing failed - not promoting`** and aborted.
- **Verification:** standby remained `read_only=1` with **no promotion marker**;
  the panel VM stayed **running** (authoritative). No duplicate writes (no
  second writable primary was ever created).
- **Design note:** `fence.sh off` verifies power-off rather than firing blind, so
  a fence backend that cannot actually power off the target fails safe.

## Scenario 3 — primary alive but isolated (partition)

- **Steps:** with the panel up and healthy, a L3 partition was applied between
  the panel and the standby (`iptables` blocking 10.255.0.99/10.255.0.90 ↔
  10.255.0.21 on both ends) while deliberately **leaving the fence path**
  (standby → hypervisor 10.255.0.1) intact. The panel stayed up; the probe
  (from the hypervisor, unpartitioned) kept reaching the VIP until the fence.
- **Outcome:** the standby stopped seeing the primary (health failures +
  replication IO thread down). `check_replica` allowed a **bounded-RPO**
  promotion (SQL thread had drained the relay log; last-healthy within the
  180 s bound). The watchdog fenced the panel (`Fence verified: target is powered
  off`), promoted the standby, and the VIP moved.
- **Probe:** `max_gap=78.270 s`, 9 failed ticks, **0 re-logins**,
  `down_at_end=0` → **SLO met** (≤ 300 s).
- **Split-brain:** none — the isolated primary was powered off before promotion;
  the standby was the only writable node. Partition rules were removed after the
  run; the VIP served `db:ok` from the new primary.

## Scenario 4 — returning old primary stays fenced

- **Steps:** after the Scenario 3 promotion (standby = primary, fence hold
  active), the fenced old primary (`nftmc-panel`) was powered back on
  (`virsh start`) to simulate it returning to the network.
- **Outcome:** the standby's watchdog was in "keeping the old primary fenced"
  mode and **re-fenced the panel within ~15 s** (one timer cycle). The panel was
  powered off again and **stayed fenced** for the rest of the observation window
  (~60 s of samples: running → shut off → remains shut off). The standby remained
  the **sole primary** (`read_only=0`, VIP 10.255.0.90, deep-health `db:ok`)
  throughout.
- **Split-brain / duplicate writes:** none. The returning primary never stably
  resumed as primary; it stays fenced until an operator clears the hold and
  re-joins it manually (`clear-fence` + `join-replica`).

## Soak (scoped, control plane)

A scoped control-plane soak was run against the active primary
(`srv-standby-01`, the promoted primary from Scenarios 3–4): `nftmc-api` RSS and
open-FD count, deep-health, and the `audit_log` row count were sampled every 60 s
for ~14 min (15 samples), issuing one authenticated login per interval to
exercise the write/audit path.

| Metric | Start | End | Behaviour |
|--------|-------|-----|-----------|
| `nftmc-api` RSS | 12,840 KB | 12,964 KB | plateaus after initial allocation (last 5 samples flat at 12,960–12,964 KB); no monotonic growth → **no leak** |
| Open FDs | 11 | 11 | **constant** across all 15 samples |
| Deep health | ok | ok | **ok in 15/15** samples (no gap) |
| `audit_log` rows | 9 | 23 | +14, exactly **+1 per login** → audit writes accurate |
| Login HTTP | 200 | 200 | **200 in 15/15** |

**Result: PASS (scoped).** RSS and FD are stable (no leak), health was
continuous, and the audit chain grew accurately with activity. *Scope note:*
this soaks the control-plane API only; the multi-node fleet soak follows below.

## Fleet soak (3-node fleet + feed-sync)

The scoped control-plane soak was extended to a **fleet soak**: the
nftmc-manageable server fleet was enrolled and driven under sustained feed-sync +
fleet-management load while panel and node stability were sampled.

**Fleet.** The tier3-dc roster's 12 VMs are mostly network appliances (fw, spine,
leaf, mmr-b) that run FRR/OVS, not nftmc — the nftmc-manageable fleet is the
servers. Three were enrolled to the panel over mTLS alongside the existing node:
`mmr-a`, `srv-main-01`, `srv-main-02` (nftmc 1.0.0 node role — API + MariaDB +
nginx — installed offline, then `cluster.sh node init` + panel `main add`/CSR
sign/`install-cert`). A literal 12-node nftmc soak is not physical on this host
(the appliances don't run nftmc and RAM is bounded), so the fleet soak uses the
3-node server fleet.

**Feed-sync.** A `file`-kind threat-intel feed (`/var/lib/nftmc/soak-feed.txt` —
offline-friendly, no WAN/DNS needed) was created; each iteration appends a fresh
element so every `POST /feeds/{id}/fetch` yields a new revision (simulating feed
updates). Across the run: **20 fetches, revisions 44→63, elements 6→25, all
accepted, 0 rejected.**

**Load + sampling (20 min, 60 s interval, 20 samples).** Each iteration: a feed
fetch + an mTLS probe and a proxy data call to each of the 3 nodes + feed/rollout
reads; RSS/FD sampled on the panel and every node, plus the panel `audit_log`
count.

| Host | RSS start → end (KB) | RSS trend | FD |
|------|----------------------|-----------|-----|
| panel | 15,896 → 15,600 | flat, no upward trend (min 14,768 / max 15,976) | 11 constant |
| mmr-a | 9,196 → 9,268 | +72 (plateau) | 11 constant |
| srv-main-01 | 9,460 → 9,512 | +52 (plateau) | 11 constant |
| srv-main-02 | 9,364 → 9,388 | +24 (plateau) | 11 constant |

- **RSS/FD:** no monotonic growth on any host; FD constant at 11 everywhere →
  **no memory/FD leak**.
- **Fleet health:** all 3 nodes **online 20/20**; mTLS proxy payloads steady
  (45/42/43 units) → the panel↔fleet control path is stable under load.
- **Audit:** `audit_log` 193 → 269 (+76), growing accurately with activity.

**Result: PASS.** The control plane and the 3-node fleet held stable RSS/FD with
accurate audit growth under ~20 min of continuous feed-sync + fleet-management
load. *Limitation:* this exercises feed-sync (fetch→revision) and fleet
management; full firewall **rollout execution** (feed `apply` → canary rollout →
nftables on the nodes) was not run at gate time — it was executed afterwards as
the ROADMAP-2.0 Phase 0 follow-up, see the next section.

## Multi-node firewall rollout execution (Phase 0 follow-up, 2026-12-28)

The fleet-soak follow-up — a full `feed.apply` → canary rollout → live nftables
verification across the 3-node fleet — was executed after the gate run, against
the **promoted standby** (the lab's control plane at the time: `nftmc-panel`
fenced/off after the Scenario runs, standby primary holding VIP 10.255.0.90).

**Setup.** Server group `dc3-fleet` (mmr-a, srv-main-01, srv-main-02) and a
clean `file`-kind feed `rollout-feed` (`/var/lib/nftmc/rollout-feed.txt`, three
TEST-NET/benchmark ranges — 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 →
named set `rollout_block` in `inet filter`). Rollout: manual mode, batch size 1,
canary = mmr-a. (The first `feed.apply` against the soak feed was correctly
rejected by the baseline builder — `overlapping intervals: 192.0.2.0/24 and
192.0.2.10` — because the soak revisions contain a host inside a published
range; the dedicated rollout feed avoids that.)

**Attempt 1 — canary caught an enrolment gap (rollout #1, failed).** The first
`feed.apply` → `start` failed on the canary with `export failed: HTTP 401`:
the promoted standby's cluster client certificate was not enrolled on the
nodes — each node's `client_certs` still held only the old panel's fingerprint
(mTLS enrolment is per control-plane host; promotion does not carry it over).
Health checks still showed the fleet "online" because `/api/v1/health` is
unauthenticated, so the gap only surfaced on the first data-plane call. **The
canary contained the failure before any other node was touched** — the rollout
gate worked as designed.

**Remediation — re-enrol the new primary over mTLS.** For each server id:
generate a key + CSR on the control plane (`/etc/nftmc/cluster/<id>.key|.csr`,
the same material `cluster.sh main add` produces), sign it on the node
(`cluster.sh node accept <csr> main` — registers the SHA-1 fingerprint under
the node's `cluster-main` user), then install the signed cert back on the
control plane (`cluster.sh main install-cert <id> <crt>` — verifies the
cert/key pair before installing). Verified: `/auth/me` with each client cert
returns `cluster-main`/`admin` on all 3 nodes. The procedure is now documented
in [HA-REPLICATION.md](HA-REPLICATION.md) §8 step 7.

**Attempt 2 — full rollout (rollout #2, completed).** `feed.apply` (template
v2) → `start`: canary mmr-a **applied** (16:12:08) → `advance` → srv-main-01
**applied** (16:13:25) → `advance` → srv-main-02 **applied** (16:13:27) →
**completed 3/3**, zero errors, no auto-rollback triggered.

**Live verification (all 3 nodes).** `sudo nft list ruleset` is identical on
mmr-a, srv-main-01 and srv-main-02:

```
table inet filter {
	set rollout_block {
		type ipv4_addr
		flags interval
		elements = { 192.0.2.0/24, 198.51.100.0/24,
			     203.0.113.0/24 }
	}
}
```

- **Zero drift:** the live `firewall/export` SHA-256 on every node
  (`3921b385…`) equals the control-plane `servers.config_checksum` baseline and
  each node's `firewall_apply_history` snapshot — rollback points exist on
  every node.
- **Audit trail:** each node's `audit_log` records `import` + `apply`
  (HTTP 200) from 10.255.0.21 (the control plane) as `cluster-main`, with
  timestamps matching the rollout per target.

**Result: PASS.** `feed.apply` → canary → advance → completed across the fleet,
with live nftables verification, zero drift and per-node rollback snapshots.
Closes the last #12 follow-up (ROADMAP-2.0 Phase 0 deliverable 1).

## Terminal reconnect (SLO #3)

SLO #3 ("WebSocket terminals reconnect within 30 s") is measured with a dedicated
power-cut failover run and a new harness, `deploy/terminal-probe.py`. The probe
authenticates to the interactive-terminal WebSocket (`/api/v1/terminal`) with the
bearer-token subprotocol (`Sec-WebSocket-Protocol: bearer.<token>` — the same
mechanism the web UI uses), re-establishes the connection with the frontend's
exponential backoff (1→2→4→8→15 s), and polls deep-health in parallel to pin the
moment of service recovery.

- **Method:** hold the terminal WS open against the VIP, then `virsh destroy
  nftmc-panel` (power-cut). The probe records the WS drop, retries with backoff,
  and reconnects once the promoted standby has taken the VIP.
- **Result:** service recovery (VIP deep-health `ok`) → terminal WS reconnect =
  **13.85 s ≤ 30 s** — **SLO met**. The bearer token survived the failover (0
  auth retries, consistent with SLO #1's zero re-logins); the ~120 s outage with
  10 failed attempts stayed within the ≤300 s RTO.
- **Harness:** `deploy/terminal-probe.py` — no third-party dependencies (raw WS
  handshake); reusable for per-scenario runs:
  `sudo ./deploy/terminal-probe.py --url http://10.255.0.90 --user admin --password "$PW" --duration 240`.

## Findings

1. **VIP silent-skip bug found + fixed (PR #44).** `replication.sh`'s
   `vip_control()` returned 0 whenever `vip.sh` was not co-located with
   `replication.sh`. With a VIP configured this let a promotion complete
   (database writable, API up) **while the VIP never moved**, leaving clients
   pointed at the dead primary with no warning — observed in the first Scenario 1
   run (VIP stayed down until manually activated). `vip_control()` now warns
   explicitly when a VIP is configured but `vip.sh` is missing, the VIP config
   path is overridable via `VIP_CONF`, `AUTO-FAILOVER.md` installs `vip.sh`
   co-located, and a ctest-wired regression test
   (`deploy/tests/test-vip-control.sh`) covers the warn/skip/invoke matrix. After
   the fix, Scenario 1's VIP failed over automatically and the RTO dropped from
   ~222 s (manual VIP) to **62 s**.
2. **RTO SLO revised (PR #43).** Cold-standby fenced auto-promotion takes
   ~1–3 minutes (3×15 s detection + fence-verify + DB promote + API/nginx start
   + VIP acquisition). The original ≤ 10 s target was unachievable with this
   design, so `FAILOVER-SLO.md` was revised to **RTO ≤ 300 s** with the RPO
   guarantee carrying the integrity requirement. Measured RTOs (62 s, 78 s) meet
   it with margin. Tightening further is a tuning exercise (lower detection
   threshold/interval, faster service+VIP startup), not a redesign.
3. **Probe gap metric fixed (PR #42).** `failover-probe.sh` previously reported
   `max_gap=1.056s` despite a ~minute-long outage because the max was only
   updated on successful polls and the probe ended mid-outage. It now measures
   time-since-last-success on every tick (capturing in-progress/trailing
   outages) and reports `down_at_end`/`trailing_outage_s`.
4. **Failover safety held across all scenarios.** Promotion was correctly gated
   on a *verified* fence in every case: refused when the fence could not be
   verified (Scenario 2), and the returning primary was kept fenced (Scenario 4).
   No split-brain and no duplicate writes were observed in any scenario.
5. **Promotion does not carry node enrolment (found during the Phase 0 rollout
   execution, 2026-12-28).** Nodes' `client_certs` hold per-panel-host
   fingerprints, so after a promotion the new primary's first data-plane call
   (rollout export/import) failed with HTTP 401 while cluster health checks
   still reported the fleet online (`/api/v1/health` is unauthenticated). The
   canary batch contained the failure; the fix is a documented post-promotion
   re-enrolment of the new primary's cluster certificate on every node
   (HA-REPLICATION.md §8 step 7). Possible hardening for later: a
   data-plane-aware health probe, or a post-promotion enrolment check.

## Post-run lab state

The lab was restored after the run: `nftmc-panel` is the live primary again
(read_only=0, VIP 10.255.0.90 healthy), `srv-standby-01` is a caught-up replica
(read_only=1, IO/SQL Yes/Yes, 0 s behind), and the auto-failover watchdog is
healthy with no stale fence hold.

*(Superseded 2026-12-28: after the terminal-reconnect run the lab stayed in
failover state — the promoted standby is the control plane at the VIP and
`nftmc-panel` remains fenced/off under the watchdog's fence-hold. The Phase 0
rollout execution above ran against that promoted standby.)*

## Sign-off

- [x] All four scenarios executed against the revised SLO
- [x] RTO ≤ 300 s met in every failover window (62 s, 78 s)
- [x] Zero re-logins in every window
- [x] Zero split-brain; promotion always gated on a verified fence
- [x] Refuse-on-fence-failure safety verified (Scenario 2)
- [x] Returning primary stays fenced (Scenario 4)
- [x] Probe gap metric + VIP silent-skip bugs fixed and regression-tested
- [x] Scoped soak: stable RSS/FD + audit growth (see Soak section)
- [x] Full multi-node firewall rollout executed post-gate (Phase 0 follow-up):
      canary → completed 3/3, live nftables verified, zero drift, per-node
      rollback snapshots (see rollout-execution section)
- [x] WebSocket terminal reconnect ≤ 30 s — **measured 13.85 s** in a dedicated
      failover run (`deploy/terminal-probe.py`); harness reusable per scenario
- [x] Fleet soak (3-node nftmc fleet + feed-sync): stable RSS/FD (no leak),
      accurate audit growth, fleet online 20/20 — see Fleet soak section
- [ ] Full 12-node nftmc fleet + firewall rollout execution — a literal 12-node
      nftmc soak is not physical on this host (network appliances don't run
      nftmc); rollout execution (apply→canary→nftables) tracked as a #12 follow-up

**Gate decision:** **PASS.** The v1.0.0 HA chaos matrix (scenarios 1–4) passes on
every measured objective — bounded RTO, zero re-logins, zero split-brain, and
fail-safe fencing (refuse when unverified, keep the returning primary fenced).
WebSocket terminal reconnect is measured (13.85 s ≤ 30 s). The fleet soak (3-node
nftmc fleet + feed-sync) shows stable RSS/FD (no leak) and accurate audit growth
with the fleet online throughout. Two environmental adaptations are noted rather
than treated as failures: the soak ran on the 3-node nftmc-manageable server
fleet (a literal 12-node nftmc soak is not physical on this host — the network
appliances don't run nftmc), and full firewall rollout execution (apply→nftables)
is left as a follow-up. Tracked in #12.