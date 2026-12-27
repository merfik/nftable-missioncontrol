# v1.0.0 HA chaos & soak report

> **Status: PARTIAL — gate NOT passed.** Scenario 1 was executed on the
> tier3-dc lab and the failover *mechanism* works and is safely fenced, but the
> measured interruption **violates the ≤ 10 s SLO** (cold-standby auto-promotion
> took ~2–3 minutes). Scenarios 2–4 and the soak were **not run** (work stopped
> by operator decision after Scenario 1). The probe gap metric also needs
> fixing before it can certify the SLO. See "Findings" below.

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
| Probe | `deploy/failover-probe.sh --url http://10.255.0.90 --interval 1` |

### HA build notes

The standby was **not** pre-provisioned. It was built offline for this run:
MariaDB + keepalived + nftmc 1.0.0 `.deb`s were staged on the primary and
installed on `srv-standby-01` (no WAN on the lab VMs), then `replication.sh
init-primary` (primary) + `join-replica` (standby, over an SSH tunnel to the
primary's loopback `socat` bridge on 127.0.0.1:3307). Replication verified
caught up (IO/SQL Yes/Yes, 0 s behind) and a primary write replicated before
any chaos was run. Fencing uses a restricted SSH key + a `virsh`-only sudoers
rule on the hypervisor, wrapped by `/usr/local/sbin/nftmc-fence-panel`.

## SLO results (Scenario 1 only)

| Objective | Target | Measured | Pass? |
|-----------|--------|----------|-------|
| Re-logins during failover | 0 | 0 (probe session survived) | ✅ |
| Max API interruption | ≤ 10 s | **~120–180 s** (last-healthy 08:03:44 → standby VIP/API up ~08:06–08:07) | ❌ |
| Terminal reconnect | ≤ 30 s | not measured (no terminal attached during the run) | ⬜ |
| Split-brain events | 0 | 0 (promotion only after verified fence; old primary powered off) | ✅ |
| Duplicate / lost writes | 0 | 0 observed (probe was read-only; no client writes during the window) | ✅ (limited) |

## Scenario 1 — promote after verified fence + power-cut

- **Steps:** `virsh destroy nftmc-panel` (hard power-cut). The standby watchdog
  polled the VIP `/api/v1/health/deep`, recorded 3/3 consecutive failures,
  re-checked, verified the replica was caught up (IO thread down with bounded
  RPO — expected for a dead primary), ran the fence (`virsh destroy` + verify
  off, hold recorded), then `replication.sh promote`.
- **Outcome:** promotion succeeded. Standby became `read_only=0` / role
  primary, `nftmc-api` + nginx started, keepalived acquired the VIP
  (10.255.0.90 deep-health `db:ok`). The old primary stayed powered off
  (fence hold active). **Mechanism validated.**
- **SLO deltas:** interruption ≈ 2–3 min (❌ vs ≤ 10 s); relogins 0; no
  split-brain.
- **Logs:** `nftmc-auto-failover.service` journal on the standby (failure
  counter, IO-thread bounded-RPO warning, fence hold, promotion marker);
  `/tmp/chaos1-probe.jsonl` (truncated — see probe bug).

## Scenarios 2–4 and soak — NOT RUN

Stopped by operator decision after Scenario 1:

- Scenario 2 (refuse promotion when fencing fails) — not run
- Scenario 3 (primary alive but isolated / partition) — not run
- Scenario 4 (returning old primary stays fenced) — not run
- 12-node soak (RSS/FD stability, periodic rollouts/feed syncs) — not run

## Findings

1. **RTO SLO violated.** Cold-standby fenced auto-promotion takes ~2–3 minutes
   (3×15 s detection + fence-verify + DB promote + API/nginx start + VIP
   acquisition). The ≤ 10 s objective in `FAILOVER-SLO.md` is not achievable
   with this design. Either the SLO must be revised to a realistic fenced-
   auto-failover RTO (e.g. ≤ 180 s) with the RPO guarantee carrying the
   integrity requirement, or a warmer/faster promotion path is needed.
2. **Probe gap metric is buggy.** `failover-probe.sh` reported `max_gap=1.056s`
   despite 16 failed ticks, and the JSONL truncated mid-run. The gap between
   the last success and the first success after an outage must be measured
   correctly (and the run made robust) before the probe can certify the SLO.
3. **Failover safety held.** Promotion was correctly gated on a verified fence;
   no split-brain; the returning-primary fencing path (Scenario 4) is still
   untested.

## Post-run lab state

The lab was restored after the run: the original `nftmc-panel` VM is the live
primary again (read_only=0, VIP 10.255.0.90 healthy), and `srv-standby-01` is
a caught-up replica (read_only=1, IO/SQL Yes/Yes, 0 s behind). The auto-failover
timer is stopped.

## Sign-off

- [ ] All four scenarios meet every SLO row
- [x] Scenario 1 mechanism validated (fenced, no split-brain)
- [ ] RTO SLO met — **currently FAILED (~2–3 min vs ≤ 10 s)**
- [ ] Soak shows stable RSS/FD and accurate audit rows
- [ ] Probe gap metric fixed and re-run

**Gate decision:** **FAIL** on the RTO objective (mechanism safe, too slow).
Tracked in #12; v1.0.0 HA gate remains open pending an SLO decision and the
remaining scenarios.
