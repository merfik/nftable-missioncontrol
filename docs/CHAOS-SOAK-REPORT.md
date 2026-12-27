# v1.0.0 HA chaos & soak report (TEMPLATE)

> Status: **not yet run** — this template is published with the v1.0.0 release
> and must be filled in from a tier3-dc lab run before the HA gate is signed
> off. The SLO and procedure are defined in
> [FAILOVER-SLO.md](FAILOVER-SLO.md); tooling is
> `deploy/auto-failover.sh`, `fence.sh`, `replication.sh`, `vip.sh` and
> `deploy/failover-probe.sh`.

## Environment

| Item | Value |
|------|-------|
| Lab / harness | tier3-dc (dc3lab-mc) |
| Panel VM | _hostname / IP_ |
| Nodes enrolled | _count / names_ |
| nftables version | _nft --version_ |
| nftmc-api version | _nftmc-api --version_ |
| Replication mode | _async / sync / semi-sync_ |
| Auto-failover | _enabled (fence-gated)_ |
| Probe command | _exact failover-probe.sh invocation_ |
| Soak duration | _e.g. 24 h_ |

## SLO results

| Objective | Target | Measured | Pass? |
|-----------|--------|----------|-------|
| Re-logins during failover | 0 | _n_ | ☐ |
| Max API interruption | ≤ 10 s | _n s_ | ☐ |
| Terminal reconnect | ≤ 30 s | _n s_ | ☐ |
| Split-brain events | 0 | _n_ | ☐ |
| Duplicate / lost writes | 0 | _n_ | ☐ |

Attach `failover-probe.jsonl` files (one per scenario) and the summary lines.

## Chaos matrix

### Scenario 1 — promote after verified fence + power-cut
- Steps: _fence primary, power-cut, verify fence, promote_
- Outcome: _promoted / refused_
- SLO deltas: _max_gap, relogins, split-brain, write-diff_
- Logs: _fence.sh / auto-failover.sh excerpts_

### Scenario 2 — refuse promotion when fencing fails
- Steps: _induce fence failure, attempt promote_
- Outcome: _promotion refused / (incorrectly) promoted_
- SLO deltas: …

### Scenario 3 — primary alive but isolated (partition)
- Steps: _cut network, keep primary up_
- Outcome: _primary fenced/demoted, VIP moved / split-brain_
- SLO deltas: …

### Scenario 4 — returning old primary stays fenced
- Steps: _restore old primary after promotion_
- Outcome: _stays fenced until manual rejoin / auto-resumed_
- SLO deltas: …

## Soak metrics

| Metric | Start | End | Notes |
|--------|-------|-----|-------|
| API RSS (KB) | | | stability over soak |
| API open FDs | | | leak check |
| terminal_sessions rows | | | audit accuracy |
| rollouts completed | | | periodic rollout cadence |
| feed syncs ok/failed | | | feed fetch cadence |
| audit_log rows / chain valid | | | `--audit-verify` on export |

## Write-audit diff

```bash
# before the matrix
sudo mariadb -u root nftmc -e "SELECT COUNT(*), MAX(id) FROM audit_log;"
# after the matrix: compare counts and verify the chain export end-to-end
sudo ./deploy/failover-probe.sh … --out /tmp/probe.jsonl
nftmc-api --audit-verify export.jsonl export.sig /etc/nftmc/audit-signing.pub
```

Result: _zero duplicate / lost writes confirmed / discrepancies_

## Sign-off

- [ ] All four scenarios meet every SLO row
- [ ] Soak shows stable RSS/FD and accurate audit rows
- [ ] Probe JSONL + logs attached
- [ ] Reviewed by: _name_, date: _date_

**Gate decision:** _PASS / FAIL_ — _release blocker notes_
