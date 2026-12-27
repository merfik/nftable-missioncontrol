# Automatic failover watchdog (opt-in, disabled by default)

`deploy/auto-failover.sh` is an optional control-plane watchdog. It exists
because the project dissolved its former Community/Enterprise split: the
watchdog formerly shipped as an "enterprise overlay" is now part of the main
MIT-licensed tree.

**Automatic failover is disabled by default and stays off unless an operator
explicitly enables it.** The watchdog only promotes a standby after the old
primary has been powered off through a verified fence (`deploy/fence.sh`).
Without a working fence it refuses to promote — there is no split-brain
fallback.

## Behaviour

1. Polls `PRIMARY_URL` (the current primary's `/api/v1/health`, or
   `/api/v1/health/deep` for a database-aware check) every timer tick.
2. After `FAILURE_THRESHOLD` consecutive failures, re-checks, then verifies
   this host is a caught-up standby (`SHOW REPLICA STATUS`, lag bound,
   bounded-RPO rule for a dead IO thread).
3. Refuses to promote unless the fence config defines
   `FENCE_IDENTITY_COMMAND`/`FENCE_IDENTITY_EXPECTED` (BMC identity guard)
   and `PRIMARY_URL` does not point at this host (self-fence guard).
4. Runs `fence.sh off` + `verify-off` + `hold`, re-checks the primary is
   really unreachable, then runs `replication.sh promote`.
5. After a promotion it keeps the old primary fenced (`fence.hold`) until an
   operator runs `auto-failover.sh clear-fence` or `fence.sh release-hold`.

All operations take the shared HA lock (`/run/nftmc-ha.lock`) so the
watchdog, manual `replication.sh promote/demote` and `fence.sh` cannot
interleave.

## Installation (manual, opt-in)

```bash
# 1. Place the scripts where they will run (co-located so the default
#    FENCE_SH/REPLICATION_SH resolution works):
sudo install -m 0755 deploy/auto-failover.sh /usr/local/bin/nftmc-auto-failover
sudo install -m 0755 deploy/fence.sh deploy/replication.sh deploy/vip.sh /opt/nftmc/bin/

# 2. Configuration (0600, root-owned):
sudo install -m 0600 deploy/auto-failover.cnf.example /etc/nftmc/auto-failover.cnf
sudo $EDITOR /etc/nftmc/auto-failover.cnf   # set PRIMARY_URL, thresholds; keep AUTO_FAILOVER=0 until ready

# 3. Fence configuration is mandatory (see fence.sh header):
sudo install -m 0600 /dev/null /etc/nftmc/fence.cnf  # then fill in method + identity

# 4. Timer/service (runs every 15 s; the script no-ops while disabled):
sudo install -m 0644 deploy/nftmc-auto-failover.service deploy/nftmc-auto-failover.timer \
    /etc/systemd/system/
sudo systemctl daemon-reload
# Enable only after a dry run looks right:
sudo /usr/local/bin/nftmc-auto-failover run --dry-run
```

## Commands

```bash
sudo nftmc-auto-failover run [--dry-run]   # one watchdog cycle (timer entry point)
sudo nftmc-auto-failover status            # state, marker, hold file, last error
sudo nftmc-auto-failover reset             # clear failure counters/state
sudo nftmc-auto-failover clear-fence       # release the post-promotion fence hold
```

## Safety notes

- `REQUIRE_FENCE_IDENTITY=1` by default: automatic fencing without a BMC
  identity guard is refused.
- `ALLOW_IO_DOWN_PROMOTION=0` by default: promotion with the replica IO
  thread down is bounded by the last-known-healthy timestamp to limit RPO.
- The watchdog never touches the VIP directly; `replication.sh promote`
  drives `vip.sh set-priority`.
- Review `docs/HA-REPLICATION.md` for the manual promotion runbook and the
  STONITH/quorum caveats that still apply to automatic failover.
