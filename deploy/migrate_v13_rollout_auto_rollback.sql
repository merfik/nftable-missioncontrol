-- Migration: v0.10.0 rollout auto-rollback. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v13_rollout_auto_rollback.sql

-- When a rollout exceeds its failure budget and auto_rollback is enabled, the
-- engine automatically re-pushes each applied target's saved previous_state
-- before marking the rollout rolled_back (or failed if a rollback fails).
ALTER TABLE rollouts
  ADD COLUMN IF NOT EXISTS auto_rollback TINYINT NOT NULL DEFAULT 0 AFTER max_failures;
