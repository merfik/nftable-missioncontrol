-- SPDX-License-Identifier: MIT
-- Migration: v1.2.0 DPI system-owned sets (ROADMAP-2.0 Milestone 2). Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v16_dpi_system_sets.sql

-- Sets owned by nftmc itself (the nftmc-dpi quarantine feedback loop manages
-- @dpi_quarantine4 / @dpi_quarantine6) are tagged here. System-owned sets are
-- excluded from tenant exports (transfer documents), set diffs, rollouts and
-- rollbacks; the tenant set API refuses to mutate them; they get their own
-- audit trail and a read-only API view (GET .../sets?system=true). The names
-- dpi_quarantine4 / dpi_quarantine6 are reserved even for tenant sets.
-- Empty string = tenant-owned (default).
ALTER TABLE nft_sets
  ADD COLUMN IF NOT EXISTS system_owned VARCHAR(32) NOT NULL DEFAULT '' AFTER timeout_secs;
