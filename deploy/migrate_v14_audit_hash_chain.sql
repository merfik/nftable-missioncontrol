-- Migration: v1.0.0 signed/audit hash chain. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v14_audit_hash_chain.sql

-- Each audit row stores the previous row's hash so the log forms a tamper-
-- evident chain. row_hash is computed by the API (and by
-- `nftmc-api --audit-backfill` for pre-existing rows); a NULL row_hash means
-- the row has not been chained yet.
ALTER TABLE audit_log
  ADD COLUMN IF NOT EXISTS prev_hash CHAR(64) NULL AFTER diff,
  ADD COLUMN IF NOT EXISTS row_hash CHAR(64) NULL AFTER prev_hash;

ALTER TABLE audit_log
  ADD INDEX IF NOT EXISTS idx_audit_chain (id);
