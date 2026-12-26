-- SPDX-License-Identifier: MIT
-- Migration: record the client IP in the audit trail. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v3_audit_ip.sql

ALTER TABLE audit_log
  ADD COLUMN IF NOT EXISTS ip VARCHAR(45) NULL AFTER target_id;
