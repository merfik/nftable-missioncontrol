-- SPDX-License-Identifier: MIT
-- Migration: add hybrid AST/raw columns to nft_rules (idempotent where possible)
-- Run against the nftmc database, e.g.:
--   sudo mysql nftmc < deploy/migrate_v2_rules_columns.sql

ALTER TABLE nft_rules
  ADD COLUMN IF NOT EXISTS expr_raw TEXT NULL AFTER expr,
  ADD COLUMN IF NOT EXISTS expr_version INT NOT NULL DEFAULT 1 AFTER expr_raw,
  ADD COLUMN IF NOT EXISTS render_error TEXT NULL AFTER expr_version;
