-- SPDX-License-Identifier: MIT
-- Migration: TOTP (authenticator app) second factor for users. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v5_totp.sql

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(64) NULL AFTER password_hash;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled TINYINT NOT NULL DEFAULT 0 AFTER totp_secret;
