-- SPDX-License-Identifier: MIT
-- Migration: multiple sessions per user + session metadata. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v4_sessions.sql
--
-- Note: uniq_sessions_user backs the user_id foreign key, so the replacement
-- index must exist before the unique index is dropped.

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip VARCHAR(45) NULL AFTER tenant_id;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent VARCHAR(255) NULL AFTER ip;
ALTER TABLE sessions ADD INDEX IF NOT EXISTS idx_sessions_user (user_id);
ALTER TABLE sessions ADD INDEX IF NOT EXISTS idx_sessions_expires (expires_at);
ALTER TABLE sessions DROP INDEX IF EXISTS uniq_sessions_user;
