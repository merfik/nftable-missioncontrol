-- Migration: v1.0.0 bearer sessions are stored as SHA-256 hashes. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v15_sessions_hashed_tokens.sql

-- Before this migration, sessions.id held the bearer token in plaintext; the
-- API now hashes every token before it is stored or looked up, so rows created
-- before the upgrade can never match the hash of a presented token and are
-- unusable (a stale credential row that also discloses the token to anyone
-- able to read the table). Clear the table so every client must re-authenticate
-- after an upgrade. sessions.id is already VARCHAR(64) (hex), which fits a
-- 64-character SHA-256 hex digest, so no column change is required.
DELETE FROM sessions;
