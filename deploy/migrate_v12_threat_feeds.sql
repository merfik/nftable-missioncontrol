-- Migration: v0.9.5 threat-intel feeds — feed definitions, revisions and
-- tenant never-block allowlists. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v12_threat_feeds.sql

CREATE TABLE IF NOT EXISTS threat_feeds (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  kind ENUM('url','file','resolver') NOT NULL DEFAULT 'url',
  source VARCHAR(1024) NOT NULL DEFAULT '',
  set_type ENUM('ipv4_addr','ipv6_addr') NOT NULL DEFAULT 'ipv4_addr',
  set_name VARCHAR(64) NOT NULL DEFAULT '',
  target_family VARCHAR(16) NOT NULL DEFAULT 'inet',
  target_table VARCHAR(64) NOT NULL DEFAULT 'filter',
  trust ENUM('ip','domain') NOT NULL DEFAULT 'ip',
  enabled TINYINT NOT NULL DEFAULT 1,
  refresh_seconds INT NOT NULL DEFAULT 3600,
  timeout_seconds INT NOT NULL DEFAULT 30,
  max_elements INT NOT NULL DEFAULT 65536,
  auth_username VARCHAR(128) NOT NULL DEFAULT '',
  auth_password VARCHAR(255) NOT NULL DEFAULT '',
  etag VARCHAR(255) NOT NULL DEFAULT '',
  last_modified VARCHAR(255) NOT NULL DEFAULT '',
  last_fetch_at TIMESTAMP NULL,
  last_success_at TIMESTAMP NULL,
  last_error VARCHAR(255) NOT NULL DEFAULT '',
  current_revision INT NOT NULL DEFAULT 0,
  created_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_feed (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- Immutable revision snapshots. A failed fetch records status='failed' with
-- an empty snapshot and never replaces the last good revision (current_revision
-- only advances on success), so rollouts always apply the last known good set.
CREATE TABLE IF NOT EXISTS threat_feed_revisions (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  feed_id INT NOT NULL,
  revision INT NOT NULL,
  status ENUM('ok','failed') NOT NULL DEFAULT 'ok',
  element_count INT NOT NULL DEFAULT 0,
  checksum CHAR(64) NULL,
  snapshot MEDIUMTEXT NULL,
  error VARCHAR(255) NOT NULL DEFAULT '',
  created_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_feed_revision (feed_id, revision),
  FOREIGN KEY (feed_id) REFERENCES threat_feeds(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- Added after the initial v12 draft: rollout target table for feed documents.
-- IF NOT EXISTS keeps the migration idempotent on databases that already ran
-- the earlier CREATE TABLE.
ALTER TABLE threat_feeds
  ADD COLUMN IF NOT EXISTS target_family VARCHAR(16) NOT NULL DEFAULT 'inet' AFTER set_name,
  ADD COLUMN IF NOT EXISTS target_table VARCHAR(64) NOT NULL DEFAULT 'filter' AFTER target_family;

-- Provider connectors that authenticate with a static header (e.g. abuse.ch
-- Auth-Key) instead of HTTP basic auth. Only "Auth-Key" is accepted.
ALTER TABLE threat_feeds
  ADD COLUMN IF NOT EXISTS auth_header VARCHAR(32) NOT NULL DEFAULT '' AFTER auth_password;

-- Tenant-configurable never-block allowlist. Built-in management/OOB/loopback
-- ranges are compiled in; entries here add tenant-specific protection.
CREATE TABLE IF NOT EXISTS threat_feed_allowlists (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  cidr VARCHAR(64) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_feed_allowlist (tenant_id, cidr),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;
