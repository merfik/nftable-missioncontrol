-- SPDX-License-Identifier: MIT
-- Migration: operational alert channels, rules and events. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v9_alerts.sql

ALTER TABLE servers ADD COLUMN IF NOT EXISTS config_checksum CHAR(64) NULL;

CREATE TABLE IF NOT EXISTS alert_channels (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  kind ENUM('webhook','email','journal') NOT NULL DEFAULT 'journal',
  target VARCHAR(512) NOT NULL DEFAULT '',
  enabled TINYINT NOT NULL DEFAULT 1,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_channel (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS alert_rules (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  event_type VARCHAR(64) NOT NULL,
  severity ENUM('info','warning','critical') NOT NULL DEFAULT 'warning',
  channel_id INT,
  min_interval_seconds INT NOT NULL DEFAULT 300,
  enabled TINYINT NOT NULL DEFAULT 1,
  filters JSON NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (channel_id) REFERENCES alert_channels(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS alert_events (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  event_type VARCHAR(64) NOT NULL,
  severity ENUM('info','warning','critical') NOT NULL DEFAULT 'warning',
  server_id INT,
  dedupe_key VARCHAR(128) NOT NULL,
  state ENUM('open','ack','resolved') NOT NULL DEFAULT 'open',
  message VARCHAR(255) NOT NULL DEFAULT '',
  details JSON NULL,
  first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  resolved_at TIMESTAMP NULL,
  notified_at TIMESTAMP NULL,
  notify_error VARCHAR(255) NULL,
  UNIQUE KEY uniq_event (tenant_id, dedupe_key),
  INDEX idx_event_state (tenant_id, state, severity),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL
) ENGINE=InnoDB;
