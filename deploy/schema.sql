-- SPDX-License-Identifier: MIT
-- nftable-missioncontrol v2 schema
CREATE DATABASE IF NOT EXISTS nftmc CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE nftmc;

CREATE TABLE IF NOT EXISTS tenants (
  id INT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(64) NOT NULL UNIQUE,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  username VARCHAR(64) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  totp_secret VARCHAR(64),
  totp_enabled TINYINT NOT NULL DEFAULT 0,
  role ENUM('admin','operator','viewer') DEFAULT 'viewer',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_user_tenant (tenant_id, username),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sessions (
  id VARCHAR(64) PRIMARY KEY,
  user_id INT NOT NULL,
  tenant_id INT NOT NULL,
  ip VARCHAR(45),
  user_agent VARCHAR(255),
  expires_at TIMESTAMP NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  INDEX idx_sessions_user (user_id),
  INDEX idx_sessions_expires (expires_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nft_tables (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  family ENUM('ip','ip6','inet','arp','bridge','netdev') NOT NULL,
  name VARCHAR(64) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_table (tenant_id, family, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nft_chains (
  id INT PRIMARY KEY AUTO_INCREMENT,
  table_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  type ENUM('filter','route','nat') NOT NULL,
  hook VARCHAR(32),
  priority INT,
  policy ENUM('accept','drop') DEFAULT 'accept',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_chain (table_id, name),
  FOREIGN KEY (table_id) REFERENCES nft_tables(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nft_rules (
  id INT PRIMARY KEY AUTO_INCREMENT,
  chain_id INT NOT NULL,
  handle BIGINT UNSIGNED,
  index_in_chain INT NOT NULL,
  expr JSON NOT NULL,
  expr_raw TEXT NULL,
  expr_version INT NOT NULL DEFAULT 1,
  render_error TEXT NULL,
  comment TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  FOREIGN KEY (chain_id) REFERENCES nft_chains(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nft_sets (
  id INT PRIMARY KEY AUTO_INCREMENT,
  table_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  type VARCHAR(32) NOT NULL,
  flags VARCHAR(64) NOT NULL DEFAULT '',
  timeout_secs INT NULL,
  revision INT NOT NULL DEFAULT 1,
  render_error TEXT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_set (table_id, name),
  FOREIGN KEY (table_id) REFERENCES nft_tables(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nft_set_elements (
  id INT PRIMARY KEY AUTO_INCREMENT,
  set_id INT NOT NULL,
  elem_value VARCHAR(128) NOT NULL,
  timeout_secs INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_set_element (set_id, elem_value),
  FOREIGN KEY (set_id) REFERENCES nft_sets(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS nft_set_revisions (
  id INT PRIMARY KEY AUTO_INCREMENT,
  set_id INT NOT NULL,
  revision INT NOT NULL,
  snapshot JSON NOT NULL,
  checksum CHAR(64) NULL,
  created_by INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_set_revision (set_id, revision),
  FOREIGN KEY (set_id) REFERENCES nft_sets(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS firewall_apply_history (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  snapshot JSON NOT NULL,
  checksum CHAR(64) NULL,
  created_by INT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_apply_tenant (tenant_id, id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- v0.9.5 threat-intel feeds (see migrate_v12_threat_feeds.sql).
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
  auth_header VARCHAR(32) NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS threat_feed_allowlists (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  cidr VARCHAR(64) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_feed_allowlist (tenant_id, cidr),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS client_certs (
  id INT PRIMARY KEY AUTO_INCREMENT,
  user_id INT NOT NULL,
  fingerprint CHAR(40) NOT NULL,
  label VARCHAR(64),
  subject VARCHAR(255),
  serial VARCHAR(64),
  revoked TINYINT NOT NULL DEFAULT 0,
  last_seen TIMESTAMP NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_cert_fingerprint (fingerprint),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  user_id INT,
  action VARCHAR(32) NOT NULL,
  target_type VARCHAR(32) NOT NULL,
  target_id VARCHAR(64),
  ip VARCHAR(45),
  diff JSON,
  prev_hash CHAR(64) NULL,
  row_hash CHAR(64) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  INDEX idx_audit_tenant_time (tenant_id, created_at),
  INDEX idx_audit_chain (id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS servers (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  endpoint VARCHAR(255) NOT NULL,
  cert_fingerprint VARCHAR(128),
  status ENUM('online','offline','degraded') DEFAULT 'offline',
  role ENUM('primary','secondary','standalone') NOT NULL DEFAULT 'secondary',
  priority INT NOT NULL DEFAULT 100,
  enabled TINYINT NOT NULL DEFAULT 1,
  tls_verify TINYINT NOT NULL DEFAULT 1,
  last_error VARCHAR(255),
  latency_ms INT,
  last_seen TIMESTAMP NULL,
  config_checksum CHAR(64) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_server (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS terminal_sessions (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  user_id INT,
  server_id INT,
  username VARCHAR(64),
  client_ip VARCHAR(45),
  started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  ended_at TIMESTAMP NULL,
  bytes_in BIGINT NOT NULL DEFAULT 0,
  bytes_out BIGINT NOT NULL DEFAULT 0,
  status ENUM('open','closed','error') DEFAULT 'open',
  close_reason VARCHAR(64),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL,
  INDEX idx_terminal_started (started_at)
) ENGINE=InnoDB;

-- Server groups and tags (see migrate_v7_groups_policies.sql).
CREATE TABLE IF NOT EXISTS server_groups (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  description VARCHAR(255) NOT NULL DEFAULT '',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_group (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS server_group_members (
  group_id INT NOT NULL,
  server_id INT NOT NULL,
  PRIMARY KEY (group_id, server_id),
  FOREIGN KEY (group_id) REFERENCES server_groups(id) ON DELETE CASCADE,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS tags (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  color VARCHAR(16) NOT NULL DEFAULT '',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_tag (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS server_tags (
  server_id INT NOT NULL,
  tag_id INT NOT NULL,
  PRIMARY KEY (server_id, tag_id),
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE,
  FOREIGN KEY (tag_id) REFERENCES tags(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_templates (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  name VARCHAR(64) NOT NULL,
  kind VARCHAR(32) NOT NULL DEFAULT 'firewall_baseline',
  description VARCHAR(255) NOT NULL DEFAULT '',
  current_version INT NOT NULL DEFAULT 0,
  created_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_template (tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS policy_template_versions (
  id INT PRIMARY KEY AUTO_INCREMENT,
  template_id INT NOT NULL,
  version INT NOT NULL,
  payload MEDIUMTEXT NOT NULL,
  checksum CHAR(64) NOT NULL,
  created_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_template_version (template_id, version),
  FOREIGN KEY (template_id) REFERENCES policy_templates(id) ON DELETE CASCADE,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS rollouts (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  template_id INT,
  template_version INT NOT NULL,
  group_id INT,
  canary_server_id INT,
  mode ENUM('manual','auto') NOT NULL DEFAULT 'manual',
  batch_size INT NOT NULL DEFAULT 1,
  max_failures INT NOT NULL DEFAULT 1,
  auto_rollback TINYINT NOT NULL DEFAULT 0,
  status ENUM('pending','canary_running','canary_ok','rolling','paused','failed',
              'completed','aborted','rolled_back') NOT NULL DEFAULT 'pending',
  target_hash CHAR(64) NOT NULL DEFAULT '',
  created_by INT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  started_at TIMESTAMP NULL,
  finished_at TIMESTAMP NULL,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (template_id) REFERENCES policy_templates(id) ON DELETE SET NULL,
  FOREIGN KEY (group_id) REFERENCES server_groups(id) ON DELETE SET NULL,
  FOREIGN KEY (canary_server_id) REFERENCES servers(id) ON DELETE SET NULL,
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS rollout_targets (
  id INT PRIMARY KEY AUTO_INCREMENT,
  rollout_id INT NOT NULL,
  server_id INT,
  is_canary TINYINT NOT NULL DEFAULT 0,
  status ENUM('pending','running','applied','failed','skipped',
              'rolled_back','rollback_failed') NOT NULL DEFAULT 'pending',
  previous_state MEDIUMTEXT NULL,
  error VARCHAR(255) NULL,
  started_at TIMESTAMP NULL,
  finished_at TIMESTAMP NULL,
  UNIQUE KEY uniq_rollout_server (rollout_id, server_id),
  FOREIGN KEY (rollout_id) REFERENCES rollouts(id) ON DELETE CASCADE,
  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- Scoped role bindings and two-person approvals (see migrate_v8_rbac_approvals.sql).
CREATE TABLE IF NOT EXISTS role_bindings (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  user_id INT NOT NULL,
  role ENUM('admin','operator','viewer') NOT NULL,
  scope_type ENUM('global','group','server') NOT NULL DEFAULT 'global',
  scope_id INT NOT NULL DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_binding (user_id, scope_type, scope_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS approval_policies (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  action VARCHAR(64) NOT NULL,
  scope_type ENUM('global','group','server') NOT NULL DEFAULT 'global',
  scope_id INT NOT NULL DEFAULT 0,
  required_approvals INT NOT NULL DEFAULT 1,
  approver_role ENUM('admin','operator','viewer') NOT NULL DEFAULT 'admin',
  expires_minutes INT NOT NULL DEFAULT 30,
  enabled TINYINT NOT NULL DEFAULT 1,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_approval_policy (tenant_id, action, scope_type, scope_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS approval_requests (
  id INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id INT NOT NULL,
  action VARCHAR(64) NOT NULL,
  target_type VARCHAR(32) NOT NULL DEFAULT '',
  target_id VARCHAR(64) NOT NULL DEFAULT '',
  server_id INT NOT NULL DEFAULT 0,
  payload_hash CHAR(64) NOT NULL,
  payload MEDIUMTEXT NULL,
  required_approvals INT NOT NULL DEFAULT 1,
  requested_by INT,
  requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  status ENUM('pending','approved','rejected','expired','consumed') NOT NULL DEFAULT 'pending',
  expires_at TIMESTAMP NOT NULL,
  decided_by INT,
  decided_at TIMESTAMP NULL,
  comment VARCHAR(255) NULL,
  consumed_at TIMESTAMP NULL,
  consumed_by INT,
  INDEX idx_approval_pending (tenant_id, status),
  INDEX idx_approval_requester (requested_by, status),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  FOREIGN KEY (requested_by) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (decided_by) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (consumed_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS approval_votes (
  id INT PRIMARY KEY AUTO_INCREMENT,
  request_id INT NOT NULL,
  user_id INT,
  vote ENUM('approve','reject') NOT NULL,
  comment VARCHAR(255) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_vote (request_id, user_id),
  FOREIGN KEY (request_id) REFERENCES approval_requests(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- Operational alerts (see migrate_v9_alerts.sql).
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

INSERT IGNORE INTO tenants (id, name) VALUES (1, 'default');

-- Default admin account, password "admin". Change it after installation:
--   nftmc-api --hash-password 'new-password'
--   UPDATE users SET password_hash='<hash>' WHERE username='admin';
INSERT IGNORE INTO users (tenant_id, username, password_hash, role)
VALUES (1, 'admin',
        'pbkdf2-sha256$100000$7ce571f3a3bc759ee83c077b8119efea$ad7ca9e67de7c9cd9ccd99b7c31baadb69a1f4db888a925ec7743c19cb4be2d1',
        'admin');
