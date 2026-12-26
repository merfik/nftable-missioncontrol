-- SPDX-License-Identifier: MIT
-- Migration: server groups, tags, policy templates and canary rollouts.
-- Idempotent. Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v7_groups_policies.sql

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
