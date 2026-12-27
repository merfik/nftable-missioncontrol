-- SPDX-License-Identifier: MIT
-- Migration: first-class named nftables sets, element revisions and apply
-- snapshots. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v11_named_sets.sql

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
