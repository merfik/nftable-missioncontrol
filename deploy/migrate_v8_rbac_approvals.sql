-- SPDX-License-Identifier: MIT
-- Migration: scoped role bindings and two-person approvals. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v8_rbac_approvals.sql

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
