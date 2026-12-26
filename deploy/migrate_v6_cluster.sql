-- SPDX-License-Identifier: MIT
-- Migration: cluster registry columns and terminal session audit. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v6_cluster.sql

ALTER TABLE servers ADD COLUMN IF NOT EXISTS role ENUM('primary','secondary','standalone') NOT NULL DEFAULT 'secondary';
ALTER TABLE servers ADD COLUMN IF NOT EXISTS priority INT NOT NULL DEFAULT 100;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS enabled TINYINT NOT NULL DEFAULT 1;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS tls_verify TINYINT NOT NULL DEFAULT 1;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS last_error VARCHAR(255) NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS latency_ms INT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP;
ALTER TABLE servers MODIFY COLUMN cert_fingerprint VARCHAR(128) NULL;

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
