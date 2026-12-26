-- SPDX-License-Identifier: MIT
-- Migration: client certificate (mTLS) identities. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v2_client_certs.sql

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
