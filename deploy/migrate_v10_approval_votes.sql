-- SPDX-License-Identifier: MIT
-- Migration: multi-approver votes for two-person approvals. Idempotent.
-- Run against the nftmc database, e.g.:
--   sudo mariadb -u root nftmc < deploy/migrate_v10_approval_votes.sql

ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS required_approvals INT NOT NULL DEFAULT 1;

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
