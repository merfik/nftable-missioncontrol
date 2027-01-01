-- Migration: v20 DPI profiles table. Idempotent.
-- Stores DPI inspection profiles referenced by AST v2 app_match statements.
-- Each profile references a CA and specifies an action (allow/drop/reject).

CREATE TABLE IF NOT EXISTS dpi_profiles (
    id INT PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL DEFAULT 1,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(255),
    ca_id INT,
    action ENUM('allow','drop','reject') NOT NULL DEFAULT 'allow',
    quarantine_timeout INT DEFAULT 3600,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_tenant (tenant_id),
    INDEX idx_ca (ca_id),
    INDEX idx_enabled (enabled),
    UNIQUE KEY idx_tenant_name (tenant_id, name),
    FOREIGN KEY (ca_id) REFERENCES dpi_ca(id) ON DELETE SET NULL
) ENGINE=InnoDB;