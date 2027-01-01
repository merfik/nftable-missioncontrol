-- Migration: v21 DPI signatures table. Idempotent.
-- Stores Suricata-compatible / JSON C2 signature packs ingested via file-feed.

CREATE TABLE IF NOT EXISTS dpi_signatures (
    id INT PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL DEFAULT 1,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(255),
    signature_type ENUM('ip','file','suricata','json') NOT NULL,
    signature_value TEXT NOT NULL,
    severity ENUM('low','medium','high','critical') NOT NULL DEFAULT 'medium',
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_tenant (tenant_id),
    INDEX idx_type (signature_type),
    INDEX idx_enabled (enabled),
    UNIQUE KEY idx_tenant_name (tenant_id, name)
) ENGINE=InnoDB;