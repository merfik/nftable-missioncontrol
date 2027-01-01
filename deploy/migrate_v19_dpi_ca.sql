-- Migration: v19 DPI CA table. Idempotent.
-- Stores DPI inspection CA certificates used for TLS inspection profiles.
-- Each CA has a PEM certificate and optional private key (root-only on disk).

CREATE TABLE IF NOT EXISTS dpi_ca (
    id INT PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL DEFAULT 1,
    name VARCHAR(128) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    issuer VARCHAR(255) NOT NULL,
    not_before TIMESTAMP NOT NULL,
    not_after TIMESTAMP NOT NULL,
    serial_number VARCHAR(128) NOT NULL,
    fingerprint_sha256 VARCHAR(64) NOT NULL,
    pem_certificate TEXT NOT NULL,
    pem_private_key TEXT,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_tenant (tenant_id),
    INDEX idx_active (is_active),
    UNIQUE KEY idx_tenant_name (tenant_id, name)
) ENGINE=InnoDB;