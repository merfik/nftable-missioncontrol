-- Migration: v22 DPI events table. Idempotent.
-- Records DPI detection/quarantine events from nftmc-dpi.
-- Each event records which profile/signature matched, the flow details,
# and the enforcement action taken.

CREATE TABLE IF NOT EXISTS dpi_events (
    id INT PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL DEFAULT 1,
    profile_id INT,
    signature_id INT,
    src_ip VARBINARY(16) NOT NULL,
    dst_ip VARBINARY(16) NOT NULL,
    src_port INT UNSIGNED NOT NULL,
    dst_port INT UNSIGNED NOT NULL,
    ip_proto TINYINT UNSIGNED NOT NULL,
    action ENUM('allow','drop','reject') NOT NULL,
    event_type ENUM('detection','quarantine','allowlist') NOT NULL DEFAULT 'detection',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_tenant (tenant_id),
    INDEX idx_created (created_at),
    INDEX idx_src_ip (src_ip),
    INDEX idx_action (action),
    FOREIGN KEY (profile_id) REFERENCES dpi_profiles(id) ON DELETE SET NULL,
    FOREIGN KEY (signature_id) REFERENCES dpi_signatures(id) ON DELETE SET NULL
) ENGINE=InnoDB;