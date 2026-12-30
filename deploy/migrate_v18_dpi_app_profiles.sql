-- Migration: v18 DPI app profiles. Idempotent.
-- Application-based firewall policy profiles. Operators write rules like
-- `allow app http` or `drop app ssh`; nftmc-api stores them here and renders
-- them into the dpi_policy.json artifact for the nftmc-dpi daemon, which
-- enforces per-app allow/drop/reject over NFQUEUE-steered flows.

CREATE TABLE IF NOT EXISTS dpi_app_profiles (
    id INT PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL DEFAULT 1,
    name VARCHAR(128) NOT NULL,
    app_proto VARCHAR(64) NOT NULL,
    action ENUM('allow','drop','reject') NOT NULL DEFAULT 'allow',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY idx_tenant_app (tenant_id, app_proto)
) ENGINE=InnoDB;
