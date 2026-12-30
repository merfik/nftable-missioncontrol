-- Migration: v17 DPI flow verdicts. Idempotent.
-- Records per-flow application-protocol classifications produced by
-- nftmc-dpi's nDPI engine, pushed over the control socket as flow_verdict
-- events and audited (dpi.flow_verdict, hash-chained, system origin).

CREATE TABLE IF NOT EXISTS dpi_flow_verdicts (
    id INT PRIMARY KEY AUTO_INCREMENT,
    tenant_id INT NOT NULL DEFAULT 1,
    mark VARCHAR(18) NOT NULL,                 -- "0x01000001" steering mark
    src_ip VARBINARY(16) NOT NULL,             -- INET6_ATON canonical form
    dst_ip VARBINARY(16) NOT NULL,
    src_port INT UNSIGNED NOT NULL,
    dst_port INT UNSIGNED NOT NULL,
    ip_proto TINYINT UNSIGNED NOT NULL,        -- 6=TCP, 17=UDP, other
    app_proto VARCHAR(64) NOT NULL,            -- nDPI: http, https, tls, ssh, dns, ...
    confidence TINYINT UNSIGNED NOT NULL,      -- 0-100
    ja3 VARCHAR(64),                           -- TLS JA3 fingerprint (optional)
    sni VARCHAR(255),                          -- TLS Server Name Indication
    http_host VARCHAR(255),                    -- HTTP Host header
    dns_query VARCHAR(255),                    -- DNS query name
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    packet_count INT UNSIGNED NOT NULL DEFAULT 1,
    INDEX idx_tenant (tenant_id),
    INDEX idx_app (app_proto),
    INDEX idx_mark (mark),
    INDEX idx_last_seen (last_seen),
    UNIQUE KEY idx_flow (src_ip, dst_ip, src_port, dst_port, ip_proto, app_proto)
) ENGINE=InnoDB;
