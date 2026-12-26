/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include "nftmc_db.h"
#include <stdlib.h>
#include <string.h>

static const char *SCHEMA_SQL[] = {
    "CREATE TABLE IF NOT EXISTS tenants ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  name VARCHAR(64) NOT NULL UNIQUE,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS users ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  tenant_id INT NOT NULL,"
    "  username VARCHAR(64) NOT NULL,"
    "  password_hash VARCHAR(255) NOT NULL,"
    "  totp_secret VARCHAR(64),"
    "  totp_enabled TINYINT NOT NULL DEFAULT 0,"
    "  role ENUM('admin','operator','viewer') DEFAULT 'viewer',"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  UNIQUE KEY uniq_user_tenant (tenant_id, username),"
    "  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS sessions ("
    "  id VARCHAR(64) PRIMARY KEY,"
    "  user_id INT NOT NULL,"
    "  tenant_id INT NOT NULL,"
    "  ip VARCHAR(45),"
    "  user_agent VARCHAR(255),"
    "  expires_at TIMESTAMP NOT NULL,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,"
    "  INDEX idx_sessions_user (user_id),"
    "  INDEX idx_sessions_expires (expires_at)"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS nft_tables ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  tenant_id INT NOT NULL,"
    "  family ENUM('ip','ip6','inet','arp','bridge','netdev') NOT NULL,"
    "  name VARCHAR(64) NOT NULL,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,"
    "  UNIQUE KEY uniq_table (tenant_id, family, name),"
    "  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS nft_chains ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  table_id INT NOT NULL,"
    "  name VARCHAR(64) NOT NULL,"
    "  type ENUM('filter','route','nat') NOT NULL,"
    "  hook VARCHAR(32),"
    "  priority INT,"
    "  policy ENUM('accept','drop') DEFAULT 'accept',"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,"
    "  UNIQUE KEY uniq_chain (table_id, name),"
    "  FOREIGN KEY (table_id) REFERENCES nft_tables(id) ON DELETE CASCADE"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS nft_rules ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  chain_id INT NOT NULL,"
    "  handle BIGINT UNSIGNED,"
    "  index_in_chain INT NOT NULL,"
    "  expr JSON NOT NULL,"
    "  expr_raw TEXT NULL,"
    "  expr_version INT NOT NULL DEFAULT 1,"
    "  render_error TEXT NULL,"
    "  comment TEXT,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,"
    "  FOREIGN KEY (chain_id) REFERENCES nft_chains(id) ON DELETE CASCADE"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS client_certs ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  user_id INT NOT NULL,"
    "  fingerprint CHAR(40) NOT NULL,"
    "  label VARCHAR(64),"
    "  subject VARCHAR(255),"
    "  serial VARCHAR(64),"
    "  revoked TINYINT NOT NULL DEFAULT 0,"
    "  last_seen TIMESTAMP NULL,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  UNIQUE KEY uniq_cert_fingerprint (fingerprint),"
    "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
    ") ENGINE=InnoDB",

    "CREATE TABLE IF NOT EXISTS audit_log ("
    "  id BIGINT PRIMARY KEY AUTO_INCREMENT,"
    "  tenant_id INT NOT NULL,"
    "  user_id INT,"
    "  action VARCHAR(32) NOT NULL,"
    "  target_type VARCHAR(32) NOT NULL,"
    "  target_id VARCHAR(64),"
    "  ip VARCHAR(45),"
    "  diff JSON,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,"
    "  INDEX idx_audit_tenant_time (tenant_id, created_at)"
    ") ENGINE=InnoDB",
    
    "CREATE TABLE IF NOT EXISTS servers ("
    "  id INT PRIMARY KEY AUTO_INCREMENT,"
    "  tenant_id INT NOT NULL,"
    "  name VARCHAR(64) NOT NULL,"
    "  endpoint VARCHAR(255) NOT NULL,"
    "  cert_fingerprint VARCHAR(128),"
    "  status ENUM('online','offline','degraded') DEFAULT 'offline',"
    "  role ENUM('primary','secondary','standalone') NOT NULL DEFAULT 'secondary',"
    "  priority INT NOT NULL DEFAULT 100,"
    "  enabled TINYINT NOT NULL DEFAULT 1,"
    "  tls_verify TINYINT NOT NULL DEFAULT 1,"
    "  last_error VARCHAR(255),"
    "  latency_ms INT,"
    "  last_seen TIMESTAMP NULL,"
    "  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,"
    "  UNIQUE KEY uniq_server (tenant_id, name),"
    "  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE"
    ") ENGINE=InnoDB",

    "CREATE TABLE IF NOT EXISTS terminal_sessions ("
    "  id BIGINT PRIMARY KEY AUTO_INCREMENT,"
    "  tenant_id INT NOT NULL,"
    "  user_id INT,"
    "  server_id INT,"
    "  username VARCHAR(64),"
    "  client_ip VARCHAR(45),"
    "  started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
    "  ended_at TIMESTAMP NULL,"
    "  bytes_in BIGINT NOT NULL DEFAULT 0,"
    "  bytes_out BIGINT NOT NULL DEFAULT 0,"
    "  status ENUM('open','closed','error') DEFAULT 'open',"
    "  close_reason VARCHAR(64),"
    "  FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,"
    "  FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL,"
    "  INDEX idx_terminal_started (started_at)"
    ") ENGINE=InnoDB",
    
    "INSERT IGNORE INTO tenants (id, name) VALUES (1, 'default')",
    NULL
};

int db_init_schema(db_pool_t *pool) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    for (int i = 0; SCHEMA_SQL[i]; i++) {
        if (mysql_query(conn, SCHEMA_SQL[i])) {
            fprintf(stderr, "Schema init failed: %s\n", mysql_error(conn));
            db_pool_release(pool, conn);
            return -1;
        }
    }
    db_pool_release(pool, conn);
    return 0;
}
