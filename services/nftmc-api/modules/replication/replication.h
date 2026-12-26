/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_REPLICATION_H
#define NFTMC_REPLICATION_H

#include "nftmc_http.h"
#include "nftmc_db.h"

/* Control-plane replication status (read-only). */
int replication_register_routes(http_server_t *srv, db_pool_t *pool);
int replication_init(db_pool_t *pool);
void replication_shutdown(void);

#endif
