/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_NETWORK_H
#define NFTMC_NETWORK_H

#include "nftmc_http.h"
#include "nftmc_db.h"

int network_register_routes(http_server_t *srv, db_pool_t *pool);
int network_init(db_pool_t *pool);
void network_shutdown(void);

#endif
