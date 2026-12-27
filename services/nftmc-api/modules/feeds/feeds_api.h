/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_FEEDS_API_H
#define NFTMC_FEEDS_API_H

#include "nftmc_http.h"
#include "nftmc_db.h"

int feeds_register_routes(http_server_t *srv, db_pool_t *pool);
int feeds_init(db_pool_t *pool);
void feeds_shutdown(void);

#endif
