/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_SYSTEM_H
#define NFTMC_SYSTEM_H

#include "nftmc_http.h"
#include "nftmc_db.h"

int system_register_routes(http_server_t *srv, db_pool_t *pool);
int system_init(db_pool_t *pool);
void system_shutdown(void);

#endif
