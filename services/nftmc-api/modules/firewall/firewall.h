/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_FIREWALL_H
#define NFTMC_FIREWALL_H

#include "nftmc_http.h"
#include "nftmc_db.h"

int firewall_register_routes(http_server_t *srv, db_pool_t *pool);
int firewall_register_set_routes(http_server_t *srv, db_pool_t *pool);
int firewall_init(db_pool_t *pool);
void firewall_shutdown(void);

#endif
