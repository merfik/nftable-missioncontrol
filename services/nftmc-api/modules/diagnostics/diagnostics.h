/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DIAGNOSTICS_H
#define NFTMC_DIAGNOSTICS_H

#include "nftmc_http.h"
#include "nftmc_db.h"

int diagnostics_register_routes(http_server_t *srv, db_pool_t *pool);
int diagnostics_init(db_pool_t *pool);
void diagnostics_shutdown(void);

/*
 * Host for ping: IPv4/IPv6 literal or DNS name, [A-Za-z0-9.:-], max 253 chars,
 * never starting with '-' (no option injection). Pure, unit tested.
 */
int diagnostics_host_is_valid(const char *host);

#endif
