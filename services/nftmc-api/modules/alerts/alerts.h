/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_ALERTS_H
#define NFTMC_ALERTS_H

#include <stddef.h>
#include "nftmc_http.h"
#include "nftmc_db.h"

/* Operational alerts: node health, certificate expiry, failed applies, drift. */
int alerts_register_routes(http_server_t *srv, db_pool_t *pool);
int alerts_init(db_pool_t *pool);
void alerts_shutdown(void);
void alerts_configure(int enabled, int check_interval, int cert_interval,
                      int drift_interval);

/* Send a test message to one channel. Returns 0 on success. */
int alerts_send_test(db_pool_t *pool, int tenant_id, int channel_id,
                     char *err, size_t errcap);

#endif
