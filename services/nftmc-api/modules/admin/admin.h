/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_ADMIN_H
#define NFTMC_ADMIN_H

#include "nftmc_http.h"
#include "nftmc_db.h"

/* User management (admin only): /api/v1/users */
int users_register_routes(http_server_t *srv, db_pool_t *pool);
int users_init(db_pool_t *pool);
void users_shutdown(void);

/* Audit trail viewer (admin only): /api/v1/audit */
int audit_register_routes(http_server_t *srv, db_pool_t *pool);
int audit_init(db_pool_t *pool);
void audit_shutdown(void);

/* Pure validators (unit tested). */
int admin_username_is_valid(const char *username);
int admin_role_is_valid(const char *role);

#endif
