/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_AUDIT_H
#define NFTMC_AUDIT_H

#include <stddef.h>
#include "nftmc_db.h"
#include "nftmc_http.h"

/* 1 for mutating methods (POST/PUT/PATCH/DELETE). */
int audit_should_log(const char *method);

/* Derive audit fields from method+path (pure). */
void audit_describe(const char *method, const char *path,
                    char *action, size_t action_cap,
                    char *target_type, size_t type_cap,
                    char *target_id, size_t id_cap);

/* X-Real-IP from local nginx, or "local" (thread-local buffer). */
const char *request_client_ip(http_request_t *req);

/* http audit hook (user_data = db_pool_t*). */
void audit_request(http_request_t *req, int status, const char *response_body, void *user_data);

/* Login attempts are audited explicitly (no session exists yet). */
void audit_login_attempt(db_pool_t *pool, http_request_t *req, const char *username,
                         int user_id, int tenant_id, int status);

#endif
