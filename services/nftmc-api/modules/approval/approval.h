/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_APPROVAL_H
#define NFTMC_APPROVAL_H

#include <stddef.h>
#include "nftmc_http.h"
#include "nftmc_db.h"

/* Two-person approvals for high-impact actions. */
int approval_register_routes(http_server_t *srv, db_pool_t *pool);
int approval_init(db_pool_t *pool);
void approval_shutdown(void);

/*
 * Guard a high-impact action.
 *
 * When an enabled approval policy matches and the request carries no valid
 * X-Approval-Id header, this writes a 428 response (creating or reusing a
 * pending request) and returns -1: the caller must return immediately without
 * performing the action. Returns 0 when the action may proceed; a valid
 * approval is consumed in that case.
 *
 * server_id scopes the policy lookup (0 for non-node targets).
 */
int approval_require(http_request_t *req, http_response_t *res, db_pool_t *pool,
                     const char *action, const char *target_type,
                     const char *target_id, int server_id, const char *payload);

/* Canonical hash binding an approval to its action and payload. */
int approval_payload_hash(const char *action, const char *target_type,
                          const char *target_id, const char *payload,
                          char *out, size_t cap);

#endif
