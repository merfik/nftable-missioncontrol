/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_APPROVAL_INTERNAL_H
#define NFTMC_APPROVAL_INTERNAL_H

#include "approval.h"

int approval_tenant_id(http_request_t *req);
int approval_user_id(http_request_t *req);
int approval_parse_id(const char *s, int *out);

/*
 * Find the most specific enabled policy for an action/server.
 * Returns 0 when a policy matched, -1 otherwise.
 */
int approval_policy_lookup(db_pool_t *pool, int tenant_id, const char *action,
                           int server_id, int *required_approvals,
                           char *approver_role, size_t role_cap,
                           int *expires_minutes);

#endif
