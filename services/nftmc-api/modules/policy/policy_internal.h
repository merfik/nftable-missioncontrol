/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_POLICY_INTERNAL_H
#define NFTMC_POLICY_INTERNAL_H

#include "policy.h"

int policy_tenant_id(http_request_t *req);
int policy_user_id(http_request_t *req);
int policy_parse_id(const char *s, int *out);
int policy_response_id(http_response_t *res, int status, int id);

int policy_register_group_routes(http_server_t *srv, db_pool_t *pool);
int policy_register_template_routes(http_server_t *srv, db_pool_t *pool);
int policy_register_rollout_routes(http_server_t *srv, db_pool_t *pool);

#endif
