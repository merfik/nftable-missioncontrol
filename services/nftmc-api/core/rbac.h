/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_RBAC_H
#define NFTMC_RBAC_H

#include <stddef.h>
#include "nftmc_http.h"
#include "nftmc_db.h"

/*
 * Pure role policy:
 *   viewer   - read-only (GET/HEAD)
 *   operator - viewer + firewall mutations (tables/chains/rules/apply/backup/restore)
 *   admin    - everything
 * Returns 1 when allowed, 0 otherwise.
 */
int rbac_allowed(const char *role, const char *method, const char *path);

/* http access hook: 0 = allowed, -1 = 403. */
int rbac_access(http_request_t *req, void *user_data);

/* Role ordering for scoped bindings: viewer < operator < admin. */
int rbac_role_rank(const char *role);
const char *rbac_max_role(const char *a, const char *b);

/* Server id from /api/v1/cluster/servers/{id}/..., or -1. */
int rbac_path_server_id(const char *path);

/*
 * Base session role combined with global/group/server bindings covering
 * server_id. Writes the effective role name to out.
 */
int rbac_effective_role(http_request_t *req, db_pool_t *pool, int server_id,
                        char *out, size_t cap);

#endif
