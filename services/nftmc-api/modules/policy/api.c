/* SPDX-License-Identifier: MIT */
#include "policy_internal.h"

int policy_register_routes(http_server_t *srv, db_pool_t *pool) {
    if (policy_register_group_routes(srv, pool) != 0) return -1;
    if (policy_register_template_routes(srv, pool) != 0) return -1;
    if (policy_register_rollout_routes(srv, pool) != 0) return -1;
    return 0;
}

int policy_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void policy_shutdown(void) {
}
