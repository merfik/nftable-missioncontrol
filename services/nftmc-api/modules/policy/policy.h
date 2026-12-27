/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_POLICY_H
#define NFTMC_POLICY_H

#include <stddef.h>
#include "nftmc_http.h"
#include "nftmc_db.h"
#include "nftmc_json.h"

/* Groups, tags, policy templates and canary rollouts. */
int policy_register_routes(http_server_t *srv, db_pool_t *pool);
int policy_init(db_pool_t *pool);
void policy_shutdown(void);

typedef struct {
    int tables_added;
    int tables_removed;
    int chains_added;
    int chains_removed;
    int rules_added;
    int rules_removed;
    int rules_changed;
    int sets_added;
    int sets_removed;
    int sets_changed;
    int set_elements_added;
    int set_elements_removed;
    int set_elements_changed;
} policy_diff_t;

/*
 * Diff two firewall export documents ({"version":1|2,"tables":[...]},
 * including named set definitions and elements).
 * Returns 0 and fills out on success, -1 for malformed input.
 */
int policy_diff_documents(json_value_t *current, json_value_t *desired,
                          policy_diff_t *out);

/*
 * Validate a template payload for a kind. firewall_baseline accepts the
 * document produced by GET /api/v1/firewall/export, plus optional
 * "replace" and "apply" booleans.
 */
int policy_template_validate(const char *kind, json_value_t *payload,
                             char *err, size_t errcap);

/* Lowercase hex SHA-256. cap must be at least 65. */
int policy_sha256_hex(const char *data, size_t len, char *out, size_t cap);

/*
 * Create a pending canary rollout for a server group from an existing template
 * version (shared by the rollout API and the threat-feed apply path).
 */
int rollout_create_for_group(db_pool_t *pool, int tenant_id, int template_id,
                             int group_id, int canary_server_id,
                             const char *mode, int batch_size, int max_failures,
                             int auto_rollback, int user_id, int *rollout_id_out,
                             char *err, size_t errcap);

/* Group/tag/template names: 1-63 chars, letters, digits, space, . _ - */
int policy_name_valid(const char *name);

#endif
