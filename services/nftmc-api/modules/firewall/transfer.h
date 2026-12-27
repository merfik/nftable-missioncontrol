/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_TRANSFER_H
#define NFTMC_TRANSFER_H

#include <stddef.h>
#include "nftmc_http.h"
#include "nftmc_db.h"
#include "nftmc_json.h"

int firewall_register_transfer_routes(http_server_t *srv, db_pool_t *pool);

/*
 * Validate an import document. Version 1 (pre-named-sets) and version 2
 * (current, with named sets) are accepted:
 *   {"version":2,"replace":false,
 *    "tables":[{"family":"inet","name":"filter",
 *               "sets":[{"name":"blocked4","type":"ipv4_addr",
 *                        "flags":"interval","timeout":null,
 *                        "elements":[{"value":"192.0.2.0/24","timeout":null}]}],
 *               "chains":[{"name":"input","type":"filter","hook":"input",
 *                          "priority":0,"policy":"accept",
 *                          "rules":[{"index":1,"expr":{...},
 *                                    "expr_raw":null,"comment":"ssh"}]}]}]}
 * Returns 0 when valid, -1 with a message in err otherwise.
 */
int transfer_validate_document(json_value_t *doc, char *err, size_t errcap);

/*
 * Export the tenant firewall configuration as a version 2 document
 * (tables with named sets, chains and rules). On success *doc_out receives a
 * newly allocated JSON object. Returns 0 on success, -1 on error.
 */
int transfer_export_tenant(db_pool_t *pool, int tenant_id, json_value_t **doc_out);

/*
 * Validate and import a version 1 or 2 document into the tenant's database
 * inside one transaction. When replace is non-zero existing tables (and their
 * chains, rules, sets and set revisions) are deleted first. created_by is
 * recorded on set revision snapshots (0 stores NULL). Counts are optional.
 * Returns 0 on success, -1 with a message in err on failure.
 */
int transfer_import_tenant(db_pool_t *pool, int tenant_id, json_value_t *doc,
                           int replace, int created_by,
                           int *ntables, int *nchains, int *nrules, int *nsets,
                           char *err, size_t errcap);

/*
 * Record an immutable nft_set_revisions snapshot (normalized element array,
 * timeout, flags) with a SHA-256 checksum and optional created_by user id.
 * Runs on the caller's connection/transaction. Returns 0 on success.
 */
int transfer_store_set_revision(MYSQL *conn, int set_id, int revision,
                                const char *name, const char *type,
                                const char *flags, int timeout,
                                const json_value_t *norm_elems,
                                int created_by, char *err, size_t errcap);

#endif
