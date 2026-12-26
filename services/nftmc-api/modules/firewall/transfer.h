/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_TRANSFER_H
#define NFTMC_TRANSFER_H

#include <stddef.h>
#include "nftmc_http.h"
#include "nftmc_db.h"
#include "nftmc_json.h"

int firewall_register_transfer_routes(http_server_t *srv, db_pool_t *pool);

/*
 * Validate an import document:
 *   {"version":1,"replace":false,
 *    "tables":[{"family":"inet","name":"filter",
 *               "chains":[{"name":"input","type":"filter","hook":"input",
 *                          "priority":0,"policy":"accept",
 *                          "rules":[{"index":1,"expr":{...},
 *                                    "expr_raw":null,"comment":"ssh"}]}]}]}
 * Returns 0 when valid, -1 with a message in err otherwise.
 */
int transfer_validate_document(json_value_t *doc, char *err, size_t errcap);

#endif
