/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_POLICY_STORE_H
#define NFTMC_DPI_POLICY_STORE_H

#include "nftmc_json.h"

#include <pthread.h>
#include <stddef.h>

/*
 * DPI policy store (ROADMAP-2.0 Milestone 2).
 *
 * Holds the current dpi_policy.json artifact and swaps it atomically when the
 * control plane pushes a new one over the control socket. The artifact
 * contract (checksum projection, schema) lives in shared/c/nftmc_dpi_policy.h
 * — the same code the control plane uses to emit it.
 */

typedef struct policy_store {
    char path[512];          /* artifact file (startup load) */
    pthread_mutex_t lock;    /* guards doc/checksum/generation */
    json_value_t *doc;       /* current policy (never NULL) */
    char checksum[65];       /* current checksum ("" when empty) */
    unsigned long long generation;
} policy_store_t;

void policy_store_init(policy_store_t *ps, const char *path);
void policy_store_free(policy_store_t *ps);

/*
 * Load the artifact file at ps->path. Missing file => empty policy (return
 * -1 with err "no artifact"; not fatal). Invalid schema/checksum => -1 with
 * the reason; the store keeps its previous (empty) content.
 */
int policy_store_load(policy_store_t *ps, char *err, size_t errcap);

/*
 * Validate (schema + checksum) and atomically install a policy document.
 * The document is cloned; the caller keeps ownership. 0 on success.
 */
int policy_store_apply_doc(policy_store_t *ps, const json_value_t *doc,
                           char *err, size_t errcap);

/* Same, from serialized JSON text. */
int policy_store_apply_text(policy_store_t *ps, const char *json_text, size_t len,
                            char *err, size_t errcap);

/*
 * Locked snapshot of the current state: *doc_out gets a clone (caller frees),
 * checksum_out (>= 65 bytes) the current checksum ("" when empty), *gen_out
 * the generation counter. All outputs optional.
 */
int policy_store_snapshot(policy_store_t *ps, json_value_t **doc_out,
                          char *checksum_out, unsigned long long *gen_out);

#endif /* NFTMC_DPI_POLICY_STORE_H */
