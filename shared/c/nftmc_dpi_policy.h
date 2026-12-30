/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_POLICY_H
#define NFTMC_DPI_POLICY_H

#include "nftmc_json.h"

/*
 * DPI policy artifact contract (ROADMAP-2.0 Milestones 1-3).
 *
 * Single source of truth for the `dpi_policy.json` format shared by the
 * control plane (emitter: services/nftmc-api/modules/firewall/dpi.c) and the
 * nftmc-dpi daemon (consumer: services/nftmc-dpi/):
 *
 *   {
 *     "version": 1,
 *     "tenant_id": N,
 *     "count": N,
 *     "rules": [ {"mark","rule_id","table","chain","chain_id","statements"} ],
 *     "app_profiles": [ {"app_proto":"http","action":"allow"} ],
 *     "checksum": "<sha256 hex>"
 *   }
 *
 * The checksum covers the document serialized with the keys
 * version, tenant_id, count, rules, app_profiles — in that order, checksum
 * field excluded. JSON object key order is preserved by json_parse/
 * json_stringify, so a consumer verifies by rebuilding that projection from
 * the parsed document.
 *
 * `app_profiles` (Milestone 3): tenant-scoped application enforcement
 * profiles. `app_proto` is an nDPI-detected protocol name; `action` is
 * allow|drop|reject. The daemon enforces these on classified flows.
 */

/*
 * DPI steering mark band (docs/FIREWALL-MARKS.md). The upper band is reserved
 * for the nftmc DPI pipeline (NFQUEUE steering + TPROXY marks); user-authored
 * rules may only use marks below NFTMC_DPI_MARK_MIN (the AST renderer
 * rejects reserved-band literals).
 */
#define NFTMC_DPI_MARK_MIN 0x01000000u
#define NFTMC_DPI_MARK_MAX 0xFFFFFFFFu

/* True when `mark` falls in the reserved DPI steering band. */
static inline int nftmc_mark_dpi_reserved(unsigned long long mark) {
    return mark >= NFTMC_DPI_MARK_MIN && mark <= NFTMC_DPI_MARK_MAX;
}

/*
 * Build the checksum projection of `doc` (fresh object, caller frees).
 * Returns NULL when the document lacks any of the four projection keys.
 */
json_value_t *dpi_policy_projection(const json_value_t *doc);

/* Serialize the projection — the exact checksummed byte string (caller frees). */
char *dpi_policy_projection_json(const json_value_t *doc);

/* SHA-256 hex of the projection into out (needs 65 bytes); 0 on success. */
int dpi_policy_checksum(const json_value_t *doc, char *out, size_t outcap);

/*
 * Verify `doc`'s "checksum" field against the recomputed projection checksum.
 * Returns 0 when they match; -1 otherwise (reason in err, when given).
 */
int dpi_policy_verify(const json_value_t *doc, char *err, size_t errcap);

/*
 * Structural validation of a policy document (version, count/rules agreement,
 * entry shape, steering marks inside the reserved band). Use together with
 * dpi_policy_verify() when installing an artifact. Returns 0 or -1 (reason in
 * err, when given).
 */
int dpi_policy_validate_schema(const json_value_t *doc, char *err, size_t errcap);

#endif /* NFTMC_DPI_POLICY_H */
