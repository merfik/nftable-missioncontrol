/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_SETS_H
#define NFTMC_SETS_H

#include <stddef.h>
#include "nftmc_json.h"

/*
 * Pure validation, normalization and diff helpers for first-class named
 * nftables sets. No database or nft binary access, so everything here is unit
 * testable and fuzzable.
 */

#define NFT_SET_MAX_ELEMENTS    65536
#define NFT_SET_MAX_TIMEOUT     31536000 /* 1 year, seconds */
#define NFT_SET_MAX_VALUE_LEN   127
#define NFT_SET_MAX_FLAGS_LEN   63

/* Allowed set types. */
int nft_set_type_is_valid(const char *type);

/* nft identifiers plus reserved-keyword guard for set names. */
int nft_set_name_is_valid(const char *name);

/*
 * Names reserved for nftmc system-owned sets (ROADMAP-2.0 Milestone 2). The
 * nftmc-dpi quarantine feedback loop manages these sets (timed elements,
 * own audit trail); the tenant set API never mutates them and transfer
 * documents/exports exclude them. System-owned rows carry nft_sets.system_owned.
 */
#define NFTMC_DPI_QUARANTINE_SET4 "dpi_quarantine4"
#define NFTMC_DPI_QUARANTINE_SET6 "dpi_quarantine6"

/* True when `name` is reserved for an nftmc system-owned set. */
int nft_set_name_is_system(const char *name);

/*
 * Normalize comma/space separated set flags into canonical order. Allowed
 * flags are `interval` and `timeout`; output is "interval,timeout" or "".
 * Returns 0 on success, -1 for unknown flags or a short buffer.
 */
int nft_set_flags_normalize(const char *flags_csv, char *out, size_t cap);

/* True when the normalized flag list contains `flag`. */
int nft_set_flags_has(const char *flags_csv, const char *flag);

/* Default or per-element timeout: 1..NFT_SET_MAX_TIMEOUT seconds. */
int nft_set_timeout_is_valid(int seconds);

/*
 * Validate and canonicalize one element value for a set type.
 * `interval` is non-zero when the set has the interval flag. Prefixes and
 * ranges are rejected unless interval is set. Writes the canonical value to
 * out (e.g. IPv4/IPv6 lowercase compressed text, masked CIDR, "a-b" range,
 * decimal port, lowercase ether/protocol). Returns 0 on success, -1 invalid.
 */
int nft_set_element_normalize(const char *type, int interval, const char *value,
                              char *out, size_t cap);

/*
 * Validate a set definition JSON object:
 *   {"name":"blocked4","type":"ipv4_addr","flags":["interval"],
 *    "timeout":3600,
 *    "elements":[{"value":"10.0.0.0/24","timeout":300}]}
 * `flags` may be an array of strings or a comma separated string. `timeout`
 * is the optional default timeout in seconds. Elements are validated,
 * normalized and sorted by value; duplicates are rejected.
 *
 * On success (when out_elements is non-NULL) *out_elements receives a new
 * JSON array of {"value":string,"timeout":number|null} objects, sorted by
 * value. flags_out/timeout_out receive the normalized definitions.
 * Returns 0 on success, -1 with a message in err.
 */
int nft_set_validate_definition(json_value_t *def, json_value_t **out_elements,
                                char *flags_out, size_t flags_cap,
                                int *timeout_out, char *err, size_t errcap);

/*
 * Return a new definition object with patch's top-level fields (name, type,
 * flags, timeout, elements) replacing those in existing. Fields absent from
 * patch are kept; an explicit null clears flags/timeout/elements. Returns a
 * deep copy with no shared references, or NULL on invalid input/OOM.
 */
json_value_t *nft_set_definition_merge(const json_value_t *existing,
                                       const json_value_t *patch);

/* Element-level timeout change / add / remove diff between two arrays of
 * {"value":...,"timeout":...} objects. NULL arrays count as empty. */
typedef struct {
    int added;
    int removed;
    int changed;
} nft_elem_diff_t;

int nft_set_diff_elements(const json_value_t *old_elements,
                          const json_value_t *new_elements,
                          nft_elem_diff_t *out);

/*
 * Build incremental nft commands reconciling one set's elements from
 * old_elements to new_elements:
 *   delete element <family> <table> <set> { <value> }
 *   add element <family> <table> <set> { <value> [timeout <secs>s] }
 * Added values emit add, removed values emit delete, and timeout changes emit
 * a delete followed by an add (replace). Commands are ordered deterministically
 * by value. On success *script_out receives a malloc'd string (empty when
 * there are no changes) and *out (optional) receives the counts. Returns 0 on
 * success, -1 on invalid input or allocation failure.
 */
int nft_set_diff_script(const char *family, const char *table, const char *name,
                        const json_value_t *old_elements,
                        const json_value_t *new_elements,
                        char **script_out, nft_elem_diff_t *out);

/*
 * Compare named sets in two firewall export documents (version 1 or 2, as
 * produced by transfer_export_tenant()). NULL or missing tables are treated as an
 * empty configuration. *out_diffs receives a new JSON array with one entry
 * per added, removed or changed set:
 *   {"family":"inet","table":"filter","set":"blocked4",
 *    "change":"added"|"removed"|"updated",
 *    "definition_changed":false,
 *    "added":1,"removed":0,"changed":0,
 *    "script":"add element inet filter blocked4 { 10.0.0.2 }\n"}
 * Sets whose definition and elements are unchanged are omitted. The script
 * field is the incremental element reconciliation script (empty when only
 * the definition changed). Returns 0 on success, -1 on malformed input or
 * allocation failure.
 */
int nft_set_diff_documents(const json_value_t *old_doc,
                           const json_value_t *new_doc,
                           json_value_t **out_diffs);

#endif
