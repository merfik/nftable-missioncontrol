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

#endif
