/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_FEEDS_H
#define NFTMC_FEEDS_H

#include <stddef.h>
#include "nftmc_json.h"

/*
 * Pure threat-intel feed parsing helpers (v0.9.5). No network or database
 * access: feed text is untrusted input, so everything here is deterministic,
 * bounded and unit/fuzz testable.
 */

#define FEED_MAX_ELEMENT_LEN 127

typedef struct {
    int accepted;     /* elements kept after dedup + allowlist filtering */
    int duplicates;   /* repeated normalized values */
    int allowlisted;  /* elements dropped by the never-block allowlist */
    int rejected;     /* invalid lines */
} feed_parse_stats_t;

/*
 * Built-in never-block ranges (this-network, loopback, private, link-local,
 * CGNAT, multicast and reserved prefixes) for both families. Returns a new
 * JSON array of CIDR strings.
 */
json_value_t *feed_default_allowlist(void);

/*
 * Validate and normalize one never-block allowlist CIDR (IPv4 or IPv6).
 * Writes the canonical network form to out. Returns 0 on success, -1 invalid.
 */
int feed_allowlist_normalize(const char *cidr, char *out, size_t cap);

/*
 * Parse feed text into a normalized, deduplicated element list.
 *
 * `set_type` is "ipv4_addr" or "ipv6_addr". Each non-empty line is one IP or
 * CIDR; blank lines and lines starting with '#' are ignored, and address
 * ranges ("a-b") are rejected. Values are canonicalized with the named-set
 * element rules, duplicates are removed and
 * elements overlapping any allowlist CIDR are dropped (never-block). If more
 * than `max_elements` unique elements remain the feed is rejected rather than
 * silently truncated.
 *
 * On success (when out_elements is non-NULL) *out_elements receives a new JSON
 * array of {"value":string} objects sorted by value. Returns 0 on success, -1
 * with a message in err (invalid feed, oversize, or memory failure).
 */
int feed_parse_elements(const char *set_type, const char *text, size_t len,
                        int max_elements, const json_value_t *allowlist,
                        json_value_t **out_elements,
                        feed_parse_stats_t *stats, char *err, size_t errcap);

/*
 * Split a resolver feed source into individual domain names (comma or
 * whitespace separated). Writes at most max domains; returns the count or -1
 * when a token is empty/invalid or the list is empty.
 */
int feed_parse_domains(const char *source, char out[][128], size_t max,
                       char *err, size_t errcap);

/*
 * Resolve the given resolver source (comma/whitespace separated domains) and
 * write the public IPv4/IPv6 addresses matching `set_type` as a newline-
 * separated list to a malloc'd buffer. Non-public and wrong-family results are
 * skipped. Returns 0 on success (at least one address), -1 with err when no
 * public address could be resolved or resolution failed.
 */
int feed_resolve_public_ips(const char *source, const char *set_type,
                            char **out_text, size_t *out_len,
                            char *err, size_t errcap);

/* Validate a target table family/name pair used for feed rollouts. */
int feed_target_valid(const char *family, const char *table_name);

/*
 * Build a version-2 firewall export document containing one named set with
 * the given elements, suitable for a firewall_baseline policy template and
 * the existing rollout engine. `family`/`table_name`/`set_name` are validated
 * (set names against the nft identifier rules). On success *out receives a new
 * JSON document; returns 0 on success, -1 with err.
 */
int feed_build_document(const json_value_t *elements, const char *family,
                        const char *table_name, const char *set_name,
                        const char *set_type, json_value_t **out,
                        char *err, size_t errcap);

#endif
