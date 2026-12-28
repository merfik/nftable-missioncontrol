/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_AST_H
#define NFTMC_AST_H

#include <stddef.h>
#include "nftmc_json.h"

/* Return codes shared by all renderers. */
#define AST_OK            0
#define AST_ERR_INVALID  (-1) /* malformed AST / unsupported statement */
#define AST_ERR_OVERFLOW (-2) /* output buffer too small */
#define AST_ERR_UNSAFE   (-3) /* token would break out of the rule */

/*
 * DPI steering mark reservation (v2.0 DPI roadmap, Phase 0 — docs/ROADMAP-2.0.md).
 *
 * nftmc reserves the upper ct/meta mark band for the DPI inspection pipeline
 * (NFQUEUE steering + TPROXY marks assigned by nftmc-dpi). User-authored rules
 * must never reference a mark in this band, so the renderer rejects them: user
 * rules may only use marks below NFTMC_DPI_MARK_MIN. The roadmap's core steering
 * band is 0x01000000-0xFF000000; enforcement reserves the whole upper range
 * (>= 0x01000000) so no user mark can ever collide with DPI steering. See
 * docs/FIREWALL-MARKS.md for the full allocation.
 */
#define NFTMC_DPI_MARK_MIN 0x01000000u
#define NFTMC_DPI_MARK_MAX 0xFFFFFFFFu

/* True when `mark` falls in the reserved DPI steering band. */
static inline int nftmc_mark_dpi_reserved(unsigned long long mark) {
    return mark >= NFTMC_DPI_MARK_MIN && mark <= NFTMC_DPI_MARK_MAX;
}

/*
 * Render one AST statement (e.g. {"type":"match","left":"tcp dport","right":22}).
 * Writes a NUL-terminated string to out. On success *written (when non-NULL)
 * receives strlen(out). Returns AST_OK or one of the AST_ERR_* codes.
 */
int ast_render_statement(json_value_t *stmt, char *out, size_t cap, size_t *written);

/*
 * Render a complete rule: either an AST v1 object {"statements":[...],
 * "comment":"..."} or the legacy {"match":"...","action":"..."} form.
 * Appends an escaped `comment "..."` when the AST carries one.
 */
int ast_render_rule(json_value_t *rule, char *out, size_t cap, size_t *written);

/* Same, optionally skipping the AST's own "comment" field (nft_rules.comment wins). */
int ast_render_rule_opts(json_value_t *rule, int include_comment,
                         char *out, size_t cap, size_t *written);

/* Convenience wrapper: parse expr_json then ast_render_rule(). */
int ast_render_rule_json(const char *expr_json, char *out, size_t cap);

/*
 * Append ` comment "..."` for a plain nft_rules.comment value (or nothing for
 * NULL/empty). Returns AST_OK, AST_ERR_OVERFLOW or AST_ERR_INVALID.
 */
int ast_render_comment(const char *comment, char *out, size_t cap);

/* Strict UTF-8 validation (rejects overlongs, surrogates, > U+10FFFF). */
int nft_utf8_is_valid(const char *s);

/* nft identifiers (table/chain names): [A-Za-z0-9_.-], 1..63 chars. */
int nft_name_is_valid(const char *name);

/*
 * Validate an expr_raw override: valid UTF-8, a single statement, and no
 * characters/keywords that could escape the rule (; { } " \ #, newlines,
 * flush/delete/add table, include, define, ...).
 */
int nft_expr_raw_is_safe(const char *raw);

/* ---------- chain / table rendering (render.c) ---------- */

/*
 * Callback that appends generated text at out[*written] and advances *written.
 * Must never write past cap and must return an AST_* code.
 */
typedef int (*nft_render_fn)(void *ctx, char *out, size_t cap, size_t *written);

typedef struct {
    const char *name;
    const char *type;     /* NULL/"" for a regular (non-base) chain */
    const char *hook;     /* NULL/"" for a regular chain */
    const char *priority;
    const char *policy;
    nft_render_fn render_rules; /* optional: writes the rule lines */
    void *ctx;
} nft_chain_spec_t;

typedef struct {
    const char *value; /* element value, normalized by the renderer */
    int timeout;       /* optional per-element timeout in seconds, 0 = set default */
} nft_set_element_spec_t;

typedef struct {
    const char *name;
    const char *type;  /* ipv4_addr, ipv6_addr, inet_service, inet_proto, ether_addr */
    const char *flags; /* comma/space separated: interval, timeout (or NULL/"") */
    int timeout;       /* optional default timeout in seconds, 0 = none */
    const nft_set_element_spec_t *elements;
    size_t element_count;
} nft_set_spec_t;

typedef struct {
    const char *family;  /* ip, ip6, inet, arp, bridge, netdev */
    const char *name;
    const nft_chain_spec_t *chains;
    size_t chain_count;
    const nft_set_spec_t *sets; /* rendered before chains */
    size_t set_count;
} nft_table_spec_t;

/* Render one chain (header, optional base-chain attributes, rules, closing brace). */
int nft_render_chain(const nft_chain_spec_t *chain, char *out, size_t cap, size_t *written);

/*
 * Render one named `set <name> { ... }` block (type, flags, timeout and
 * deterministically sorted elements). Elements are normalized and validated
 * with the named-set rules; invalid definitions return AST_ERR_INVALID.
 */
int nft_render_set(const nft_set_spec_t *set, char *out, size_t cap, size_t *written);

/* Render a full `table <family> <name> { ... }` block (sets before chains). */
int nft_render_table(const nft_table_spec_t *table, char *out, size_t cap, size_t *written);

#endif
