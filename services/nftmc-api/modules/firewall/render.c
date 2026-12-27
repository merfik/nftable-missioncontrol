/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ast.h"
#include "sets.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Structural nft rendering: table/chain wrappers around rendered rules. */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    int err;
} sb_t;

static void sb_init(sb_t *sb, char *buf, size_t cap) {
    sb->buf = buf;
    sb->cap = cap;
    sb->len = 0;
    sb->err = AST_OK;
    if (cap) buf[0] = '\0';
}

static void sb_addf(sb_t *sb, const char *fmt, ...) {
    if (sb->err != AST_OK) return;
    if (sb->len >= sb->cap) { sb->err = AST_ERR_OVERFLOW; return; }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sb->cap - sb->len) { sb->err = AST_ERR_OVERFLOW; return; }
    sb->len += (size_t)n;
}

static int sb_status(const sb_t *sb) {
    return sb->err ? sb->err : AST_OK;
}

static int valid_family(const char *f) {
    static const char *families[] = {"ip", "ip6", "inet", "arp", "bridge", "netdev", NULL};
    for (int i = 0; families[i]; i++) if (strcmp(f, families[i]) == 0) return 1;
    return 0;
}

static int valid_hook(const char *h) {
    static const char *hooks[] = {"prerouting", "input", "forward", "output", "postrouting", "ingress", "egress", NULL};
    for (int i = 0; hooks[i]; i++) if (strcmp(h, hooks[i]) == 0) return 1;
    return 0;
}

static int valid_chain_type(const char *t) {
    return strcmp(t, "filter") == 0 || strcmp(t, "route") == 0 || strcmp(t, "nat") == 0;
}

static int valid_policy(const char *p) {
    return strcmp(p, "accept") == 0 || strcmp(p, "drop") == 0;
}

static int valid_priority(const char *p) {
    if (!p || !*p) return 0;
    if (*p == '-') p++;
    if (!*p) return 0;
    for (; *p; p++) if (*p < '0' || *p > '9') return 0;
    return 1;
}

static int append_chain(sb_t *sb, const nft_chain_spec_t *chain) {
    if (!chain || !nft_name_is_valid(chain->name)) return AST_ERR_INVALID;
    sb_addf(sb, "  chain %s {\n", chain->name);
    if (sb->err != AST_OK) return sb->err;

    if (chain->hook && *chain->hook) {
        const char *type = (chain->type && *chain->type) ? chain->type : "filter";
        const char *priority = (chain->priority && *chain->priority) ? chain->priority : "0";
        const char *policy = (chain->policy && *chain->policy) ? chain->policy : "accept";
        if (!valid_chain_type(type) || !valid_hook(chain->hook) ||
            !valid_priority(priority) || !valid_policy(policy)) {
            return AST_ERR_INVALID;
        }
        sb_addf(sb, "    type %s hook %s priority %s; policy %s;\n",
                type, chain->hook, priority, policy);
        if (sb->err != AST_OK) return sb->err;
    }

    if (chain->render_rules) {
        size_t off = sb->len;
        int rc = chain->render_rules(chain->ctx, sb->buf, sb->cap, &off);
        if (rc != AST_OK) return rc;
        if (off > sb->cap) return AST_ERR_OVERFLOW;
        sb->len = off;
        sb->buf[sb->len] = '\0';
    }

    sb_addf(sb, "  }\n");
    return sb->err;
}

int nft_render_chain(const nft_chain_spec_t *chain, char *out, size_t cap, size_t *written) {
    if (!out || cap == 0) return AST_ERR_INVALID;
    sb_t sb;
    sb_init(&sb, out, cap);
    int rc = append_chain(&sb, chain);
    if (rc != AST_OK) return rc;
    if (written) *written = sb.len;
    return AST_OK;
}

typedef struct {
    char value[NFT_SET_MAX_VALUE_LEN + 1];
    int timeout;
} set_elem_norm_t;

static int cmp_set_elem(const void *a, const void *b) {
    const set_elem_norm_t *x = (const set_elem_norm_t *)a;
    const set_elem_norm_t *y = (const set_elem_norm_t *)b;
    return strcmp(x->value, y->value);
}

static int append_set(sb_t *sb, const nft_set_spec_t *set) {
    if (!set || !nft_set_name_is_valid(set->name) ||
        !nft_set_type_is_valid(set->type)) {
        return AST_ERR_INVALID;
    }
    char flags[NFT_SET_MAX_FLAGS_LEN + 1];
    if (nft_set_flags_normalize(set->flags, flags, sizeof(flags)) != 0)
        return AST_ERR_INVALID;
    int interval = nft_set_flags_has(flags, "interval");
    int has_timeout_flag = nft_set_flags_has(flags, "timeout");

    if (set->timeout < 0) return AST_ERR_INVALID;
    if (set->timeout > 0 && !nft_set_timeout_is_valid(set->timeout))
        return AST_ERR_INVALID;
    if (set->element_count > NFT_SET_MAX_ELEMENTS) return AST_ERR_INVALID;
    if (set->element_count > 0 && !set->elements) return AST_ERR_INVALID;

    set_elem_norm_t *items = NULL;
    if (set->element_count > 0) {
        items = calloc(set->element_count, sizeof(*items));
        if (!items) return AST_ERR_INVALID;
        for (size_t i = 0; i < set->element_count; i++) {
            const nft_set_element_spec_t *e = &set->elements[i];
            if (!e->value ||
                nft_set_element_normalize(set->type, interval, e->value,
                                          items[i].value, sizeof(items[i].value)) != 0) {
                free(items);
                return AST_ERR_INVALID;
            }
            if (e->timeout < 0) {
                free(items);
                return AST_ERR_INVALID;
            }
            if (e->timeout > 0) {
                if (!has_timeout_flag || !nft_set_timeout_is_valid(e->timeout)) {
                    free(items);
                    return AST_ERR_INVALID;
                }
            }
            items[i].timeout = e->timeout;
        }
        if (set->element_count > 1) {
            qsort(items, set->element_count, sizeof(*items), cmp_set_elem);
            for (size_t i = 1; i < set->element_count; i++) {
                if (strcmp(items[i - 1].value, items[i].value) == 0) {
                    free(items);
                    return AST_ERR_INVALID;
                }
            }
        }
    }

    sb_addf(sb, "  set %s {\n", set->name);
    sb_addf(sb, "    type %s\n", set->type);
    if (flags[0]) sb_addf(sb, "    flags %s\n", flags);
    if (set->timeout > 0) sb_addf(sb, "    timeout %ds\n", set->timeout);
    if (set->element_count > 0) {
        sb_addf(sb, "    elements = {\n");
        for (size_t i = 0; i < set->element_count; i++) {
            if (items[i].timeout > 0) {
                sb_addf(sb, "      %s timeout %ds%s\n", items[i].value,
                        items[i].timeout,
                        i + 1 < set->element_count ? "," : "");
            } else {
                sb_addf(sb, "      %s%s\n", items[i].value,
                        i + 1 < set->element_count ? "," : "");
            }
        }
        sb_addf(sb, "    }\n");
    }
    sb_addf(sb, "  }\n");
    free(items);
    return sb_status(sb);
}

int nft_render_set(const nft_set_spec_t *set, char *out, size_t cap, size_t *written) {
    if (!out || cap == 0) return AST_ERR_INVALID;
    sb_t sb;
    sb_init(&sb, out, cap);
    int rc = append_set(&sb, set);
    if (rc != AST_OK) return rc;
    if (written) *written = sb.len;
    return AST_OK;
}

int nft_render_table(const nft_table_spec_t *table, char *out, size_t cap, size_t *written) {
    if (!table || !out || cap == 0) return AST_ERR_INVALID;
    if (!valid_family(table->family) || !nft_name_is_valid(table->name)) return AST_ERR_INVALID;
    sb_t sb;
    sb_init(&sb, out, cap);
    sb_addf(&sb, "table %s %s {\n", table->family, table->name);
    if (sb.err != AST_OK) return sb.err;
    for (size_t i = 0; i < table->set_count; i++) {
        int rc = append_set(&sb, &table->sets[i]);
        if (rc != AST_OK) return rc;
    }
    for (size_t i = 0; i < table->chain_count; i++) {
        int rc = append_chain(&sb, &table->chains[i]);
        if (rc != AST_OK) return rc;
    }
    sb_addf(&sb, "}\n");
    if (sb.err != AST_OK) return sb.err;
    if (written) *written = sb.len;
    return AST_OK;
}
