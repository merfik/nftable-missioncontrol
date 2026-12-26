/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ast.h"
#include <stdarg.h>
#include <stdio.h>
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

int nft_render_table(const nft_table_spec_t *table, char *out, size_t cap, size_t *written) {
    if (!table || !out || cap == 0) return AST_ERR_INVALID;
    if (!valid_family(table->family) || !nft_name_is_valid(table->name)) return AST_ERR_INVALID;
    sb_t sb;
    sb_init(&sb, out, cap);
    sb_addf(&sb, "table %s %s {\n", table->family, table->name);
    if (sb.err != AST_OK) return sb.err;
    for (size_t i = 0; i < table->chain_count; i++) {
        int rc = append_chain(&sb, &table->chains[i]);
        if (rc != AST_OK) return rc;
    }
    sb_addf(&sb, "}\n");
    if (sb.err != AST_OK) return sb.err;
    if (written) *written = sb.len;
    return AST_OK;
}
