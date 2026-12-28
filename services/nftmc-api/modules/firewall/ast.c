/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ast.h"
#include "sets.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Pure AST -> nft rule renderer.
 *
 * Supported input:
 *   Legacy: {"match":"tcp dport 22","action":"accept"}
 *   AST v1: {"statements":[{"type":"match","left":"tcp dport","op":"==","right":22},
 *                           {"type":"counter"},{"type":"accept"}],
 *            "comment":"allow ssh"}
 *
 * Every string fragment that ends up in the nft script is validated against a
 * strict character set so a stored expression can never terminate the rule and
 * inject new statements/tables.
 */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    int err; /* AST_OK or AST_ERR_OVERFLOW */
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

/* ---------- validation ---------- */

int nft_utf8_is_valid(const char *s) {
    if (!s) return 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned c = *p;
        if (c < 0x80) { p++; continue; }
        int n;
        unsigned cp;
        if ((c & 0xE0) == 0xC0) { n = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { n = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { n = 3; cp = c & 0x07; }
        else return 0;
        p++;
        for (int i = 0; i < n; i++) {
            if ((*p & 0xC0) != 0x80) return 0;
            cp = (cp << 6) | (*p & 0x3F);
            p++;
        }
        if (n == 1 && cp < 0x80) return 0;
        if (n == 2 && cp < 0x800) return 0;
        if (n == 3 && cp < 0x10000) return 0;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
    }
    return 1;
}

int nft_name_is_valid(const char *name) {
    if (!name) return 0;
    size_t n = strlen(name);
    if (n == 0 || n > 63) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (!isalnum(*p) && *p != '_' && *p != '.' && *p != '-') return 0;
    }
    return 1;
}

/* Strict validator for expression fragments: nft syntax characters only. */
static int valid_expr_token(const char *s) {
    if (!s || !*s || isspace((unsigned char)*s)) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (isalnum(*p)) continue;
        if (strchr(" ._:/@*(),!<>=&|+-", *p)) continue;
        return 0;
    }
    return 1;
}

static int word_present(const char *raw, const char *word) {
    size_t wlen = strlen(word);
    const char *p = raw;
    while ((p = strstr(p, word)) != NULL) {
        int left_ok = (p == raw) || (!isalnum((unsigned char)p[-1]) && p[-1] != '_');
        int right_ok = !isalnum((unsigned char)p[wlen]) && p[wlen] != '_';
        if (left_ok && right_ok) return 1;
        p += wlen;
    }
    return 0;
}

int nft_expr_raw_is_safe(const char *raw) {
    if (!raw || !*raw) return 0;
    if (!nft_utf8_is_valid(raw)) return 0;
    for (const unsigned char *p = (const unsigned char *)raw; *p; p++) {
        if (*p < 0x20) return 0;
        if (strchr(";{}\"\\#", *p)) return 0;
    }
    /* No rule-namespace escapes: these only make sense at the top level. */
    static const char *blocked[] = {
        "flush", "delete", "table", "chain", "ruleset", "include",
        "define", "rename", "list", "insert", "replace", "create", "destroy", NULL
    };
    for (int i = 0; blocked[i]; i++) {
        if (word_present(raw, blocked[i])) return 0;
    }
    return 1;
}

/* ---------- value rendering ---------- */

static int render_value(sb_t *sb, json_value_t *v) {
    if (!v) return AST_ERR_INVALID;
    switch (v->type) {
        case JSON_STRING:
            if (!valid_expr_token(v->data.string)) return AST_ERR_UNSAFE;
            sb_addf(sb, "%s", v->data.string);
            return sb_status(sb);
        case JSON_NUMBER: {
            double d = v->data.number;
            if (d == (double)(long long)d) sb_addf(sb, "%lld", (long long)d);
            else sb_addf(sb, "%g", d);
            return sb_status(sb);
        }
        case JSON_BOOL:
            sb_addf(sb, "%s", v->data.boolean ? "true" : "false");
            return sb_status(sb);
        case JSON_NULL:
            sb_addf(sb, "null");
            return sb_status(sb);
        case JSON_ARRAY: {
            sb_addf(sb, "{ ");
            for (size_t i = 0; i < v->data.array.count; i++) {
                if (i > 0) sb_addf(sb, ", ");
                int rc = render_value(sb, v->data.array.items[i]);
                if (rc != AST_OK) return rc;
            }
            sb_addf(sb, " }");
            return sb_status(sb);
        }
        case JSON_OBJECT: {
            json_value_t *ref = json_object_get(v, "@set");
            if (ref) {
                if (ref->type != JSON_STRING ||
                    !nft_set_name_is_valid(ref->data.string)) {
                    return AST_ERR_INVALID;
                }
                sb_addf(sb, "@%s", ref->data.string);
                return sb_status(sb);
            }
            json_value_t *set = json_object_get(v, "set");
            if (set) return render_value(sb, set);
            json_value_t *val = json_object_get(v, "value");
            if (val) return render_value(sb, val);
            return AST_ERR_INVALID;
        }
    }
    return AST_ERR_INVALID;
}

/* True when an expression field (left/key) references a packet mark: "mark",
 * "ct mark", "meta mark", ... — a trailing "mark" token at a word boundary. */
static int expr_field_is_mark(const char *s) {
    if (!s) return 0;
    size_t n = strlen(s);
    if (n == 4) return strcmp(s, "mark") == 0;
    return n > 5 && s[n - 5] == ' ' && strcmp(s + n - 4, "mark") == 0;
}

/* True when `right` is a literal integer inside the reserved DPI mark band.
 * Non-literal or non-numeric values (sets, expressions) are left alone. */
static int expr_right_is_reserved_mark(const json_value_t *right) {
    if (!right) return 0;
    unsigned long long v = 0;
    char *end = NULL;
    if (right->type == JSON_NUMBER) {
        double d = right->data.number;
        if (!(d >= 0.0) || d > 4294967295.0) return 0; /* not a clean 32-bit mark */
        v = (unsigned long long)d;
    } else if (right->type == JSON_STRING) {
        v = strtoull(right->data.string, &end, 0);
        if (!end || *end != '\0') return 0; /* not a pure integer literal */
    } else {
        return 0;
    }
    return nftmc_mark_dpi_reserved(v);
}

/* <left> [<op> <right>] - left/op/right or key/op/right. */
static int render_expr(sb_t *sb, json_value_t *st) {
    const char *left = json_get_string(st, "left", NULL);
    if (!left) left = json_get_string(st, "key", NULL);
    if (!left || !*left) return AST_ERR_INVALID;
    if (!valid_expr_token(left)) return AST_ERR_UNSAFE;
    sb_addf(sb, "%s", left);

    json_value_t *right = json_object_get(st, "right");
    /* User rules may not reference the reserved DPI steering mark band. */
    if (expr_field_is_mark(left) && expr_right_is_reserved_mark(right))
        return AST_ERR_INVALID;
    if (!right) return sb_status(sb);

    const char *op = json_get_string(st, "op", "==");
    if (!op) op = "==";
    if (strcmp(op, "in") == 0) {
        int is_set = right->type == JSON_ARRAY ||
                     (right->type == JSON_OBJECT &&
                      (json_object_get(right, "set") || json_object_get(right, "@set")));
        sb_addf(sb, " ");
        if (is_set) {
            return render_value(sb, right);
        }
        sb_addf(sb, "{ ");
        int rc = render_value(sb, right);
        if (rc != AST_OK) return rc;
        sb_addf(sb, " }");
        return sb_status(sb);
    }
    if (strcmp(op, "==") == 0 || strcmp(op, "eq") == 0) {
        sb_addf(sb, " ");
    } else if (strcmp(op, "!=") == 0 || strcmp(op, "ne") == 0) {
        sb_addf(sb, " != ");
    } else {
        if (!valid_expr_token(op)) return AST_ERR_UNSAFE;
        sb_addf(sb, " %s ", op);
    }
    int rc = render_value(sb, right);
    if (rc != AST_OK) return rc;
    return sb_status(sb);
}

/* ---------- statement rendering ---------- */

static int is_bare_keyword(const char *type) {
    static const char *keywords[] = {
        "accept", "drop", "continue", "return", "notrack",
        "reset", "synproxy", "masquerade", NULL
    };
    for (int i = 0; keywords[i]; i++) {
        if (strcmp(type, keywords[i]) == 0) return 1;
    }
    return 0;
}

static int render_stmt(sb_t *sb, json_value_t *st) {
    if (!st || st->type != JSON_OBJECT) return AST_ERR_INVALID;
    const char *type = json_get_string(st, "type", NULL);
    if (!type) return AST_ERR_INVALID;

    if (strcmp(type, "match") == 0) return render_expr(sb, st);

    if (is_bare_keyword(type)) {
        sb_addf(sb, "%s", type);
        return sb_status(sb);
    }

    if (strcmp(type, "action") == 0) {
        const char *val = json_get_string(st, "value", NULL);
        if (!val || !valid_expr_token(val) || strchr(val, ' ')) return AST_ERR_INVALID;
        sb_addf(sb, "%s", val);
        return sb_status(sb);
    }

    if (strcmp(type, "jump") == 0 || strcmp(type, "goto") == 0) {
        const char *target = json_get_string(st, "target", NULL);
        if (!nft_name_is_valid(target)) return AST_ERR_INVALID;
        sb_addf(sb, "%s %s", type, target);
        return sb_status(sb);
    }

    if (strcmp(type, "log") == 0) {
        sb_addf(sb, "log");
        const char *prefix = json_get_string(st, "prefix", NULL);
        if (prefix && *prefix) {
            char escaped[512];
            if (ast_render_comment(prefix, escaped, sizeof(escaped)) != AST_OK) return AST_ERR_OVERFLOW;
            /* ast_render_comment yields ` comment "..."`; reuse only the quoted part. */
            const char *quoted = strstr(escaped, "\"");
            if (!quoted) return AST_ERR_INVALID;
            sb_addf(sb, " prefix %s", quoted);
        }
        const char *level = json_get_string(st, "level", NULL);
        if (level && *level) {
            if (!valid_expr_token(level)) return AST_ERR_UNSAFE;
            sb_addf(sb, " level %s", level);
        }
        return sb_status(sb);
    }

    if (strcmp(type, "counter") == 0) {
        sb_addf(sb, "counter");
        json_value_t *packets = json_object_get(st, "packets");
        json_value_t *bytes = json_object_get(st, "bytes");
        if (packets && packets->type == JSON_NUMBER)
            sb_addf(sb, " packets %lld", (long long)packets->data.number);
        if (bytes && bytes->type == JSON_NUMBER)
            sb_addf(sb, " bytes %lld", (long long)bytes->data.number);
        return sb_status(sb);
    }

    if (strcmp(type, "limit") == 0) {
        json_value_t *rate = json_object_get(st, "rate");
        if (!rate) {
            sb_addf(sb, "limit");
        } else {
            sb_addf(sb, "limit rate ");
            if (rate->type == JSON_STRING) {
                if (!valid_expr_token(rate->data.string)) return AST_ERR_UNSAFE;
                sb_addf(sb, "%s", rate->data.string);
            } else if (rate->type == JSON_NUMBER) {
                sb_addf(sb, "%g", rate->data.number);
            } else {
                return AST_ERR_INVALID;
            }
            const char *unit = json_get_string(st, "unit", NULL);
            if (unit && *unit) {
                if (!valid_expr_token(unit)) return AST_ERR_UNSAFE;
                sb_addf(sb, "/%s", unit);
            }
        }
        json_value_t *burst = json_object_get(st, "burst");
        if (burst && burst->type == JSON_NUMBER)
            sb_addf(sb, " burst %lld", (long long)burst->data.number);
        return sb_status(sb);
    }

    if (strcmp(type, "queue") == 0) {
        sb_addf(sb, "queue");
        json_value_t *num = json_object_get(st, "num");
        if (num && num->type == JSON_NUMBER)
            sb_addf(sb, " num %lld", (long long)num->data.number);
        const char *flags = json_get_string(st, "flags", NULL);
        if (flags && *flags) {
            if (!valid_expr_token(flags)) return AST_ERR_UNSAFE;
            sb_addf(sb, " flags %s", flags);
        }
        return sb_status(sb);
    }

    if (strcmp(type, "reject") == 0) {
        sb_addf(sb, "reject");
        const char *with = json_get_string(st, "with", NULL);
        if (with && *with) {
            if (!valid_expr_token(with)) return AST_ERR_UNSAFE;
            const char *reject_type = json_get_string(st, "reject_type", NULL);
            if (reject_type && *reject_type) {
                if (!valid_expr_token(reject_type)) return AST_ERR_UNSAFE;
                sb_addf(sb, " with %s type %s", with, reject_type);
            } else {
                sb_addf(sb, " with %s", with);
            }
        }
        return sb_status(sb);
    }

    if (strcmp(type, "dnat") == 0 || strcmp(type, "snat") == 0 ||
        strcmp(type, "redirect") == 0 || strcmp(type, "tproxy") == 0 ||
        strcmp(type, "dup") == 0 || strcmp(type, "fwd") == 0) {
        sb_addf(sb, "%s", type);
        const char *to = json_get_string(st, "to", NULL);
        if (to && *to) {
            if (!valid_expr_token(to)) return AST_ERR_UNSAFE;
            sb_addf(sb, " to %s", to);
            return sb_status(sb);
        }
        return render_expr(sb, st);
    }

    /* Generic keyword statements whose tail is a normal expression. */
    static const struct { const char *type; const char *prefix; } expr_stmts[] = {
        {"set", "set "}, {"ct", "ct "}, {"meta", "meta "}, {"fib", "fib "},
        {"osf", "osf "}, {"socket", "socket "}, {"meter", "meter "},
        {"map", "map "}, {"flow", "flow "}, {"payload", ""}, {NULL, NULL}
    };
    for (int i = 0; expr_stmts[i].type; i++) {
        if (strcmp(type, expr_stmts[i].type) == 0) {
            sb_addf(sb, "%s", expr_stmts[i].prefix);
            return render_expr(sb, st);
        }
    }

    return AST_ERR_INVALID;
}

int ast_render_statement(json_value_t *stmt, char *out, size_t cap, size_t *written) {
    if (!out || cap == 0) return AST_ERR_INVALID;
    sb_t sb;
    sb_init(&sb, out, cap);
    int rc = render_stmt(&sb, stmt);
    if (rc != AST_OK) return rc;
    if (written) *written = sb.len;
    return AST_OK;
}

/* ---------- public string handling ---------- */

static int escape_nft_string(const char *in, char *out, size_t cap) {
    size_t pos = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        char tmp[3] = {0};
        const char *piece = tmp;
        if (*p == '"' || *p == '\\') { tmp[0] = '\\'; tmp[1] = (char)*p; }
        else if (*p == '\n' || *p == '\r' || *p == '\t') { tmp[0] = ' '; }
        else if (*p < 0x20) { continue; }
        else { tmp[0] = (char)*p; }
        size_t n = strlen(piece);
        if (pos + n + 1 > cap) return AST_ERR_OVERFLOW;
        memcpy(out + pos, piece, n);
        pos += n;
    }
    out[pos] = '\0';
    return AST_OK;
}

int ast_render_comment(const char *comment, char *out, size_t cap) {
    if (!out || cap == 0) return AST_ERR_INVALID;
    out[0] = '\0';
    if (!comment || !*comment) return AST_OK;
    if (!nft_utf8_is_valid(comment)) return AST_ERR_INVALID;
    char escaped[1024];
    int rc = escape_nft_string(comment, escaped, sizeof(escaped));
    if (rc != AST_OK) return rc;
    int n = snprintf(out, cap, " comment \"%s\"", escaped);
    return (n > 0 && (size_t)n < cap) ? AST_OK : AST_ERR_OVERFLOW;
}

/* Legacy match/action strings: no injection into the surrounding script. */
static int valid_legacy_text(const char *s) {
    if (!s || !*s) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == ';' || *p == '\n' || *p == '\r' || *p == '"' ||
            *p == '{' || *p == '}' || *p == '#' || *p == '\\') return 0;
        if (*p < 0x20) return 0;
    }
    return 1;
}

static int render_rule_impl(json_value_t *rule, int include_comment,
                            char *out, size_t cap, size_t *written) {
    if (!rule || rule->type != JSON_OBJECT || !out || cap == 0) return AST_ERR_INVALID;
    sb_t sb;
    sb_init(&sb, out, cap);

    const char *match = json_get_string(rule, "match", NULL);
    const char *action = json_get_string(rule, "action", NULL);
    if (match && action) {
        if (!valid_legacy_text(match) || !valid_legacy_text(action)) return AST_ERR_UNSAFE;
        sb_addf(&sb, "%s %s", match, action);
    } else {
        json_value_t *stmts = json_object_get(rule, "statements");
        if (!stmts || stmts->type != JSON_ARRAY || stmts->data.array.count == 0)
            return AST_ERR_INVALID;
        for (size_t i = 0; i < stmts->data.array.count; i++) {
            if (i > 0) sb_addf(&sb, " ");
            int rc = render_stmt(&sb, stmts->data.array.items[i]);
            if (rc != AST_OK) return rc;
        }
    }

    const char *comment = include_comment ? json_get_string(rule, "comment", NULL) : NULL;
    if (comment && *comment) {
        char cmt[1100];
        int rc = ast_render_comment(comment, cmt, sizeof(cmt));
        if (rc != AST_OK) return rc;
        sb_addf(&sb, "%s", cmt);
    }

    if (sb.err != AST_OK) return sb.err;
    if (written) *written = sb.len;
    return AST_OK;
}

int ast_render_rule(json_value_t *rule, char *out, size_t cap, size_t *written) {
    return render_rule_impl(rule, 1, out, cap, written);
}

int ast_render_rule_opts(json_value_t *rule, int include_comment,
                         char *out, size_t cap, size_t *written) {
    return render_rule_impl(rule, include_comment, out, cap, written);
}

int ast_render_rule_json(const char *expr_json, char *out, size_t cap) {
    if (!expr_json || !*expr_json || !out || cap == 0) return AST_ERR_INVALID;
    char *err = NULL;
    json_value_t *j = json_parse(expr_json, strlen(expr_json), &err);
    free(err);
    if (!j) return AST_ERR_INVALID;
    int rc = ast_render_rule(j, out, cap, NULL);
    json_free(j);
    return rc;
}
