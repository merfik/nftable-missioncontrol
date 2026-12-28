/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "dpi.h"

#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <regex.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/*
 * AST v2 statement validation (ROADMAP-2.0 Milestone 1).
 *
 * Every field of a v2 statement is validated strictly: exact key sets per
 * statement type, charset/length caps for tokens and values, wildcard or
 * compile-checked regex patterns. Invalid statements are rejected before they
 * can reach the split compiler or the userspace policy artifact.
 */

#define DPI_REGEX_MAX   512  /* max length of a user-supplied regex */
#define DPI_VALUE_MAX   512  /* max length of an l7_match value */
#define DPI_SNI_MAX     253  /* max length of an SNI pattern (DNS name limit) */
#define DPI_TOKEN_MAX   63   /* max length of generic tokens */
#define DPI_PROTO_MAX   32   /* max length of an l7 protocol name */

static void dpi_err(char *err, size_t errcap, const char *fmt, ...) {
    if (!err || errcap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errcap, fmt, ap);
    va_end(ap);
}

/* ---------- strict primitives ---------- */

/* Identifier-style token: [A-Za-z0-9_.-], 1..maxlen chars. */
static int valid_token(const char *s, size_t maxlen) {
    if (!s || !*s) return 0;
    size_t n = strlen(s);
    if (n > maxlen) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!isalnum(*p) && *p != '_' && *p != '.' && *p != '-') return 0;
    }
    return 1;
}

/* l7 protocol name: lowercase [a-z0-9_-], must start with a letter. */
static int valid_protocol(const char *s) {
    if (!valid_token(s, DPI_PROTO_MAX)) return 0;
    return isalpha((unsigned char)s[0]) && islower((unsigned char)s[0]);
}

/*
 * Wildcard SNI pattern: DNS-label style, `*` allowed only as a complete
 * label ("*.example.com", "*"). Labels are [A-Za-z0-9-], 1..63 chars, no
 * leading/trailing hyphen; total length <= 253.
 */
static int valid_wildcard_pattern(const char *s) {
    if (!s || !*s) return 0;
    size_t n = strlen(s);
    if (n > DPI_SNI_MAX) return 0;
    if (strcmp(s, "*") == 0) return 1;
    const char *start = s;
    for (const char *p = s;; p++) {
        if (*p != '.' && *p != '\0') continue;
        size_t len = (size_t)(p - start);
        if (len == 0 || len > 63) return 0;
        if (start[0] == '-' || start[len - 1] == '-') return 0;
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)start[i];
            if (c == '*') {
                /* `*` only as a full label */
                if (len != 1) return 0;
                continue;
            }
            if (!isalnum(c) && c != '-') return 0;
        }
        if (*p == '\0') return 1;
        start = p + 1;
    }
}

/*
 * Strict printable-ASCII value for l7_match: 1..maxlen chars from
 * 0x20..0x7E minus characters that could confuse logs/JSON or the future
 * policy consumers (quote, backslash, comment/chain keys, braces).
 */
static int valid_l7_value(const char *s, size_t maxlen) {
    if (!s || !*s) return 0;
    size_t n = strlen(s);
    if (n > maxlen) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p > 0x7E) return 0;
        if (strchr("\"\\;#{}", (char)*p)) return 0;
    }
    return 1;
}

/* POSIX ERE compile check with a length cap. */
static int valid_regex(const char *s, size_t maxlen, char *err, size_t errcap) {
    if (!s || !*s) return 0;
    if (strlen(s) > maxlen) {
        dpi_err(err, errcap, "regex too long (max %zu)", maxlen);
        return 0;
    }
    regex_t re;
    int rc = regcomp(&re, s, REG_EXTENDED | REG_NOSUB);
    if (rc != 0) {
        char buf[160];
        regerror(rc, &re, buf, sizeof(buf));
        dpi_err(err, errcap, "invalid regex: %s", buf);
        regfree(&re);
        return 0;
    }
    regfree(&re);
    return 1;
}

/* UTF-8 sanity for every string field. */
static int utf8_ok(const char *s) {
    return s && nft_utf8_is_valid(s);
}

/* ---------- key-set helpers ---------- */

static int has_key(const json_value_t *obj, const char *key) {
    return json_object_get((json_value_t *)obj, key) != NULL;
}

/* Every key of the object must appear in `allowed` (NULL-terminated list). */
static int keys_allowed(const json_value_t *st, const char *const *allowed,
                        char *err, size_t errcap) {
    const json_value_t *o = st;
    for (size_t i = 0; i < o->data.object.count; i++) {
        const char *k = o->data.object.keys[i];
        int ok = 0;
        for (int j = 0; allowed[j]; j++) {
            if (strcmp(k, allowed[j]) == 0) { ok = 1; break; }
        }
        if (!ok) {
            dpi_err(err, errcap, "unknown key \"%s\"", k);
            return 0;
        }
    }
    return 1;
}

/* All names in `required` must be present. */
static int keys_present(const json_value_t *st, const char *const *required,
                        char *err, size_t errcap) {
    for (int i = 0; required[i]; i++) {
        if (!has_key(st, required[i])) {
            dpi_err(err, errcap, "missing required key \"%s\"", required[i]);
            return 0;
        }
    }
    return 1;
}

/* Optional boolean field, when present must be JSON_BOOL. */
static int check_opt_bool(const json_value_t *st, const char *key,
                          char *err, size_t errcap) {
    const json_value_t *v = json_object_get((json_value_t *)st, key);
    if (!v) return 1;
    if (v->type != JSON_BOOL) {
        dpi_err(err, errcap, "\"%s\" must be a boolean", key);
        return 0;
    }
    return 1;
}

/* Required integer field within [lo, hi]; rejects non-numbers and fractions. */
static int check_int_range(const json_value_t *st, const char *key,
                           long long lo, long long hi,
                           char *err, size_t errcap) {
    const json_value_t *v = json_object_get((json_value_t *)st, key);
    if (!v) {
        dpi_err(err, errcap, "missing required key \"%s\"", key);
        return 0;
    }
    if (v->type != JSON_NUMBER) {
        dpi_err(err, errcap, "\"%s\" must be a number", key);
        return 0;
    }
    double d = v->data.number;
    if (d != (double)(long long)d) {
        dpi_err(err, errcap, "\"%s\" must be an integer", key);
        return 0;
    }
    long long iv = (long long)d;
    if (iv < lo || iv > hi) {
        dpi_err(err, errcap, "\"%s\" out of range [%lld, %lld]", key, lo, hi);
        return 0;
    }
    return 1;
}

/* Enum field: present, one of the NULL-terminated options. */
static int check_enum(const json_value_t *st, const char *key,
                      const char *const *options, char *err, size_t errcap) {
    const char *s = json_get_string((json_value_t *)st, key, NULL);
    if (!s) {
        if (has_key(st, key)) dpi_err(err, errcap, "\"%s\" must be a string", key);
        else dpi_err(err, errcap, "missing required key \"%s\"", key);
        return 0;
    }
    for (int i = 0; options[i]; i++) {
        if (strcmp(s, options[i]) == 0) return 1;
    }
    dpi_err(err, errcap, "\"%s\" must be one of:", key);
    for (int i = 0; options[i]; i++) dpi_err(err, errcap, " %s", options[i]);
    return 0;
}

/* ---------- per-type validators ---------- */

static int validate_dpi(const json_value_t *st, char *err, size_t errcap) {
    static const char *allowed_queue[] = {"type", "mode", "queue_num", NULL};
    static const char *allowed_tproxy[] = {"type", "mode", "port",
                                           "bypass4", "bypass6", NULL};
    static const char *required[] = {"type", "mode", NULL};
    static const char *modes[] = {"queue", "tproxy", NULL};

    if (!keys_present(st, required, err, errcap)) return 0;
    if (!check_enum(st, "mode", modes, err, errcap)) return 0;
    const char *mode = json_get_string((json_value_t *)st, "mode", NULL);

    if (strcmp(mode, "queue") == 0) {
        if (!keys_allowed(st, allowed_queue, err, errcap)) return 0;
        return check_int_range(st, "queue_num", 0, 65535, err, errcap);
    }
    if (!keys_allowed(st, allowed_tproxy, err, errcap)) return 0;
    if (!check_int_range(st, "port", 1, 65535, err, errcap)) return 0;
    if (!check_opt_bool(st, "bypass4", err, errcap)) return 0;
    return check_opt_bool(st, "bypass6", err, errcap);
}

static int validate_tls_inspect(const json_value_t *st, char *err, size_t errcap) {
    static const char *allowed[] = {"type", "mode", "sni", "sni_regex", NULL};
    static const char *required[] = {"type", "mode", NULL};
    static const char *modes[] = {"inspect", "bypass", NULL};

    if (!keys_present(st, required, err, errcap)) return 0;
    if (!keys_allowed(st, allowed, err, errcap)) return 0;
    if (!check_enum(st, "mode", modes, err, errcap)) return 0;
    const char *mode = json_get_string((json_value_t *)st, "mode", NULL);

    if (strcmp(mode, "bypass") == 0) {
        if (has_key(st, "sni") || has_key(st, "sni_regex")) {
            dpi_err(err, errcap, "\"bypass\" mode takes no sni/sni_regex");
            return 0;
        }
        return 1;
    }
    /* inspect: exactly one of sni / sni_regex */
    int has_sni = has_key(st, "sni");
    int has_re = has_key(st, "sni_regex");
    if (has_sni == has_re) {
        dpi_err(err, errcap, "\"inspect\" mode requires exactly one of sni/sni_regex");
        return 0;
    }
    if (has_sni) {
        const char *s = json_get_string((json_value_t *)st, "sni", NULL);
        if (!s) { dpi_err(err, errcap, "\"sni\" must be a string"); return 0; }
        if (!utf8_ok(s)) { dpi_err(err, errcap, "\"sni\" is not valid UTF-8"); return 0; }
        if (!valid_wildcard_pattern(s)) {
            dpi_err(err, errcap,
                    "\"sni\" must be a DNS-style pattern ('*' only as a full label)");
            return 0;
        }
        return 1;
    }
    const char *re = json_get_string((json_value_t *)st, "sni_regex", NULL);
    if (!re) { dpi_err(err, errcap, "\"sni_regex\" must be a string"); return 0; }
    return valid_regex(re, DPI_REGEX_MAX, err, errcap);
}

static int validate_l7_match(const json_value_t *st, char *err, size_t errcap) {
    static const char *allowed_eq[] = {"type", "protocol", "field", "op", "value", NULL};
    static const char *allowed_re[] = {"type", "protocol", "field", "op", "value_regex", NULL};
    static const char *required[] = {"type", "protocol", "field", "op", NULL};
    static const char *eq_ops[] = {"==", "!=", NULL};

    if (!keys_present(st, required, err, errcap)) return 0;
    const char *protocol = json_get_string((json_value_t *)st, "protocol", NULL);
    if (!protocol) { dpi_err(err, errcap, "\"protocol\" must be a string"); return 0; }
    if (!utf8_ok(protocol) || !valid_protocol(protocol)) {
        dpi_err(err, errcap,
                "\"protocol\" must be a lowercase [a-z0-9_-] token (max %d)",
                DPI_PROTO_MAX);
        return 0;
    }
    const char *field = json_get_string((json_value_t *)st, "field", NULL);
    if (!field) { dpi_err(err, errcap, "\"field\" must be a string"); return 0; }
    if (!utf8_ok(field) || !valid_token(field, DPI_TOKEN_MAX)) {
        dpi_err(err, errcap,
                "\"field\" must be an [A-Za-z0-9_.-] token (max %d)", DPI_TOKEN_MAX);
        return 0;
    }
    const char *op = json_get_string((json_value_t *)st, "op", NULL);
    if (!op) { dpi_err(err, errcap, "\"op\" must be a string"); return 0; }

    int is_eq = 0;
    for (int i = 0; eq_ops[i]; i++) {
        if (strcmp(op, eq_ops[i]) == 0) { is_eq = 1; break; }
    }
    if (!is_eq && strcmp(op, "=~") != 0 && strcmp(op, "!~") != 0) {
        dpi_err(err, errcap, "\"op\" must be one of: == != =~ !~");
        return 0;
    }

    if (is_eq) {
        if (!keys_allowed(st, allowed_eq, err, errcap)) return 0;
        const char *value = json_get_string((json_value_t *)st, "value", NULL);
        if (!value) { dpi_err(err, errcap, "missing required key \"value\""); return 0; }
        if (!utf8_ok(value)) { dpi_err(err, errcap, "\"value\" is not valid UTF-8"); return 0; }
        if (!valid_l7_value(value, DPI_VALUE_MAX)) {
            dpi_err(err, errcap,
                    "\"value\" must be printable ASCII (max %d, no \" \\ ; # {})",
                    DPI_VALUE_MAX);
            return 0;
        }
        return 1;
    }
    if (!keys_allowed(st, allowed_re, err, errcap)) return 0;
    const char *re = json_get_string((json_value_t *)st, "value_regex", NULL);
    if (!re) { dpi_err(err, errcap, "missing required key \"value_regex\""); return 0; }
    return valid_regex(re, DPI_REGEX_MAX, err, errcap);
}

static int validate_quarantine(const json_value_t *st, char *err, size_t errcap) {
    static const char *allowed[] = {"type", "target", "action", "set", NULL};
    static const char *required[] = {"type", "target", "action", "set", NULL};
    static const char *targets[] = {"host", "flow", NULL};
    static const char *actions[] = {"drop", "mark", NULL};

    if (!keys_present(st, required, err, errcap)) return 0;
    if (!keys_allowed(st, allowed, err, errcap)) return 0;
    if (!check_enum(st, "target", targets, err, errcap)) return 0;
    if (!check_enum(st, "action", actions, err, errcap)) return 0;
    const char *set = json_get_string((json_value_t *)st, "set", NULL);
    if (!set) { dpi_err(err, errcap, "\"set\" must be a string"); return 0; }
    if (!utf8_ok(set) || !nft_name_is_valid(set)) {
        dpi_err(err, errcap,
                "\"set\" must be a valid nft identifier ([A-Za-z0-9_.-], max 63)");
        return 0;
    }
    return 1;
}

/* ---------- public API ---------- */

int nftmc_ast_stmt_is_v2(const json_value_t *stmt) {
    if (!stmt || stmt->type != JSON_OBJECT) return 0;
    const char *type = json_get_string((json_value_t *)stmt, "type", NULL);
    if (!type) return 0;
    return strcmp(type, "dpi") == 0 ||
           strcmp(type, "tls_inspect") == 0 ||
           strcmp(type, "l7_match") == 0 ||
           strcmp(type, "quarantine") == 0;
}

int nftmc_ast_rule_has_v2(const json_value_t *rule) {
    if (!rule || rule->type != JSON_OBJECT) return 0;
    const json_value_t *stmts = json_object_get((json_value_t *)rule, "statements");
    if (!stmts || stmts->type != JSON_ARRAY) return 0;
    for (size_t i = 0; i < stmts->data.array.count; i++) {
        if (nftmc_ast_stmt_is_v2(stmts->data.array.items[i])) return 1;
    }
    return 0;
}

int nftmc_dpi_validate_stmt(const json_value_t *stmt, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!stmt || stmt->type != JSON_OBJECT) {
        dpi_err(err, errcap, "statement must be a JSON object");
        return AST_ERR_INVALID;
    }
    const char *type = json_get_string((json_value_t *)stmt, "type", NULL);
    if (!type) {
        dpi_err(err, errcap, "statement has no \"type\"");
        return AST_ERR_INVALID;
    }
    if (!nftmc_ast_stmt_is_v2(stmt)) {
        dpi_err(err, errcap, "\"%s\" is not an AST v2 statement type", type);
        return AST_ERR_INVALID;
    }
    /* The per-type validators use 1 = valid, 0 = invalid. */
    int rc;
    if (strcmp(type, "dpi") == 0) rc = validate_dpi(stmt, err, errcap);
    else if (strcmp(type, "tls_inspect") == 0) rc = validate_tls_inspect(stmt, err, errcap);
    else if (strcmp(type, "l7_match") == 0) rc = validate_l7_match(stmt, err, errcap);
    else rc = validate_quarantine(stmt, err, errcap);
    return rc != 0 ? AST_OK : AST_ERR_INVALID;
}

/* ---------- feature gate (Milestone 1) ---------- */

static struct {
    char socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    int proto_min;
    int timeout_ms;
} g_gate = {
    .socket_path = NFTMC_DPI_GATE_DEFAULT_SOCKET,
    .proto_min = NFTMC_DPI_PROTO_MIN_DEFAULT,
    .timeout_ms = NFTMC_DPI_PROBE_TIMEOUT_MS,
};

void dpi_gate_configure(const char *socket_path, int proto_min, int timeout_ms) {
    if (socket_path && *socket_path)
        snprintf(g_gate.socket_path, sizeof(g_gate.socket_path), "%s", socket_path);
    if (proto_min > 0) g_gate.proto_min = proto_min;
    if (timeout_ms > 0) g_gate.timeout_ms = timeout_ms;
}

int dpi_gate_proto_min(void) {
    return g_gate.proto_min;
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

int dpi_gate_probe(char *err, size_t errcap, json_value_t **info_out) {
    if (err && errcap) err[0] = '\0';
    if (info_out) *info_out = NULL;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        dpi_err(err, errcap, "dpi gate: socket() failed: %s", strerror(errno));
        return 0;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_gate.socket_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        dpi_err(err, errcap, "no nftmc-dpi daemon registered on %s (%s)",
                g_gate.socket_path, strerror(errno));
        close(fd);
        return 0;
    }

    static const char hello[] = "{\"hello\":1}\n";
    if (write_all(fd, hello, strlen(hello)) != 0) {
        dpi_err(err, errcap, "dpi gate: hello write failed: %s", strerror(errno));
        close(fd);
        return 0;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, g_gate.timeout_ms);
    if (pr <= 0) {
        dpi_err(err, errcap, "nftmc-dpi daemon on %s did not answer within %d ms",
                g_gate.socket_path, g_gate.timeout_ms);
        close(fd);
        return 0;
    }

    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        dpi_err(err, errcap, "nftmc-dpi daemon closed the control connection");
        return 0;
    }
    buf[n] = '\0';

    char *perr = NULL;
    json_value_t *doc = json_parse(buf, (size_t)n, &perr);
    free(perr);
    if (!doc || doc->type != JSON_OBJECT) {
        dpi_err(err, errcap, "nftmc-dpi daemon sent a malformed registration answer");
        json_free(doc);
        return 0;
    }
    json_value_t *proto_v = json_object_get(doc, "proto");
    double proto = -1.0;
    if (proto_v && proto_v->type == JSON_NUMBER) proto = proto_v->data.number;
    if (proto != (double)(long long)proto || (long long)proto < g_gate.proto_min) {
        dpi_err(err, errcap,
                "nftmc-dpi daemon protocol %.0f is below the required %d",
                proto, g_gate.proto_min);
        json_free(doc);
        return 0;
    }
    if (info_out) *info_out = json_clone(doc);
    json_free(doc);
    return 1;
}

int nftmc_dpi_validate_rule(const json_value_t *rule, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!rule || rule->type != JSON_OBJECT) {
        dpi_err(err, errcap, "rule must be a JSON object");
        return AST_ERR_INVALID;
    }
    const json_value_t *stmts = json_object_get((json_value_t *)rule, "statements");
    if (!stmts || stmts->type != JSON_ARRAY) return AST_OK; /* legacy/empty: renderer's job */
    for (size_t i = 0; i < stmts->data.array.count; i++) {
        json_value_t *st = stmts->data.array.items[i];
        if (!nftmc_ast_stmt_is_v2(st)) continue;
        char msg[256];
        if (nftmc_dpi_validate_stmt(st, msg, sizeof(msg)) != AST_OK) {
            snprintf(err, errcap, "%s (statement %zu)", msg, i);
            return AST_ERR_INVALID;
        }
    }
    return AST_OK;
}
