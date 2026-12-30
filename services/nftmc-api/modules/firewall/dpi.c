/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "dpi.h"
#include "nftmc_dpi_policy.h"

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

#include "nftmc_db.h"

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

static int validate_app_match(const json_value_t *st, char *err, size_t errcap) {
    static const char *allowed[] = {"type", "app_proto", "action", NULL};
    static const char *required[] = {"type", "app_proto", "action", NULL};
    static const char *actions[] = {"allow", "drop", "reject", NULL};

    if (!keys_present(st, required, err, errcap)) return 0;
    if (!keys_allowed(st, allowed, err, errcap)) return 0;

    const char *app_proto = json_get_string((json_value_t *)st, "app_proto", NULL);
    if (!app_proto) { dpi_err(err, errcap, "\"app_proto\" must be a string"); return 0; }
    if (!utf8_ok(app_proto)) { dpi_err(err, errcap, "\"app_proto\" is not valid UTF-8"); return 0; }
    if (!valid_token(app_proto, DPI_TOKEN_MAX)) {
        dpi_err(err, errcap,
                "\"app_proto\" must be an [A-Za-z0-9_.-] token (max %d)", DPI_TOKEN_MAX);
        return 0;
    }

    if (!check_enum(st, "action", actions, err, errcap)) return 0;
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
           strcmp(type, "quarantine") == 0 ||
           strcmp(type, "app_match") == 0;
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
    else if (strcmp(type, "quarantine") == 0) rc = validate_quarantine(stmt, err, errcap);
    else rc = validate_app_match(stmt, err, errcap);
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

/* The configured daemon control socket (shared with the DPI bridge). */
const char *dpi_control_socket_path(void) {
    return g_gate.socket_path;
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

/* ---------- split compilation (Milestone 1) ---------- */

void dpi_policy_init(dpi_policy_t *p, int tenant_id) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->tenant_id = tenant_id;
    p->next_mark = NFTMC_DPI_MARK_MIN;
    p->rules = json_array();
    p->empty = 1;
}

unsigned long long dpi_policy_take_mark(dpi_policy_t *p) {
    if (!p || p->next_mark > NFTMC_DPI_MARK_MAX) return 0;
    return p->next_mark++;
}

int dpi_policy_is_empty(const dpi_policy_t *p) {
    return !p || p->empty;
}

int dpi_policy_add_entry(dpi_policy_t *p, json_value_t *entry) {
    if (!p || !p->rules || !entry) {
        json_free(entry);
        return -1;
    }
    if (json_array_push(p->rules, entry) != 0) {
        json_free(entry);
        return -1;
    }
    p->empty = 0;
    return 0;
}

void dpi_policy_free(dpi_policy_t *p) {
    if (!p) return;
    json_free(p->rules);
    p->rules = NULL;
    p->empty = 1;
}

int dpi_policy_finalize(const dpi_policy_t *p, db_pool_t *pool, int tenant_id,
                        char **json_out, char **sha256_out) {
    if (!p || !json_out) return -1;
    if (sha256_out) *sha256_out = NULL;

    size_t count = p->rules ? p->rules->data.array.count : 0;
    json_value_t *doc = json_object();
    if (!doc) return -1;
    /* Documented checksum projection: version, tenant_id, count, rules,
       app_profiles (shared/c/nftmc_dpi_policy.h — the daemon verifies with
       the same code). */
    json_object_set(doc, "version", json_number(1));
    json_object_set(doc, "tenant_id", json_number((double)p->tenant_id));
    json_object_set(doc, "count", json_number((double)count));
    json_object_set(doc, "rules", p->rules ? json_clone(p->rules) : json_array());

    /* Load the tenant's app profiles and include them in the artifact so the
       nftmc-dpi daemon can enforce allow/drop/reject per application. */
    json_value_t *profiles = json_array();
    if (profiles && pool) {
        MYSQL *conn = db_pool_acquire(pool);
        if (conn) {
            MYSQL_STMT *stmt = db_prepare(conn,
                "SELECT app_proto, action FROM dpi_app_profiles WHERE tenant_id=? "
                "ORDER BY app_proto");
            if (stmt) {
                MYSQL_BIND bind[1];
                memset(bind, 0, sizeof(bind));
                my_bool is_null = 0;
                bind[0].buffer_type = MYSQL_TYPE_LONG;
                bind[0].buffer = &tenant_id;
                bind[0].is_null = &is_null;
                mysql_stmt_bind_param(stmt, bind);
                if (mysql_stmt_execute(stmt) == 0) {
                    MYSQL_BIND res_bind[2];
                    char ap_buf[64] = {0};
                    unsigned long ap_len = 0;
                    char act_buf[16] = {0};
                    unsigned long act_len = 0;
                    my_bool ap_is_null = 0, act_is_null = 0;
                    memset(res_bind, 0, sizeof(res_bind));
                    res_bind[0].buffer_type = MYSQL_TYPE_STRING;
                    res_bind[0].buffer = ap_buf;
                    res_bind[0].buffer_length = sizeof(ap_buf) - 1;
                    res_bind[0].length = &ap_len;
                    res_bind[0].is_null = &ap_is_null;
                    res_bind[1].buffer_type = MYSQL_TYPE_STRING;
                    res_bind[1].buffer = act_buf;
                    res_bind[1].buffer_length = sizeof(act_buf) - 1;
                    res_bind[1].length = &act_len;
                    res_bind[1].is_null = &act_is_null;
                    mysql_stmt_bind_result(stmt, res_bind);
                    while (mysql_stmt_fetch(stmt) == 0) {
                        if (ap_is_null || act_is_null) continue;
                        ap_buf[ap_len] = '\0';
                        act_buf[act_len] = '\0';
                        json_value_t *pf = json_object();
                        if (pf) {
                            json_object_set(pf, "app_proto", json_string(ap_buf));
                            json_object_set(pf, "action", json_string(act_buf));
                            json_array_push(profiles, pf);
                        }
                    }
                }
                mysql_stmt_close(stmt);
            }
            db_pool_release(pool, conn);
        }
    }
    json_object_set(doc, "app_profiles", profiles ? profiles : json_array());

    char sha[65] = "";
    if (dpi_policy_checksum(doc, sha, sizeof(sha)) != 0) {
        json_free(doc);
        return -1;
    }
    json_object_set(doc, "checksum", json_string(sha));
    char *full = json_stringify(doc, 0);
    json_free(doc);
    if (!full) return -1;

    *json_out = full;
    if (sha256_out) *sha256_out = strdup(sha);
    return 0;
}

/* Append `s` at out[*len] (NUL-terminated). -1 on overflow. */
static int sb_append(char *out, size_t cap, size_t *len, const char *s) {
    size_t n = strlen(s);
    if (*len + n + 1 > cap) return -1;
    memcpy(out + *len, s, n + 1);
    *len += n;
    return 0;
}

int dpi_render_rule_split(json_value_t *rule, unsigned long long steer_mark,
                          int rule_id, const char *table_name,
                          const char *chain_name, int chain_id,
                          const char *table_family,
                          dpi_policy_t *policy,
                          char *out, size_t cap, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!rule || rule->type != JSON_OBJECT || !out || cap == 0) {
        dpi_err(err, errcap, "invalid rule for split compilation");
        return AST_ERR_INVALID;
    }
    out[0] = '\0';
    json_value_t *stmts = json_object_get(rule, "statements");
    if (!stmts || stmts->type != JSON_ARRAY || stmts->data.array.count == 0) {
        dpi_err(err, errcap, "rule has no statements");
        return AST_ERR_INVALID;
    }

    json_value_t *policy_stmts = NULL; /* validated v2 statements, verbatim */
    int has_v2 = 0, has_kernel = 0;
    /* `queue` steering is terminal in nft: kernel statements after it have
     * no effect (nft rejects them). tproxy is not terminal. Userspace-only
     * v2 statements may follow terminal steering — the policy still applies
     * to the queued flow. */
    int terminal = 0;
    size_t len = 0;

    for (size_t i = 0; i < stmts->data.array.count; i++) {
        json_value_t *st = stmts->data.array.items[i];
        if (!nftmc_ast_stmt_is_v2(st)) {
            if (terminal) {
                dpi_err(err, errcap,
                        "rule id=%d: statement after terminal dpi steering "
                        "(queue) has no effect", rule_id);
                json_free(policy_stmts);
                return AST_ERR_INVALID;
            }
            /* v1 statement: normal renderer, verbatim. */
            char frag[2048];
            size_t written = 0;
            int rc = ast_render_statement(st, frag, sizeof(frag), &written);
            if (rc != AST_OK) {
                dpi_err(err, errcap,
                        "rule id=%d: statement %zu could not be rendered", rule_id, i);
                json_free(policy_stmts);
                return rc;
            }
            if (has_kernel && sb_append(out, cap, &len, " ") != 0)
                { json_free(policy_stmts); return AST_ERR_OVERFLOW; }
            if (sb_append(out, cap, &len, frag) != 0)
                { json_free(policy_stmts); return AST_ERR_OVERFLOW; }
            has_kernel = 1;
            continue;
        }

        char serr[256];
        if (nftmc_dpi_validate_stmt(st, serr, sizeof(serr)) != AST_OK) {
            dpi_err(err, errcap, "rule id=%d: %s", rule_id, serr);
            json_free(policy_stmts);
            return AST_ERR_INVALID;
        }
        has_v2 = 1;
        if (!policy_stmts) policy_stmts = json_array();
        if (json_array_push(policy_stmts, json_clone(st)) != 0) {
            json_free(policy_stmts);
            return AST_ERR_INVALID;
        }

        const char *type = json_get_string(st, "type", NULL);
        if (strcmp(type, "dpi") != 0 && strcmp(type, "app_match") != 0)
            continue; /* userspace-only: no kernel text */

        if (steer_mark == 0 || steer_mark < NFTMC_DPI_MARK_MIN ||
            steer_mark > NFTMC_DPI_MARK_MAX) {
            dpi_err(err, errcap,
                    "rule id=%d: reserved DPI mark band exhausted", rule_id);
            json_free(policy_stmts);
            return AST_ERR_INVALID;
        }
        if (terminal) {
            dpi_err(err, errcap,
                    "rule id=%d: statement after terminal dpi steering "
                    "(queue) has no effect", rule_id);
            json_free(policy_stmts);
            return AST_ERR_INVALID;
        }

        char frag[320];
        int is_app_match = strcmp(type, "app_match") == 0;
        const char *mode = json_get_string(st, "mode", NULL);
        int is_queue = strcmp(mode, "queue") == 0;
        if (is_app_match) {
            /* Application-based match: steer the flow into NFQUEUE 0 so the
               nftmc-dpi daemon can inspect it with nDPI and enforce the app
               profile from dpi_app_profiles (allow/drop/reject). Queue 0 is
               the default app-based steering queue. */
            snprintf(frag, sizeof(frag),
                     "ct mark set 0x%08X meta mark set 0x%08X queue num 0 bypass",
                     (unsigned)steer_mark, (unsigned)steer_mark);
        } else if (is_queue) {
            /* The steering id rides in BOTH marks: `ct mark` per the roadmap
               (conntrack-visible for M3+ consumers) and `meta mark` — the
               channel the nftmc-dpi daemon can actually read off a queued
               packet (libnetfilter_queue exposes NFQA_MARK, not the ct mark;
               see docs/FIREWALL-MARKS.md). */
            long long qn = (long long)json_get_number(st, "queue_num", 0);
            snprintf(frag, sizeof(frag),
                     "ct mark set 0x%08X meta mark set 0x%08X queue num %lld bypass",
                     (unsigned)steer_mark, (unsigned)steer_mark, qn);
        } else {
            long long port = (long long)json_get_number(st, "port", 0);
            int b4 = json_get_bool(st, "bypass4", 0);
            int b6 = json_get_bool(st, "bypass6", 0);
            const char *fam = table_family ? table_family : "";
            const char *guard = NULL;
            /*
             * nft cannot combine an ip/ip6 header guard with tproxy in an
             * inet rule (the rule family is "unknown" there), so the guard
             * is kernelised only in a matching ip/ip6 table. In inet the
             * exclusions ride in the policy artifact (userspace enforcement
             * until Milestone 2 lands the system-owned set/chain structure);
             * a guard that no table family can express is a compile error.
             */
            if (b4 || b6) {
                if (b4 && b6) {
                    if (strcmp(fam, "inet") != 0) {
                        dpi_err(err, errcap,
                                "rule id=%d: dual bypass guards require an inet "
                                "table (kernel exclusions cannot be expressed "
                                "in a %s table)", rule_id, fam);
                        json_free(policy_stmts);
                        return AST_ERR_INVALID;
                    }
                    /* inet: both guards userspace-enforced via the policy. */
                } else if (b4) {
                    if (strcmp(fam, "ip") == 0) guard = "ip daddr != @tls_bypass4 ";
                    else if (strcmp(fam, "inet") != 0) {
                        dpi_err(err, errcap,
                                "rule id=%d: bypass4 guard requires an ip or "
                                "inet table", rule_id);
                        json_free(policy_stmts);
                        return AST_ERR_INVALID;
                    }
                } else {
                    if (strcmp(fam, "ip6") == 0) guard = "ip6 daddr != @tls_bypass6 ";
                    else if (strcmp(fam, "inet") != 0) {
                        dpi_err(err, errcap,
                                "rule id=%d: bypass6 guard requires an ip6 or "
                                "inet table", rule_id);
                        json_free(policy_stmts);
                        return AST_ERR_INVALID;
                    }
                }
            }
            size_t off = 0;
            int n;
            frag[0] = '\0';
            if (guard) {
                n = snprintf(frag + off, sizeof(frag) - off, "%s", guard);
                if (n < 0 || (size_t)n >= sizeof(frag) - off)
                    { json_free(policy_stmts); return AST_ERR_OVERFLOW; }
                off += (size_t)n;
            }
            n = snprintf(frag + off, sizeof(frag) - off,
                         "ct mark set 0x%08X tproxy to :%lld meta mark set 0x%X",
                         (unsigned)steer_mark, port, NFTMC_DPI_TPROXY_META_MARK);
            if (n < 0 || (size_t)n >= sizeof(frag) - off)
                { json_free(policy_stmts); return AST_ERR_OVERFLOW; }
        }
        if (has_kernel && sb_append(out, cap, &len, " ") != 0)
            { json_free(policy_stmts); return AST_ERR_OVERFLOW; }
        if (sb_append(out, cap, &len, frag) != 0)
            { json_free(policy_stmts); return AST_ERR_OVERFLOW; }
        has_kernel = 1;
        if (is_queue) terminal = 1;
    }

    if (!has_v2) {
        dpi_err(err, errcap, "rule id=%d carries no AST v2 statement", rule_id);
        return AST_ERR_INVALID;
    }

    if (!has_kernel) {
        /* Userspace-only rule: comment-only line keeps the ruleset valid and
         * the line->rule attribution honest. */
        int n = snprintf(out, cap, "# dpi policy-only rule id=%d", rule_id);
        if (n < 0 || (size_t)n >= cap) return AST_ERR_OVERFLOW;
        len = (size_t)n;
    }

    if (policy) {
        json_value_t *entry = json_object();
        char markhex[16];
        snprintf(markhex, sizeof(markhex), "0x%08X", (unsigned)steer_mark);
        json_object_set(entry, "mark", json_string(markhex));
        json_object_set(entry, "rule_id", json_number((double)rule_id));
        json_object_set(entry, "table", json_string(table_name ? table_name : ""));
        json_object_set(entry, "chain", json_string(chain_name ? chain_name : ""));
        json_object_set(entry, "chain_id", json_number((double)chain_id));
        json_object_set(entry, "statements", policy_stmts ? policy_stmts : json_array());
        policy_stmts = NULL;
        if (dpi_policy_add_entry(policy, entry) != 0) return AST_ERR_INVALID;
    }
    json_free(policy_stmts);
    return AST_OK;
}
