/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ast.h"
#include "dpi.h"
#include "sets.h"
#include "transfer.h"
#include "nftmc_db.h"
#include "nftmc_json.h"
#include "nftmc_sha256.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>

#define NFT_BIN "/usr/sbin/nft"
#define SUDO_BIN "/usr/bin/sudo"

/* ---------- growable output buffer with line tracking ---------- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t lines; /* number of '\n' written */
} buf_t;

static int buf_reserve(buf_t *b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 1024;
    while (ncap < b->len + extra + 1) ncap *= 2;
    char *nd = realloc(b->data, ncap);
    if (!nd) return -1;
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static size_t count_newlines(const char *s, size_t n) {
    size_t c = 0;
    for (size_t i = 0; i < n; i++) if (s[i] == '\n') c++;
    return c;
}

static int buf_add(buf_t *b, const char *s) {
    size_t n = strlen(s);
    if (buf_reserve(b, n) != 0) return -1;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    b->lines += count_newlines(s, n);
    return 0;
}

static int buf_addf(buf_t *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list copy;
    va_copy(copy, ap);
    int needed = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (needed < 0) { va_end(ap); return -1; }
    if (buf_reserve(b, (size_t)needed) != 0) { va_end(ap); return -1; }
    size_t old = b->len;
    vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    b->len += (size_t)needed;
    b->lines += count_newlines(b->data + old, (size_t)needed);
    return 0;
}

/* ---------- line -> rule/set id map (for nft -c error attribution) ---------- */

typedef struct {
    int rule_id;
    int set_id;
} line_entry_t;

typedef struct {
    line_entry_t *entries;
    size_t count;
    size_t cap;
} line_map_t;

static line_entry_t *line_map_entry(line_map_t *m, size_t line) {
    if (line == 0) return NULL;
    if (line >= m->cap) {
        size_t ncap = m->cap ? m->cap : 64;
        while (ncap <= line) ncap *= 2;
        line_entry_t *nentries = realloc(m->entries, ncap * sizeof(line_entry_t));
        if (!nentries) return NULL;
        for (size_t i = m->cap; i < ncap; i++) {
            nentries[i].rule_id = 0;
            nentries[i].set_id = 0;
        }
        m->entries = nentries;
        m->cap = ncap;
    }
    return &m->entries[line];
}

static void line_map_set_rule(line_map_t *m, size_t line, int rule_id) {
    line_entry_t *e = line_map_entry(m, line);
    if (e) e->rule_id = rule_id;
}

static void line_map_set_set(line_map_t *m, size_t line, int set_id) {
    line_entry_t *e = line_map_entry(m, line);
    if (e) e->set_id = set_id;
}

static int line_map_get_rule(const line_map_t *m, size_t line) {
    return line < m->cap ? m->entries[line].rule_id : 0;
}

static int line_map_get_set(const line_map_t *m, size_t line) {
    return line < m->cap ? m->entries[line].set_id : 0;
}

static void line_map_merge(line_map_t *dst, const line_map_t *src, size_t offset) {
    for (size_t i = 1; i < src->cap; i++) {
        if (src->entries[i].rule_id > 0)
            line_map_set_rule(dst, i + offset, src->entries[i].rule_id);
        if (src->entries[i].set_id > 0)
            line_map_set_set(dst, i + offset, src->entries[i].set_id);
    }
}

static void line_map_free(line_map_t *m) {
    free(m->entries);
    m->entries = NULL;
    m->count = m->cap = 0;
}

/* ---------- nft execution (fork + execve, no shell) ---------- */

static int run_argv(char *const argv[], char *const envp[], char **output) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        if (pipefd[1] != STDOUT_FILENO && pipefd[1] != STDERR_FILENO) close(pipefd[1]);
        execve(argv[0], argv, envp);
        _exit(127);
    }
    close(pipefd[1]);

    buf_t out = {0};
    char chunk[1024];
    ssize_t n;
    while ((n = read(pipefd[0], chunk, sizeof(chunk))) != 0) {
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (buf_reserve(&out, (size_t)n) != 0) break;
        memcpy(out.data + out.len, chunk, (size_t)n);
        out.len += (size_t)n;
        out.data[out.len] = '\0';
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}

    if (output) {
        *output = out.data ? out.data : strdup("");
    } else {
        free(out.data);
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int run_nft(char *const extra[], char **output) {
    char *argv[16];
    int i = 0;
    argv[i++] = SUDO_BIN;
    argv[i++] = "-n";
    argv[i++] = NFT_BIN;
    for (int j = 0; extra[j] && i < 15; j++) argv[i++] = extra[j];
    argv[i] = NULL;
    char *envp[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", NULL};
    return run_argv(argv, envp, output);
}

int nft_list_ruleset(json_value_t **result) {
    char *args[] = {"list", "ruleset", NULL};
    char *output = NULL;
    int ret = run_nft(args, &output);
    if (ret != 0) { free(output); return -1; }
    *result = json_string(output);
    free(output);
    return 0;
}

int nft_apply_file(const char *filepath) {
    char *args[] = {"-f", (char *)filepath, NULL};
    return run_nft(args, NULL);
}

int nft_flush_ruleset(void) {
    char *args[] = {"flush", "ruleset", NULL};
    return run_nft(args, NULL);
}

int nft_dry_run_with_error(const char *filepath, char **errmsg) {
    char *args[] = {"-c", "-f", (char *)filepath, NULL};
    char *output = NULL;
    int ret = run_nft(args, &output);
    if (ret != 0) {
        if (errmsg) *errmsg = output ? output : strdup("nft -c failed");
        else free(output);
        return -1;
    }
    free(output);
    if (errmsg) *errmsg = NULL;
    return 0;
}

int nft_dry_run(const char *filepath) {
    char *e = NULL;
    int r = nft_dry_run_with_error(filepath, &e);
    free(e);
    return r;
}

/* ---------- render_error persistence ---------- */

static void persist_render_error(db_pool_t *pool, int rule_id, const char *msg) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn, "UPDATE nft_rules SET render_error=? WHERE id=?");
    if (stmt) {
        const char *value = msg;
        db_stmt_exec(stmt, 2, value, 1, &rule_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

static void persist_set_render_error(db_pool_t *pool, int set_id, const char *msg) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn, "UPDATE nft_sets SET render_error=? WHERE id=?");
    if (stmt) {
        const char *value = msg;
        db_stmt_exec(stmt, 2, value, 1, &set_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

static void clear_render_errors(db_pool_t *pool, int tenant_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE nft_rules r JOIN nft_chains c ON c.id=r.chain_id "
        "JOIN nft_tables t ON t.id=c.table_id SET r.render_error=NULL WHERE t.tenant_id=?");
    if (stmt) {
        db_stmt_exec(stmt, 1, &tenant_id);
        db_stmt_close(stmt);
    }
    stmt = db_prepare(conn,
        "UPDATE nft_sets s JOIN nft_tables t ON t.id=s.table_id "
        "SET s.render_error=NULL WHERE t.tenant_id=?");
    if (stmt) {
        db_stmt_exec(stmt, 1, &tenant_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

/* ---------- rule rendering ---------- */

int nft_render_rule_text(const char *expr, const char *expr_raw, const char *comment,
                         char *out, size_t cap) {
    if (expr_raw && *expr_raw) {
        if (!nft_expr_raw_is_safe(expr_raw)) return AST_ERR_UNSAFE;
        int n = snprintf(out, cap, "%s", expr_raw);
        if (n < 0 || (size_t)n >= cap) return AST_ERR_OVERFLOW;
        return AST_OK;
    }
    if (!expr) return AST_ERR_INVALID;
    char *err = NULL;
    json_value_t *j = json_parse(expr, strlen(expr), &err);
    free(err);
    if (!j) return AST_ERR_INVALID;
    int include_comment = !(comment && *comment);
    int rc = ast_render_rule_opts(j, include_comment, out, cap, NULL);
    json_free(j);
    if (rc != AST_OK) return rc;
    if (comment && *comment) {
        char cmt[1100];
        rc = ast_render_comment(comment, cmt, sizeof(cmt));
        if (rc != AST_OK) return rc;
        size_t len = strlen(out);
        int n = snprintf(out + len, cap - len, "%s", cmt);
        if (n < 0 || (size_t)n >= cap - len) return AST_ERR_OVERFLOW;
    }
    return AST_OK;
}

typedef struct {
    db_pool_t *pool;
    int chain_id;
    int persist_errors;
    line_map_t *map;
    const char *table_name;   /* policy entry context (may be NULL) */
    const char *chain_name;
    const char *table_family; /* tproxy guard kernelisation depends on it */
    dpi_policy_t *dpi;        /* split-compilation policy collector */
} rule_ctx_t;

/* nft_render_fn: appends the rule lines of one chain. */
static int render_rules_cb(void *vctx, char *out, size_t cap, size_t *written) {
    rule_ctx_t *ctx = vctx;
    size_t off = *written;
    size_t line = count_newlines(out, off);

    MYSQL *conn = db_pool_acquire(ctx->pool);
    if (!conn) return AST_ERR_INVALID;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id, expr, expr_raw, comment FROM nft_rules "
        "WHERE chain_id=? ORDER BY index_in_chain ASC, id ASC");
    json_value_t *rules = NULL;
    int rc = AST_OK;
    if (!stmt || db_stmt_query(stmt, &rules, 1, &ctx->chain_id) != 0 || !rules) {
        if (stmt) db_stmt_close(stmt);
        db_pool_release(ctx->pool, conn);
        json_free(rules);
        return AST_ERR_INVALID;
    }
    db_stmt_close(stmt);
    db_pool_release(ctx->pool, conn);

    for (size_t i = 0; i < rules->data.array.count; i++) {
        json_value_t *r = rules->data.array.items[i];
        int rule_id = atoi(json_get_string(r, "id", "0"));
        const char *expr = json_get_string(r, "expr", NULL);
        const char *expr_raw = json_get_string(r, "expr_raw", NULL);
        const char *comment = json_get_string(r, "comment", NULL);

        /*
         * AST v2 rules (DPI statements) take the split-compilation path:
         * kernel steering text + a DPI policy entry. expr_raw keeps its
         * precedence (a raw override is plain nft text, never v2). Rules
         * without v2 statements render exactly as before.
         */
        char text[4096];
        char rerr[256] = "";
        int rrc;
        json_value_t *rj = NULL;
        int is_v2 = 0;
        if (expr && *expr && !(expr_raw && *expr_raw)) {
            char *perr = NULL;
            rj = json_parse(expr, strlen(expr), &perr);
            free(perr);
            is_v2 = rj && nftmc_ast_rule_has_v2(rj);
        }
        if (is_v2) {
            unsigned long long mark = ctx->dpi ? dpi_policy_take_mark(ctx->dpi) : 0;
            rrc = dpi_render_rule_split(rj, mark, rule_id, ctx->table_name,
                                        ctx->chain_name, ctx->chain_id,
                                        ctx->table_family, ctx->dpi,
                                        text, sizeof(text), rerr, sizeof(rerr));
            if (rrc == AST_OK) {
                /* Comment tail: the AST comment when no DB comment, else the DB
                 * comment (same precedence as nft_render_rule_text). */
                const char *ast_c = json_get_string(rj, "comment", NULL);
                const char *use = (comment && *comment) ? comment
                                  : (ast_c && *ast_c ? ast_c : NULL);
                if (use) {
                    char cmt[1100];
                    int crc = ast_render_comment(use, cmt, sizeof(cmt));
                    if (crc != AST_OK) rrc = crc;
                    else {
                        size_t tl = strlen(text);
                        int cn = snprintf(text + tl, sizeof(text) - tl, "%s", cmt);
                        if (cn < 0 || (size_t)cn >= sizeof(text) - tl)
                            rrc = AST_ERR_OVERFLOW;
                    }
                }
            }
        } else {
            rrc = nft_render_rule_text(expr, expr_raw, comment, text, sizeof(text));
        }
        if (rj) json_free(rj);

        int n;
        if (rrc != AST_OK) {
            if (ctx->persist_errors)
                persist_render_error(ctx->pool, rule_id,
                                     (is_v2 && rerr[0]) ? rerr : "rule could not be rendered");
            line++;
            n = snprintf(out + off, cap - off, "    # unrenderable rule id=%d\n", rule_id);
        } else {
            line++;
            if (ctx->map) line_map_set_rule(ctx->map, line, rule_id);
            n = snprintf(out + off, cap - off, "    %s\n", text);
        }
        if (n < 0 || (size_t)n >= cap - off) { rc = AST_ERR_OVERFLOW; break; }
        off += (size_t)n;
    }
    json_free(rules);
    *written = off;
    return rc;
}

/* ---------- named sets: DB load + per-table render helpers ---------- */

typedef struct {
    nft_set_spec_t *sets;
    nft_set_element_spec_t **element_specs;
    json_value_t **element_rows;
    int *ids;
    json_value_t *rows;
    size_t count;
    size_t allocated;
} table_sets_t;

static void table_sets_free(table_sets_t *ts) {
    if (!ts) return;
    for (size_t i = 0; i < ts->allocated; i++) {
        free(ts->element_specs ? ts->element_specs[i] : NULL);
        json_free(ts->element_rows ? ts->element_rows[i] : NULL);
    }
    free(ts->element_specs);
    free(ts->element_rows);
    free(ts->sets);
    free(ts->ids);
    json_free(ts->rows);
    memset(ts, 0, sizeof(*ts));
}

static int load_table_sets(db_pool_t *pool, int table_id, table_sets_t *out) {
    memset(out, 0, sizeof(*out));
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,type,flags,timeout_secs FROM nft_sets "
        "WHERE table_id=? ORDER BY name ASC, id ASC");
    json_value_t *rows = NULL;
    int qrc = stmt ? db_stmt_query(stmt, &rows, 1, &table_id) : -1;
    if (stmt) db_stmt_close(stmt);
    if (qrc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        db_pool_release(pool, conn);
        return -1;
    }
    out->rows = rows;
    size_t n = rows->data.array.count;
    if (n == 0) {
        db_pool_release(pool, conn);
        return 0;
    }
    out->sets = calloc(n, sizeof(*out->sets));
    out->element_specs = calloc(n, sizeof(*out->element_specs));
    out->element_rows = calloc(n, sizeof(*out->element_rows));
    out->ids = calloc(n, sizeof(*out->ids));
    out->allocated = n;
    if (!out->sets || !out->element_specs || !out->element_rows || !out->ids) {
        table_sets_free(out);
        db_pool_release(pool, conn);
        return -1;
    }

    for (size_t i = 0; i < n; i++) {
        json_value_t *row = rows->data.array.items[i];
        int set_id = atoi(json_get_string(row, "id", "0"));
        out->ids[i] = set_id;
        out->sets[i].name = json_get_string(row, "name", NULL);
        out->sets[i].type = json_get_string(row, "type", NULL);
        out->sets[i].flags = json_get_string(row, "flags", "");
        const char *tval = json_get_string(row, "timeout_secs", NULL);
        out->sets[i].timeout = tval ? atoi(tval) : 0;

        /* Timed elements carry their absolute insert/refresh time in
         * created_at (refreshed on upsert). Render only unexpired elements
         * with their remaining TTL so a full apply neither resurrects
         * expired quarantine entries nor resets live ones to full timeout. */
        MYSQL_STMT *estmt = db_prepare(conn,
            "SELECT elem_value, "
            "CASE WHEN timeout_secs IS NULL OR timeout_secs <= 0 THEN 0 "
            "ELSE GREATEST(1, timeout_secs - "
            "TIMESTAMPDIFF(SECOND, created_at, NOW())) END AS rem_timeout "
            "FROM nft_set_elements WHERE set_id=? "
            "AND (timeout_secs IS NULL OR timeout_secs <= 0 "
            "OR UNIX_TIMESTAMP(created_at) + timeout_secs > UNIX_TIMESTAMP()) "
            "ORDER BY elem_value ASC, id ASC");
        json_value_t *erows = NULL;
        int erc = estmt ? db_stmt_query(estmt, &erows, 1, &set_id) : -1;
        if (estmt) db_stmt_close(estmt);
        if (erc != 0 || !erows || erows->type != JSON_ARRAY) {
            json_free(erows);
            out->count = i;
            table_sets_free(out);
            db_pool_release(pool, conn);
            return -1;
        }
        out->element_rows[i] = erows;
        size_t ec = erows->data.array.count;
        nft_set_element_spec_t *els = ec ? calloc(ec, sizeof(*els)) : NULL;
        if (ec && !els) {
            out->count = i + 1;
            table_sets_free(out);
            db_pool_release(pool, conn);
            return -1;
        }
        for (size_t j = 0; j < ec; j++) {
            json_value_t *er = erows->data.array.items[j];
            els[j].value = json_get_string(er, "elem_value", NULL);
            const char *et = json_get_string(er, "rem_timeout", NULL);
            els[j].timeout = et ? atoi(et) : 0;
        }
        out->element_specs[i] = els;
        out->sets[i].elements = els;
        out->sets[i].element_count = ec;
        out->count = i + 1;
    }
    db_pool_release(pool, conn);
    return 0;
}

/* Render one set into a malloc'd buffer, growing as needed. */
static int render_set_alloc(const nft_set_spec_t *set, char **out_buf) {
    *out_buf = NULL;
    size_t cap = 4096;
    while (cap <= (4u << 20)) {
        char *buf = malloc(cap);
        if (!buf) return -1;
        int rc = nft_render_set(set, buf, cap, NULL);
        if (rc == AST_OK) {
            *out_buf = buf;
            return AST_OK;
        }
        free(buf);
        if (rc != AST_ERR_OVERFLOW) return rc;
        cap *= 2;
    }
    return AST_ERR_OVERFLOW;
}

/* ---------- DB -> nftables script ---------- */

static int generate_ruleset(db_pool_t *pool, int tenant_id, int persist_errors,
                            char **out_script, line_map_t *map,
                            dpi_policy_t **policy_out) {
    *out_script = NULL;
    if (policy_out) *policy_out = NULL;

    /*
     * Steering-mark assignment + DPI policy collection live for the whole
     * tenant render, so marks stay deterministic (render order) and the
     * policy entries line up with the kernel script. Callers that only want
     * the script pass policy_out = NULL and the collector is dropped.
     */
    dpi_policy_t *dpi = calloc(1, sizeof(*dpi));
    if (!dpi) return -1;
    dpi_policy_init(dpi, tenant_id);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id AS table_id, t.family, t.name AS table_name, "
        "c.id AS chain_id, c.name AS chain_name, c.type, c.hook, c.priority, c.policy "
        "FROM nft_tables t LEFT JOIN nft_chains c ON c.table_id=t.id "
        "WHERE t.tenant_id=? ORDER BY t.id, c.id");
    json_value_t *rows = NULL;
    int qrc = -1;
    if (stmt && db_stmt_query(stmt, &rows, 1, &tenant_id) == 0 &&
        rows && rows->type == JSON_ARRAY) qrc = 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (qrc != 0) {
        json_free(rows);
        dpi_policy_free(dpi);
        free(dpi);
        return -1;
    }

    buf_t out = {0};
    size_t n = rows->data.array.count;
    size_t i = 0;
    int rc = 0;
    while (i < n && rc == 0) {
        json_value_t *row = rows->data.array.items[i];
        const char *table_id = json_get_string(row, "table_id", NULL);
        const char *family = json_get_string(row, "family", "inet");
        const char *table_name = json_get_string(row, "table_name", NULL);

        size_t j = i;
        size_t chain_count = 0;
        while (j < n) {
            const char *tid = json_get_string(rows->data.array.items[j], "table_id", NULL);
            if (!table_id || !tid || strcmp(tid, table_id) != 0) break;
            if (json_get_string(rows->data.array.items[j], "chain_id", NULL)) chain_count++;
            j++;
        }

        nft_chain_spec_t *chains = chain_count ? calloc(chain_count, sizeof(*chains)) : NULL;
        rule_ctx_t *ctxs = chain_count ? calloc(chain_count, sizeof(*ctxs)) : NULL;
        line_map_t local_map = {0};
        if (chain_count && (!chains || !ctxs)) {
            free(chains);
            free(ctxs);
            rc = -1;
            break;
        }

        size_t k = 0;
        for (size_t r = i; r < j && k < chain_count; r++) {
            json_value_t *rr = rows->data.array.items[r];
            const char *chain_id = json_get_string(rr, "chain_id", NULL);
            if (!chain_id) continue;
            ctxs[k].pool = pool;
            ctxs[k].chain_id = atoi(chain_id);
            ctxs[k].persist_errors = persist_errors;
            ctxs[k].map = map ? &local_map : NULL;
            ctxs[k].table_name = table_name;
            ctxs[k].chain_name = json_get_string(rr, "chain_name", NULL);
            ctxs[k].table_family = family;
            ctxs[k].dpi = dpi;
            chains[k].name = json_get_string(rr, "chain_name", NULL);
            chains[k].type = json_get_string(rr, "type", NULL);
            chains[k].hook = json_get_string(rr, "hook", NULL);
            chains[k].priority = json_get_string(rr, "priority", NULL);
            chains[k].policy = json_get_string(rr, "policy", NULL);
            chains[k].render_rules = render_rules_cb;
            chains[k].ctx = &ctxs[k];
            k++;
        }

        table_sets_t ts = {0};
        nft_set_spec_t *valid_sets = NULL;
        size_t valid_set_count = 0;
        line_map_t set_map = {0};
        if (load_table_sets(pool, atoi(table_id ? table_id : "0"), &ts) != 0) {
            free(chains);
            free(ctxs);
            rc = -1;
            break;
        }
        if (ts.count > 0) {
            valid_sets = calloc(ts.count, sizeof(*valid_sets));
            if (!valid_sets) {
                table_sets_free(&ts);
                free(chains);
                free(ctxs);
                rc = -1;
                break;
            }
        }
        /* Header line "table <family> <name> {" is line 1. */
        size_t cumulative_lines = 1;
        for (size_t si = 0; si < ts.count; si++) {
            char *set_buf = NULL;
            int src = render_set_alloc(&ts.sets[si], &set_buf);
            if (src != AST_OK) {
                if (persist_errors)
                    persist_set_render_error(pool, ts.ids[si], "set could not be rendered");
                continue;
            }
            size_t lines = count_newlines(set_buf, strlen(set_buf));
            for (size_t ln = cumulative_lines + 1; ln <= cumulative_lines + lines; ln++)
                if (map) line_map_set_set(&set_map, ln, ts.ids[si]);
            cumulative_lines += lines;
            valid_sets[valid_set_count++] = ts.sets[si];
            free(set_buf);
        }

        nft_table_spec_t spec = {
            .family = family,
            .name = table_name,
            .chains = chains,
            .chain_count = k,
            .sets = valid_sets,
            .set_count = valid_set_count,
        };

        size_t tcap = 65536;
        char *tbuf = NULL;
        int trc = AST_ERR_OVERFLOW;
        while (tcap <= (16u << 20)) {
            tbuf = malloc(tcap);
            if (!tbuf) break;
            local_map.count = 0;
            if (map) { line_map_free(&local_map); }
            trc = nft_render_table(&spec, tbuf, tcap, NULL);
            if (trc != AST_ERR_OVERFLOW) break;
            free(tbuf);
            tbuf = NULL;
            tcap *= 2;
        }

        if (trc == AST_OK) {
            /*
             * Make apply idempotent: the whole file is one nft transaction,
             * so replacing the table (delete + redefine) is atomic and avoids
             * appending duplicate rules on every apply.
             */
            buf_addf(&out, "add table %s %s\n", family, table_name);
            buf_addf(&out, "delete table %s %s\n", family, table_name);
            line_map_merge(&local_map, &set_map, 0);
            if (map) line_map_merge(map, &local_map, out.lines);
            buf_add(&out, tbuf);
        } else {
            buf_addf(&out, "# table id=%s could not be rendered\n", table_id ? table_id : "?");
            rc = 0; /* keep rendering the remaining tables */
        }
        free(tbuf);
        line_map_free(&set_map);
        line_map_free(&local_map);
        free(valid_sets);
        table_sets_free(&ts);
        free(chains);
        free(ctxs);
        i = j;
    }

    json_free(rows);
    if (rc != 0) {
        free(out.data);
        dpi_policy_free(dpi);
        free(dpi);
        return -1;
    }
    *out_script = out.data ? out.data : strdup("");
    if (!*out_script) {
        dpi_policy_free(dpi);
        free(dpi);
        return -1;
    }
    if (policy_out) *policy_out = dpi;
    else { dpi_policy_free(dpi); free(dpi); }
    return 0;
}

char *nft_generate_from_db(db_pool_t *pool, int tenant_id) {
    char *script = NULL;
    if (generate_ruleset(pool, tenant_id, 0, &script, NULL, NULL) != 0) return NULL;
    return script;
}

/*
 * Render the tenant ruleset and collect its DPI policy (Milestone 1 split
 * compilation). The kernel script and the policy carry the same deterministic
 * steering marks. json_out / sha256_out receive the finalized dpi_policy.json
 * document and its checksum (caller frees); both are set even when the
 * tenant has no DPI rules (empty policy).
 */
int nft_generate_dpi_policy(db_pool_t *pool, int tenant_id,
                            char **json_out, char **sha256_out) {
    if (json_out) *json_out = NULL;
    if (sha256_out) *sha256_out = NULL;
    char *script = NULL;
    dpi_policy_t *policy = NULL;
    if (generate_ruleset(pool, tenant_id, 0, &script, NULL, &policy) != 0) {
        free(script);
        return -1;
    }
    free(script);
    int rc = dpi_policy_finalize(policy, pool, tenant_id, json_out, sha256_out);
    dpi_policy_free(policy);
    free(policy);
    return rc;
}

/*
 * True when any tenant rule carries an AST v2 (DPI) statement. The DPI
 * feature gate (dpi.h) refuses live applies of such rulesets until an
 * nftmc-dpi daemon has registered; dry-runs stay allowed. Malformed expr
 * JSON is skipped here — the render path reports those rules.
 */
int nft_ruleset_has_v2(db_pool_t *pool, int tenant_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.expr FROM nft_rules r "
        "JOIN nft_chains c ON c.id=r.chain_id "
        "JOIN nft_tables t ON t.id=c.table_id WHERE t.tenant_id=?");
    json_value_t *rows = NULL;
    int found = 0;
    if (stmt && db_stmt_query(stmt, &rows, 1, &tenant_id) == 0 &&
        rows && rows->type == JSON_ARRAY) {
        for (size_t i = 0; i < rows->data.array.count; i++) {
            const char *expr = json_get_string(rows->data.array.items[i], "expr", NULL);
            if (!expr || !*expr) continue;
            char *perr = NULL;
            json_value_t *rule = json_parse(expr, strlen(expr), &perr);
            free(perr);
            if (!rule) continue;
            if (nftmc_ast_rule_has_v2(rule)) found = 1;
            json_free(rule);
            if (found) break;
        }
    }
    if (stmt) db_stmt_close(stmt);
    json_free(rows);
    db_pool_release(pool, conn);
    return found;
}

/*
 * Render the tenant ruleset and validate it with `nft -c -f`.
 * On success *script_out (optional) receives the generated script and
 * *policy_out (optional) receives the DPI split-compilation collector
 * (caller frees with dpi_policy_free). On failure *errmsg (optional) receives
 * nft's stderr and render_error is persisted for the offending rules.
 */
int nft_validate_ruleset(db_pool_t *pool, int tenant_id, char **script_out,
                         char **errmsg, dpi_policy_t **policy_out) {
    if (script_out) *script_out = NULL;
    if (errmsg) *errmsg = NULL;
    if (policy_out) *policy_out = NULL;

    clear_render_errors(pool, tenant_id);
    line_map_t map = {0};
    char *script = NULL;
    dpi_policy_t *dpi = NULL;
    if (generate_ruleset(pool, tenant_id, 1, &script, &map, &dpi) != 0) {
        line_map_free(&map);
        free(script);
        if (dpi) { dpi_policy_free(dpi); free(dpi); }
        return -1;
    }

    char tmp[] = "/tmp/nftmc_checkXXXXXX";
    int fd = mkstemp(tmp);
    if (fd < 0) {
        line_map_free(&map);
        free(script);
        return -1;
    }
    size_t len = strlen(script);
    ssize_t written = write(fd, script, len);
    close(fd);
    int ret = -1;
    if (written >= 0 && (size_t)written == len) {
        ret = nft_dry_run_with_error(tmp, errmsg);
    } else if (errmsg) {
        *errmsg = strdup("failed to write temporary ruleset");
    }

    if (ret != 0 && errmsg && *errmsg) {
        const char *p = *errmsg;
        while ((p = strstr(p, tmp)) != NULL) {
            p += strlen(tmp);
            if (*p != ':') continue;
            p++;
            char *end = NULL;
            long line = strtol(p, &end, 10);
            if (end != p && *end == ':') {
                int rule_id = line_map_get_rule(&map, (size_t)line);
                int set_id = line_map_get_set(&map, (size_t)line);
                if (rule_id > 0 || set_id > 0) {
                    char msg[1024];
                    snprintf(msg, sizeof(msg), "nft -c: %.900s", *errmsg);
                    if (rule_id > 0) persist_render_error(pool, rule_id, msg);
                    if (set_id > 0) persist_set_render_error(pool, set_id, msg);
                }
                p = end;
            }
        }
    }

    unlink(tmp);
    line_map_free(&map);
    if (ret == 0) {
        if (script_out) *script_out = script;
        else free(script);
        if (policy_out) *policy_out = dpi;
        else { dpi_policy_free(dpi); free(dpi); }
    } else {
        free(script);
        if (dpi) { dpi_policy_free(dpi); free(dpi); }
    }
    return ret;
}

int nft_backup_to_file(db_pool_t *pool, int tenant_id, const char *filepath) {
    char *config = nft_generate_from_db(pool, tenant_id);
    if (!config) return -1;
    FILE *f = fopen(filepath, "w");
    if (!f) { free(config); return -1; }
    int ret = fputs(config, f) < 0 ? -1 : 0;
    if (fclose(f) != 0) ret = -1;
    free(config);
    return ret;
}

int nft_restore_from_file(db_pool_t *pool, int tenant_id, const char *filepath) {
    (void)pool; (void)tenant_id;
    return nft_apply_file(filepath);
}

/* ---------- apply history snapshots (firewall_apply_history) ---------- */

static void history_err(char *err, size_t errcap, const char *msg) {
    if (err && errcap) snprintf(err, errcap, "%s", msg);
}

int nft_apply_history_record(db_pool_t *pool, int tenant_id, int user_id,
                             const json_value_t *doc, long long *history_id,
                             char *err, size_t errcap) {
    if (history_id) *history_id = 0;
    if (err && errcap) err[0] = '\0';
    if (!pool || !doc || !history_id) {
        history_err(err, errcap, "invalid apply history request");
        return -1;
    }
    char *snapshot = json_stringify(doc, 0);
    if (!snapshot) {
        history_err(err, errcap, "cannot serialize apply snapshot");
        return -1;
    }
    char checksum[65] = "";
    if (nftmc_sha256_hex(snapshot, strlen(snapshot), checksum, sizeof(checksum)) != 0) {
        free(snapshot);
        history_err(err, errcap, "cannot checksum apply snapshot");
        return -1;
    }
    char *checksum_p = checksum;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        free(snapshot);
        history_err(err, errcap, "DB unavailable");
        return -1;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO firewall_apply_history (tenant_id,snapshot,checksum,created_by) "
        "VALUES (?,?,?,?)");
    int rc = -1;
    if (stmt) {
        if (user_id > 0)
            rc = db_stmt_exec(stmt, 1, &tenant_id, 2, snapshot, 2, checksum_p,
                              1, &user_id);
        else
            rc = db_stmt_exec(stmt, 1, &tenant_id, 2, snapshot, 2, checksum_p, 0);
        if (rc == 0) *history_id = (long long)mysql_stmt_insert_id(stmt);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
    free(snapshot);
    if (rc != 0) {
        history_err(err, errcap, "cannot insert apply history snapshot");
        return -1;
    }
    return 0;
}

static int history_load_doc(db_pool_t *pool, int tenant_id, long long id,
                            json_value_t **doc_out, char *err, size_t errcap) {
    *doc_out = NULL;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        history_err(err, errcap, "DB unavailable");
        return -1;
    }
    /*
     * Snapshots can hold tens of thousands of set elements, well beyond the
     * 64 KiB column buffer used by the prepared-statement JSON helper. Both
     * values are integers, so a direct query is safe and returns the whole
     * JSON document. A snapshot is missing when no row or no value matches.
     */
    char sql[160];
    snprintf(sql, sizeof(sql),
             "SELECT snapshot FROM firewall_apply_history "
             "WHERE id=%lld AND tenant_id=%d",
             id, tenant_id);
    char *text = NULL;
    int rc = mysql_query(conn, sql);
    if (rc == 0) {
        MYSQL_RES *res = mysql_store_result(conn);
        if (res) {
            MYSQL_ROW row = mysql_fetch_row(res);
            if (row && row[0]) text = strdup(row[0]);
            mysql_free_result(res);
        }
    }
    db_pool_release(pool, conn);
    if (!text) {
        history_err(err, errcap, "apply history snapshot not found");
        return -1;
    }
    char *perr = NULL;
    json_value_t *doc = json_parse(text, strlen(text), &perr);
    free(perr);
    free(text);
    if (!doc || doc->type != JSON_OBJECT) {
        json_free(doc);
        history_err(err, errcap, "stored apply snapshot is not a valid document");
        return -1;
    }
    *doc_out = doc;
    return 0;
}

int nft_apply_history_latest(db_pool_t *pool, int tenant_id,
                             long long *history_id, json_value_t **doc_out,
                             char *err, size_t errcap) {
    if (history_id) *history_id = 0;
    if (doc_out) *doc_out = NULL;
    if (err && errcap) err[0] = '\0';
    if (!pool || !history_id || !doc_out) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        history_err(err, errcap, "DB unavailable");
        return -1;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id FROM firewall_apply_history WHERE tenant_id=? "
        "ORDER BY id DESC LIMIT 1");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        history_err(err, errcap, "no apply history snapshot");
        return -1;
    }
    long long id = strtoll(json_get_string(row, "id", "0"), NULL, 10);
    json_free(row);
    if (id <= 0) {
        history_err(err, errcap, "invalid apply history id");
        return -1;
    }
    if (history_load_doc(pool, tenant_id, id, doc_out, err, errcap) != 0) return -1;
    *history_id = id;
    return 0;
}

/*
 * Resolve a rollback target. history_id > 0 selects that snapshot directly;
 * 0 selects the snapshot preceding the most recent apply/rollback entry.
 */
int nft_apply_history_target(db_pool_t *pool, int tenant_id, long long history_id,
                             long long *resolved_id, json_value_t **doc_out,
                             char *err, size_t errcap) {
    if (resolved_id) *resolved_id = 0;
    if (doc_out) *doc_out = NULL;
    if (err && errcap) err[0] = '\0';
    if (!pool || !resolved_id || !doc_out) return -1;
    if (history_id > 0) {
        if (history_load_doc(pool, tenant_id, history_id, doc_out, err, errcap) != 0)
            return -1;
        *resolved_id = history_id;
        return 0;
    }
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        history_err(err, errcap, "DB unavailable");
        return -1;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id FROM firewall_apply_history WHERE tenant_id=? "
        "ORDER BY id DESC LIMIT 2");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        history_err(err, errcap, "cannot query apply history");
        return -1;
    }
    if (rows->data.array.count < 2) {
        json_free(rows);
        history_err(err, errcap, "no previous apply snapshot available");
        return -1;
    }
    json_value_t *prev = rows->data.array.items[1];
    long long id = strtoll(json_get_string(prev, "id", "0"), NULL, 10);
    json_free(rows);
    if (id <= 0) {
        history_err(err, errcap, "invalid apply history id");
        return -1;
    }
    if (history_load_doc(pool, tenant_id, id, doc_out, err, errcap) != 0) return -1;
    *resolved_id = id;
    return 0;
}
