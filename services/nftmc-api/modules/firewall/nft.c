/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "ast.h"
#include "nftmc_db.h"
#include "nftmc_json.h"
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

/* ---------- line -> rule id map (for nft -c error attribution) ---------- */

typedef struct {
    int *ids;
    size_t count;
    size_t cap;
} line_map_t;

static void line_map_set(line_map_t *m, size_t line, int id) {
    if (line == 0) return;
    if (line >= m->cap) {
        size_t ncap = m->cap ? m->cap : 64;
        while (ncap <= line) ncap *= 2;
        int *nids = realloc(m->ids, ncap * sizeof(int));
        if (!nids) return;
        for (size_t i = m->cap; i < ncap; i++) nids[i] = 0;
        m->ids = nids;
        m->cap = ncap;
    }
    m->ids[line] = id;
}

static int line_map_get(const line_map_t *m, size_t line) {
    return line < m->cap ? m->ids[line] : 0;
}

static void line_map_merge(line_map_t *dst, const line_map_t *src, size_t offset) {
    for (size_t i = 1; i < src->cap; i++) {
        if (src->ids[i] > 0) line_map_set(dst, i + offset, src->ids[i]);
    }
}

static void line_map_free(line_map_t *m) {
    free(m->ids);
    m->ids = NULL;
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
        db_stmt_exec(stmt, 2, &value, 1, &rule_id);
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

        char text[4096];
        int rrc = nft_render_rule_text(expr, expr_raw, comment, text, sizeof(text));
        int n;
        if (rrc != AST_OK) {
            if (ctx->persist_errors) persist_render_error(ctx->pool, rule_id, "rule could not be rendered");
            line++;
            n = snprintf(out + off, cap - off, "    # unrenderable rule id=%d\n", rule_id);
        } else {
            line++;
            if (ctx->map) line_map_set(ctx->map, line, rule_id);
            n = snprintf(out + off, cap - off, "    %s\n", text);
        }
        if (n < 0 || (size_t)n >= cap - off) { rc = AST_ERR_OVERFLOW; break; }
        off += (size_t)n;
    }
    json_free(rules);
    *written = off;
    return rc;
}

/* ---------- DB -> nftables script ---------- */

static int generate_ruleset(db_pool_t *pool, int tenant_id, int persist_errors,
                            char **out_script, line_map_t *map) {
    *out_script = NULL;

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
    if (qrc != 0) { json_free(rows); return -1; }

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
            chains[k].name = json_get_string(rr, "chain_name", NULL);
            chains[k].type = json_get_string(rr, "type", NULL);
            chains[k].hook = json_get_string(rr, "hook", NULL);
            chains[k].priority = json_get_string(rr, "priority", NULL);
            chains[k].policy = json_get_string(rr, "policy", NULL);
            chains[k].render_rules = render_rules_cb;
            chains[k].ctx = &ctxs[k];
            k++;
        }

        nft_table_spec_t spec = {
            .family = family,
            .name = table_name,
            .chains = chains,
            .chain_count = k,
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
            if (map) line_map_merge(map, &local_map, out.lines);
            buf_add(&out, tbuf);
        } else {
            buf_addf(&out, "# table id=%s could not be rendered\n", table_id ? table_id : "?");
            rc = 0; /* keep rendering the remaining tables */
        }
        free(tbuf);
        line_map_free(&local_map);
        free(chains);
        free(ctxs);
        i = j;
    }

    json_free(rows);
    if (rc != 0) { free(out.data); return -1; }
    *out_script = out.data ? out.data : strdup("");
    return *out_script ? 0 : -1;
}

char *nft_generate_from_db(db_pool_t *pool, int tenant_id) {
    char *script = NULL;
    if (generate_ruleset(pool, tenant_id, 0, &script, NULL) != 0) return NULL;
    return script;
}

/*
 * Render the tenant ruleset and validate it with `nft -c -f`.
 * On success *script_out (optional) receives the generated script.
 * On failure *errmsg (optional) receives nft's stderr and render_error is
 * persisted for the offending rules.
 */
int nft_validate_ruleset(db_pool_t *pool, int tenant_id, char **script_out, char **errmsg) {
    if (script_out) *script_out = NULL;
    if (errmsg) *errmsg = NULL;

    clear_render_errors(pool, tenant_id);
    line_map_t map = {0};
    char *script = NULL;
    if (generate_ruleset(pool, tenant_id, 1, &script, &map) != 0) {
        line_map_free(&map);
        free(script);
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
                int rule_id = line_map_get(&map, (size_t)line);
                if (rule_id > 0) {
                    char msg[1024];
                    snprintf(msg, sizeof(msg), "nft -c: %.900s", *errmsg);
                    persist_render_error(pool, rule_id, msg);
                }
                p = end;
            }
        }
    }

    unlink(tmp);
    line_map_free(&map);
    if (ret == 0 && script_out) {
        *script_out = script;
    } else {
        free(script);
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
