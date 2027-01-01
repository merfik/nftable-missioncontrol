/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "firewall.h"
#include "ast.h"
#include "dpi.h"
#include "dpi_bridge.h"
#include "sets.h"
#include "transfer.h"
#include "approval.h"
#include "nftmc_json.h"
#include <ctype.h>
#include <fcntl.h>
#include <grp.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

/* Implemented in nft.c */
extern int nft_validate_ruleset(db_pool_t *pool, int tenant_id, char **script_out, char **errmsg,
                                dpi_policy_t **policy_out);
extern int nft_ruleset_has_v2(db_pool_t *pool, int tenant_id);
extern int nft_backup_to_file(db_pool_t *, int, const char *);
extern int nft_restore_from_file(db_pool_t *, int, const char *);
extern int nft_apply_file(const char *);
extern int nft_render_rule_text(const char *expr, const char *expr_raw, const char *comment,
                                char *out, size_t cap);
extern int nft_apply_history_record(db_pool_t *pool, int tenant_id, int user_id,
                                    const json_value_t *doc, long long *history_id,
                                    char *err, size_t errcap);
extern int nft_apply_history_latest(db_pool_t *pool, int tenant_id,
                                    long long *history_id, json_value_t **doc_out,
                                    char *err, size_t errcap);
extern int nft_apply_history_target(db_pool_t *pool, int tenant_id, long long history_id,
                                    long long *resolved_id, json_value_t **doc_out,
                                    char *err, size_t errcap);

static int get_tenant_id(http_request_t *req) {
    if (req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

/* ---------- tenant ownership guards ----------
 * Chains and rules are addressed by numeric id only, so every handler must
 * verify the parent table belongs to the caller's tenant before reading or
 * writing them (prevents cross-tenant IDOR). */
static int table_owned_by_tenant(MYSQL *conn, int table_id, int tenant_id) {
    MYSQL_STMT *stmt = db_prepare(conn, "SELECT id FROM nft_tables WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &table_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    int ok = (rc == 0 && row && row->type == JSON_OBJECT);
    json_free(row);
    return ok;
}

static int chain_owned_by_tenant(MYSQL *conn, int chain_id, int tenant_id) {
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT c.id FROM nft_chains c JOIN nft_tables t ON t.id=c.table_id "
        "WHERE c.id=? AND t.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &chain_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    int ok = (rc == 0 && row && row->type == JSON_OBJECT);
    json_free(row);
    return ok;
}

static int rule_owned_by_tenant(MYSQL *conn, int rule_id, int tenant_id) {
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.id FROM nft_rules r JOIN nft_chains c ON c.id=r.chain_id "
        "JOIN nft_tables t ON t.id=c.table_id "
        "WHERE r.id=? AND t.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &rule_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    int ok = (rc == 0 && row && row->type == JSON_OBJECT);
    json_free(row);
    return ok;
}

/* Render-validate an AST expression before it is persisted. Uses the same
   4096-byte budget as the apply-time renderer (nft.c render_rules_cb).
   AST v2 (DPI) statements are checked with the v2 validator instead of being
   rendered — the split compiler turns them into steering at apply time; the
   rule's v1 statements must still render. */
static int expr_render_rc(const char *expr_str) {
    char rendered[4096];
    if (!expr_str) return AST_ERR_INVALID;
    char *perr = NULL;
    json_value_t *rule = json_parse(expr_str, strlen(expr_str), &perr);
    free(perr);
    if (!rule) return AST_ERR_INVALID;
    int rc;
    if (nftmc_ast_rule_has_v2(rule)) {
        rc = nftmc_dpi_validate_rule(rule, rendered, sizeof(rendered));
        if (rc == AST_OK) {
            json_value_t *stmts = json_object_get(rule, "statements");
            for (size_t i = 0; i < stmts->data.array.count && rc == AST_OK; i++) {
                json_value_t *st = stmts->data.array.items[i];
                if (nftmc_ast_stmt_is_v2(st)) continue;
                char frag[2048];
                size_t written = 0;
                int src = ast_render_statement(st, frag, sizeof(frag), &written);
                if (src != AST_OK) rc = src;
            }
        }
    } else {
        rc = ast_render_rule(rule, rendered, sizeof(rendered), NULL);
    }
    json_free(rule);
    return rc;
}

/* Strictly parse a route id as a positive integer. */
static int parse_id(const char *s, int *out) {
    if (!s || !*s) return -1;
    long v = 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return -1;
        v = v * 10 + (*p - '0');
        if (v > 2147483647L) return -1;
    }
    if (v == 0) return -1;
    *out = (int)v;
    return 0;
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

/* Backup/restore is confined to the application data directory. Symlinks are
   resolved so a planted symlink cannot escape the data dir. For a path whose
   leaf does not exist yet (backup creation), the existing parent directory is
   resolved instead. */
static int valid_data_path(const char *path) {
    if (!path || path[0] != '/') return 0;
    if (strncmp(path, "/var/lib/nftmc/", 15) != 0) return 0;
    if (strstr(path, "..") != NULL) return 0;
    char resolved[PATH_MAX];
    if (realpath(path, resolved) != 0)
        return strncmp(resolved, "/var/lib/nftmc/", 15) == 0;
    if (errno != ENOENT) return 0;
    /* Allow creating a new file under an existing, validated directory. */
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return 0;
    *slash = '\0';
    const char *base = slash + 1;
    if (!*base) return 0;
    char dir_resolved[PATH_MAX];
    if (!realpath(tmp, dir_resolved)) return 0;
    if (strncmp(dir_resolved, "/var/lib/nftmc", 14) != 0) return 0;
    if (dir_resolved[14] != '\0' && dir_resolved[14] != '/') return 0;
    size_t dlen = strlen(dir_resolved);
    size_t blen = strlen(base);
    if (dlen + 1 + blen + 1 > sizeof(resolved)) return 0;
    memcpy(resolved, dir_resolved, dlen);
    resolved[dlen] = '/';
    memcpy(resolved + dlen + 1, base, blen + 1);
    return strncmp(resolved, "/var/lib/nftmc/", 15) == 0;
}

static const char *ast_error_message(int rc) {
    switch (rc) {
        case AST_ERR_OVERFLOW: return "rendered rule exceeds buffer size";
        case AST_ERR_UNSAFE: return "expression contains unsafe characters";
        case AST_ERR_INVALID: return "malformed or unsupported expression";
        default: return "render failed";
    }
}

/* ---------- tables ---------- */

static int handle_tables_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,family,name,created_at,updated_at FROM nft_tables WHERE tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_tables_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *family = json_get_string(req->json, "family", "inet");
    const char *name = json_get_string(req->json, "name", "");
    if (!valid_family(family)) return http_response_text(res, 400, "Invalid family");
    if (!nft_name_is_valid(name)) return http_response_text(res, 400, "Invalid name (use A-Za-z0-9_.-, max 63)");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "INSERT INTO nft_tables (tenant_id,family,name) VALUES (?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, &tid, 2, family, 2, name);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Table already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_tables_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,family,name,created_at,updated_at FROM nft_tables WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_tables_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM nft_tables WHERE id=? AND tenant_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id, 1, &tid); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- chains ---------- */

static int handle_chains_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int table_id;
    if (parse_id(req->route_params[0], &table_id) != 0) return http_response_text(res, 400, "Invalid table ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT c.id,c.name,c.type,c.hook,c.priority,c.policy,c.created_at,c.updated_at "
        "FROM nft_chains c JOIN nft_tables t ON t.id=c.table_id "
        "WHERE c.table_id=? AND t.tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &table_id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_chains_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int table_id;
    if (parse_id(req->route_params[0], &table_id) != 0) return http_response_text(res, 400, "Invalid table ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", "");
    const char *type = json_get_string(req->json, "type", "filter");
    const char *hook = json_get_string(req->json, "hook", "");
    int priority = (int)json_get_number(req->json, "priority", 0);
    const char *policy = json_get_string(req->json, "policy", "accept");
    if (!nft_name_is_valid(name)) return http_response_text(res, 400, "Invalid chain name");
    if (!valid_chain_type(type)) return http_response_text(res, 400, "Invalid chain type");
    if (hook[0] && !valid_hook(hook)) return http_response_text(res, 400, "Invalid hook");
    if (!valid_policy(policy)) return http_response_text(res, 400, "Invalid policy");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (!table_owned_by_tenant(conn, table_id, tid)) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO nft_chains (table_id,name,type,hook,priority,policy) VALUES (?,?,?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, &table_id, 2, name, 2, type,
                          2, hook, 1, &priority, 2, policy);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Chain already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_chains_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT c.id,c.name,c.type,c.hook,c.priority,c.policy,c.created_at,c.updated_at "
        "FROM nft_chains c JOIN nft_tables t ON t.id=c.table_id WHERE c.id=? AND t.tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_chains_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (!chain_owned_by_tenant(conn, id, tid)) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM nft_chains WHERE id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- rules ---------- */

static int handle_rules_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int chain_id;
    if (parse_id(req->route_params[0], &chain_id) != 0) return http_response_text(res, 400, "Invalid chain ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.id,r.handle,r.index_in_chain,r.expr,r.expr_raw,r.expr_version,r.render_error,r.comment,r.created_at,r.updated_at "
        "FROM nft_rules r JOIN nft_chains c ON c.id=r.chain_id JOIN nft_tables t ON t.id=c.table_id "
        "WHERE r.chain_id=? AND t.tenant_id=? ORDER BY r.index_in_chain");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &chain_id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int next_rule_index(db_pool_t *pool, int chain_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT COALESCE(MAX(index_in_chain),0)+1 AS next_index FROM nft_rules WHERE chain_id=?");
    json_value_t *result = NULL;
    int idx = 0;
    if (stmt && db_stmt_query_single(stmt, &result, 1, &chain_id) == 0) {
        idx = atoi(json_get_string(result, "next_index", "0"));
    }
    if (stmt) db_stmt_close(stmt);
    json_free(result);
    db_pool_release(pool, conn);
    return idx;
}

static int handle_rules_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int chain_id;
    if (parse_id(req->route_params[0], &chain_id) != 0) return http_response_text(res, 400, "Invalid chain ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int index = (int)json_get_number(req->json, "index", -1);
    json_value_t *expr = json_get_object(req->json, "expr");
    const char *expr_raw = json_get_string(req->json, "expr_raw", "");
    const char *comment = json_get_string(req->json, "comment", "");
    if (!expr && (!expr_raw || !*expr_raw)) return http_response_text(res, 400, "expr or expr_raw required");
    if (expr_raw && *expr_raw && !nft_expr_raw_is_safe(expr_raw))
        return http_response_text(res, 400, "expr_raw is not a safe single statement");
    if (index < 0) index = next_rule_index(pool, chain_id);
    char *expr_str = expr ? json_stringify(expr, 0) : strdup("null");
    if (!expr_str) return http_response_text(res, 500, "Out of memory");
    /* Reject expressions that cannot be rendered before persisting them. */
    if (expr) {
        int rrc = expr_render_rc(expr_str);
        if (rrc != AST_OK) {
            free(expr_str);
            return http_response_text(res, 400, ast_error_message(rrc));
        }
    }
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { free(expr_str); return http_response_text(res, 500, "DB unavailable"); }
    if (!chain_owned_by_tenant(conn, chain_id, tid)) {
        free(expr_str);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    const char *eraw = (expr_raw && *expr_raw) ? expr_raw : NULL;
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO nft_rules (chain_id,index_in_chain,expr,expr_raw,expr_version,comment) VALUES (?,?,?,?,?,?)");
    if (!stmt) { free(expr_str); db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int ev = 1;
    int rc = db_stmt_exec(stmt, 1, &chain_id, 1, &index, 2, expr_str, 2, eraw, 1, &ev, 2, comment);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    free(expr_str);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB insert failed");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_rules_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (!rule_owned_by_tenant(conn, id, tid)) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,handle,index_in_chain,expr,expr_raw,expr_version,render_error,comment,created_at,updated_at "
        "FROM nft_rules WHERE id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_rules_render(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (!rule_owned_by_tenant(conn, id, tid)) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn, "SELECT expr, expr_raw, comment FROM nft_rules WHERE id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }

    const char *expr = json_get_string(result, "expr", NULL);
    const char *expr_raw = json_get_string(result, "expr_raw", NULL);
    const char *comment = json_get_string(result, "comment", NULL);

    /*
     * AST v2 (DPI) rules compile at apply time (kernel steering + policy
     * entry, marks assigned per tenant); this quick preview only renders v1
     * rules, so point at the dry-run instead of emitting a misleading text.
     */
    if (expr && *expr) {
        char *perr = NULL;
        json_value_t *rj = json_parse(expr, strlen(expr), &perr);
        free(perr);
        int has_v2 = rj && nftmc_ast_rule_has_v2(rj);
        json_free(rj);
        if (has_v2) {
            json_value_t *obj = json_object();
            json_object_set(obj, "success", json_bool(0));
            json_object_set(obj, "nft", json_string(""));
            json_object_set(obj, "error", json_string(
                "AST v2 (DPI) rule: preview the compiled steering + DPI policy "
                "with POST /firewall/apply {\"dry_run\":true}"));
            json_free(result);
            return http_response_json(res, 200, obj);
        }
    }

    char rendered[2048] = {0};
    int rrc = nft_render_rule_text(expr, expr_raw, comment, rendered, sizeof(rendered));

    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(rrc == AST_OK));
    json_object_set(obj, "nft", json_string(rrc == AST_OK ? rendered : ""));
    json_object_set(obj, "error", json_string(rrc == AST_OK ? "" : ast_error_message(rrc)));
    json_free(result);
    return http_response_json(res, 200, obj);
}

static int handle_rules_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int index = (int)json_get_number(req->json, "index", -1);
    json_value_t *expr = json_get_object(req->json, "expr");
    const char *expr_raw = json_get_string(req->json, "expr_raw", NULL);
    const char *comment = json_get_string(req->json, "comment", "");
    if (expr_raw != NULL && *expr_raw && !nft_expr_raw_is_safe(expr_raw))
        return http_response_text(res, 400, "expr_raw is not a safe single statement");
    char *expr_str = expr ? json_stringify(expr, 0) : NULL;
    /* Reject expressions that cannot be rendered before persisting them. */
    if (expr) {
        int rrc = expr_render_rc(expr_str);
        if (rrc != AST_OK) {
            free(expr_str);
            return http_response_text(res, 400, ast_error_message(rrc));
        }
    }
    int tid = get_tenant_id(req);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { free(expr_str); return http_response_text(res, 500, "DB unavailable"); }
    if (!rule_owned_by_tenant(conn, id, tid)) {
        free(expr_str);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = NULL;
    int rc = -1;

    if (expr_raw != NULL) {
        stmt = db_prepare(conn, "UPDATE nft_rules SET index_in_chain=COALESCE(?,index_in_chain),expr=?,expr_raw=?,expr_version=expr_version+1,comment=? WHERE id=?");
        const char *eraw = *expr_raw ? expr_raw : NULL;
        char *expr_val = expr_str ? expr_str : "null";
        if (stmt && index >= 0) rc = db_stmt_exec(stmt, 1, &index, 2, expr_val, 2, eraw, 2, comment, 1, &id);
        else if (stmt) rc = db_stmt_exec(stmt, 0, 2, expr_val, 2, eraw, 2, comment, 1, &id);
    } else if (expr_str) {
        stmt = db_prepare(conn, "UPDATE nft_rules SET index_in_chain=COALESCE(?,index_in_chain),expr=?,expr_version=expr_version+1,comment=? WHERE id=?");
        if (stmt && index >= 0) rc = db_stmt_exec(stmt, 1, &index, 2, expr_str, 2, comment, 1, &id);
        else if (stmt) rc = db_stmt_exec(stmt, 0, 2, expr_str, 2, comment, 1, &id);
    } else if (index >= 0) {
        stmt = db_prepare(conn, "UPDATE nft_rules SET index_in_chain=?,comment=? WHERE id=?");
        if (stmt) rc = db_stmt_exec(stmt, 1, &index, 2, comment, 1, &id);
    } else {
        stmt = db_prepare(conn, "UPDATE nft_rules SET comment=? WHERE id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, comment, 1, &id);
    }
    db_stmt_close(stmt);
    free(expr_str);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB update failed");
    return http_response_empty(res, 200);
}

static int handle_rules_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (!rule_owned_by_tenant(conn, id, tid)) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM nft_rules WHERE id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- apply / backup / restore / rollback ---------- */

/* Write an nft script to a temporary file and apply it. Returns 0 on success;
   on failure sets *err_out to a static message. */
static int apply_script_text(const char *script, const char **err_out) {
    char tmp[] = "/tmp/nftmc_applyXXXXXX";
    int fd = mkstemp(tmp);
    if (fd < 0) { *err_out = "mkstemp failed"; return -1; }
    size_t len = strlen(script);
    ssize_t w = write(fd, script, len);
    close(fd);
    if (w < 0 || (size_t)w != len) {
        unlink(tmp);
        *err_out = "Failed to write temp file";
        return -1;
    }
    int ret = nft_apply_file(tmp);
    unlink(tmp);
    if (ret != 0) *err_out = "nft apply failed";
    return ret;
}

/* Persist the DPI policy artifact for the nftmc-dpi daemon (Milestone 2).
 * The API runs as user nftmc with primary group www-data and supplementary
 * group nftmc; nftmc-dpi reads the artifact via group nftmc (0640, dir 0750).
 * Write atomically (tmp + rename) so a concurrent reader never sees a partial
 * JSON document, and explicitly set group nftmc — otherwise files inherit the
 * API's primary group www-data and nftmc-dpi gets EACCES on restart. */
static int dpi_write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int dpi_write_policy_artifact(const char *json_text) {
    if (!json_text) return -1;
    const char *dir = "/var/lib/nftmc/dpi";
    struct group *g = getgrnam("nftmc");
    if (mkdir(dir, 0750) != 0 && errno != EEXIST) return -1;
    if (g) {
        int crc = chown(dir, -1, g->gr_gid); /* best effort: nftmc-dpi needs group r+x */
        (void)crc;
    }
    char path[512], tmp[560];
    snprintf(path, sizeof(path), "%s/dpi_policy.json", dir);
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    int rc = dpi_write_all_fd(fd, json_text, strlen(json_text));
    if (rc == 0 && g && fchown(fd, -1, g->gr_gid) != 0) rc = -1;
    if (rc == 0 && fchmod(fd, 0640) != 0) rc = -1;
    if (rc == 0 && fsync(fd) != 0) rc = -1;
    if (close(fd) != 0) rc = -1;
    if (rc == 0 && rename(tmp, path) != 0) rc = -1;
    if (rc != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

static int handle_apply(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (approval_require(req, res, pool, "firewall.apply", "firewall", "0", 0,
                         req->body ? req->body : "{}") != 0) return 0;
    int tid = get_tenant_id(req);
    int uid = req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;
    char *script = NULL;
    char *err = NULL;
    dpi_policy_t *dpi_policy = NULL;

    int vrc = nft_validate_ruleset(pool, tid, &script, &err, &dpi_policy);
    if (vrc != 0) {
        json_value_t *obj = json_object();
        json_object_set(obj, "success", json_bool(0));
        json_object_set(obj, "error", json_string(err ? err : "ruleset validation failed"));
        free(script);
        free(err);
        return http_response_json(res, 400, obj);
    }
    free(err);

    int dry = json_get_bool(req->json, "dry_run", 0);

    /*
     * DPI feature gate (ROADMAP-2.0 Milestone 1): a live apply must not
     * steer traffic into an inspection path no daemon runs on. Rulesets
     * carrying AST v2 statements are refused with 409 until an nftmc-dpi
     * daemon has registered on the control socket. Dry-runs always render.
     */
    if (!dry && nft_ruleset_has_v2(pool, tid)) {
        char gerr[200] = "";
        if (!dpi_gate_probe(gerr, sizeof(gerr), NULL)) {
            json_value_t *obj = json_object();
            json_object_set(obj, "success", json_bool(0));
            json_object_set(obj, "error", json_string("dpi_daemon_required"));
            json_object_set(obj, "detail",
                            json_string(gerr[0] ? gerr
                                      : "no nftmc-dpi daemon registered"));
            free(script);
            if (dpi_policy) { dpi_policy_free(dpi_policy); free(dpi_policy); }
            return http_response_json(res, 409, obj);
        }
    }

    /*
     * Finalize the DPI policy artifact (Milestone 1 split compilation): the
     * dry-run response carries it next to the kernel script; a live apply
     * persists it for the nftmc-dpi daemon. Marks in the policy match the
     * rendered steering rules exactly (same deterministic render pass).
     */
    char *dpi_json = NULL, *dpi_sha = NULL;
    int dpi_nonempty = 0;
    if (dpi_policy) {
        dpi_nonempty = !dpi_policy_is_empty(dpi_policy);
        if (dpi_policy_finalize(dpi_policy, pool, tid, &dpi_json, &dpi_sha) != 0) {
            free(dpi_json); dpi_json = NULL;
            free(dpi_sha); dpi_sha = NULL;
        }
        dpi_policy_free(dpi_policy);
        free(dpi_policy);
    }

    /*
     * Preview named set changes against the most recent applied snapshot.
     * The same exported document is recorded as the new apply snapshot once
     * the live apply succeeds, so dry-run and apply compute identical diffs.
     */
    json_value_t *cur_doc = NULL;
    json_value_t *set_diffs = NULL;
    if (transfer_export_tenant(pool, tid, &cur_doc) == 0 && cur_doc) {
        json_value_t *prev_doc = NULL;
        long long prev_id = 0;
        char hist_err[160] = "";
        (void)nft_apply_history_latest(pool, tid, &prev_id, &prev_doc,
                                       hist_err, sizeof(hist_err));
        if (nft_set_diff_documents(prev_doc, cur_doc, &set_diffs) != 0)
            set_diffs = NULL;
        json_free(prev_doc);
    }

    int ret = 0;
    const char *apply_err = NULL;
    if (!dry) ret = apply_script_text(script, &apply_err);

    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(ret == 0));
    json_object_set(obj, "dry_run", json_bool(dry));
    if (dry) {
        json_object_set(obj, "script", json_string(script ? script : ""));
        if (dpi_json) {
            char *perr = NULL;
            json_value_t *pj = json_parse(dpi_json, strlen(dpi_json), &perr);
            free(perr);
            if (pj) json_object_set(obj, "dpi_policy", pj);
            else json_object_set(obj, "dpi_policy_text", json_string(dpi_json));
            json_object_set(obj, "dpi_policy_checksum",
                            json_string(dpi_sha ? dpi_sha : ""));
        }
    }
    json_value_t *summary = json_object();
    if (set_diffs && set_diffs->type == JSON_ARRAY)
        json_object_set(summary, "set_changes",
                        json_number((double)set_diffs->data.array.count));
    else
        json_object_set(summary, "set_changes", json_number((double)0));
    size_t slines = 0;
    if (script && *script) {
        slines = 1;
        for (const char *p = script; *p; p++)
            if (*p == '\n') slines++;
    }
    json_object_set(summary, "script_lines", json_number((double)slines));
    json_object_set(obj, "summary", summary);
    json_object_set(obj, "set_diffs", set_diffs ? set_diffs : json_array());
    if (ret != 0) {
        json_object_set(obj, "error", json_string(apply_err ? apply_err : "nft apply failed"));
    } else if (!dry) {
        long long hid = 0;
        char herr[160] = "";
        if (cur_doc &&
            nft_apply_history_record(pool, tid, uid, cur_doc, &hid,
                                     herr, sizeof(herr)) == 0) {
            json_object_set(obj, "apply_history_id", json_number((double)hid));
        } else {
            json_object_set(obj, "warning",
                            json_string("apply succeeded but history snapshot was not recorded"));
        }
        if (dpi_json) {
            if (dpi_write_policy_artifact(dpi_json) != 0) {
                json_object_set(obj, "dpi_warning",
                                json_string("apply succeeded but /var/lib/nftmc/dpi/dpi_policy.json was not written"));
            }
            /* Push the policy to the daemon over its control socket (the
               resident bridge session carries heartbeats/quarantine events;
               this push is a short-lived connection). A failed push only
               matters when there is something to enforce — an empty policy
               with no daemon has nothing to black-hole. */
            char perr[200] = "";
            if (dpi_bridge_push_policy(dpi_json, perr, sizeof(perr)) != 0 &&
                dpi_nonempty) {
                json_object_set(obj, "dpi_push_warning",
                                json_string(perr[0] ? perr
                                          : "daemon policy push failed"));
            }
        }
    }
    json_free(cur_doc);
    free(script);
    free(dpi_json);
    free(dpi_sha);
    return http_response_json(res, ret == 0 ? 200 : 500, obj);
}

static int handle_apply_history(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT h.id,h.checksum,h.created_by,u.username,h.created_at "
        "FROM firewall_apply_history h LEFT JOIN users u ON u.id=h.created_by "
        "WHERE h.tenant_id=? ORDER BY h.id DESC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) {
        json_free(rows);
        return http_response_text(res, 500, "DB query failed");
    }
    if (rows && rows->type == JSON_ARRAY && nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows ? rows : json_array());
}

static int handle_rollback(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (approval_require(req, res, pool, "firewall.rollback", "firewall", "0", 0,
                         req->body ? req->body : "{}") != 0) return 0;
    int tid = get_tenant_id(req);
    int uid = req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;

    long long requested = 0;
    json_value_t *hv = json_object_get(req->json, "history_id");
    if (hv) {
        double d = hv->type == JSON_NUMBER ? hv->data.number : -1;
        if (d <= 0 || d != (double)(long long)d)
            return http_response_text(res, 400, "Invalid history_id");
        requested = (long long)d;
    }

    char err[256] = "";
    long long target_id = 0;
    json_value_t *target = NULL;
    if (nft_apply_history_target(pool, tid, requested, &target_id, &target,
                                 err, sizeof(err)) != 0) {
        int missing = strstr(err, "not found") != NULL ||
                      strstr(err, "no previous") != NULL ||
                      strstr(err, "no apply history") != NULL;
        return http_response_text(res, missing ? 404 : 500,
                                  err[0] ? err : "Rollback snapshot unavailable");
    }

    json_value_t *current = NULL;
    if (transfer_export_tenant(pool, tid, &current) != 0 || !current) {
        json_free(target);
        return http_response_text(res, 500, "Cannot snapshot current configuration");
    }

    int ntables = 0, nchains = 0, nrules = 0, nsets = 0;
    if (transfer_import_tenant(pool, tid, target, 1, uid,
                               &ntables, &nchains, &nrules, &nsets,
                               err, sizeof(err)) != 0) {
        json_free(target);
        json_free(current);
        return http_response_text(res, 400, err[0] ? err : "Rollback import failed");
    }

    char *script = NULL;
    char *verr = NULL;
    int vrc = nft_validate_ruleset(pool, tid, &script, &verr, NULL);
    int ret = -1;
    int gate_refused = 0;
    const char *apply_err = NULL;
    if (vrc != 0) {
        apply_err = verr ? verr : "ruleset validation failed";
    } else if (nft_ruleset_has_v2(pool, tid)) {
        /* DPI feature gate: the rollback target carries AST v2 statements. */
        char gerr[200] = "";
        if (!dpi_gate_probe(gerr, sizeof(gerr), NULL)) {
            gate_refused = 1;
            apply_err = "dpi_daemon_required: rollback target carries DPI "
                        "statements and no nftmc-dpi daemon is registered";
        } else {
            ret = apply_script_text(script, &apply_err);
        }
    } else {
        ret = apply_script_text(script, &apply_err);
    }
    free(script);

    if (ret != 0) {
        /* Keep the database consistent with the live ruleset on failure. */
        char rerr[160] = "";
        int rt = 0, rc = 0, rr = 0, rs = 0;
        int restored = transfer_import_tenant(pool, tid, current, 1, uid,
                                              &rt, &rc, &rr, &rs,
                                              rerr, sizeof(rerr)) == 0;
        json_value_t *obj = json_object();
        json_object_set(obj, "success", json_bool(0));
        json_object_set(obj, "error",
                        json_string(apply_err ? apply_err : "rollback failed"));
        json_object_set(obj, "history_id", json_number((double)target_id));
        json_object_set(obj, "restored_db", json_bool(restored));
        free(verr);
        json_free(target);
        json_free(current);
        return http_response_json(res,
                                  vrc != 0 ? 400 : (gate_refused ? 409 : 500),
                                  obj);
    }
    free(verr);

    json_value_t *new_doc = NULL;
    long long hid = 0;
    char herr[160] = "";
    int recorded = 0;
    if (transfer_export_tenant(pool, tid, &new_doc) == 0 && new_doc &&
        nft_apply_history_record(pool, tid, uid, new_doc, &hid,
                                 herr, sizeof(herr)) == 0) {
        recorded = 1;
    }
    json_free(new_doc);
    json_free(target);
    json_free(current);

    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(1));
    json_object_set(obj, "rolled_back_to", json_number((double)target_id));
    json_object_set(obj, "tables", json_number(ntables));
    json_object_set(obj, "chains", json_number(nchains));
    json_object_set(obj, "rules", json_number(nrules));
    json_object_set(obj, "sets", json_number(nsets));
    if (recorded) {
        json_object_set(obj, "apply_history_id", json_number((double)hid));
    } else {
        json_object_set(obj, "warning",
                        json_string("rollback applied but history snapshot was not recorded"));
    }
    return http_response_json(res, 200, obj);
}

static int handle_backup(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int tid = get_tenant_id(req);
    const char *file = json_get_string(req->json, "file", "/var/lib/nftmc/backup.nft");
    if (!valid_data_path(file)) return http_response_text(res, 400, "Backup path must be under /var/lib/nftmc/");
    int ret = nft_backup_to_file(pool, tid, file);
    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(ret == 0));
    json_object_set(obj, "file", json_string(file));
    return http_response_json(res, ret == 0 ? 200 : 500, obj);
}

static int handle_restore(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (approval_require(req, res, pool, "firewall.restore", "firewall", "0", 0,
                         req->body ? req->body : "{}") != 0) return 0;
    int tid = get_tenant_id(req);
    const char *file = json_get_string(req->json, "file", "/var/lib/nftmc/backup.nft");
    if (!valid_data_path(file)) return http_response_text(res, 400, "Restore path must be under /var/lib/nftmc/");
    int ret = nft_restore_from_file(pool, tid, file);
    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(ret == 0));
    return http_response_json(res, ret == 0 ? 200 : 500, obj);
}

/* ---------- DPI application detection & app-profile policy (M3b) ---------- */

/* GET /api/v1/dpi/apps — list detected applications with flow counts. */
static int handle_dpi_apps_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT app_proto, COUNT(*) AS flow_count, SUM(packet_count) AS packet_count, "
        "MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen, "
        "GROUP_CONCAT(DISTINCT action) AS actions "
        "FROM dpi_flow_verdicts WHERE tenant_id=? GROUP BY app_proto "
        "ORDER BY flow_count DESC");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

/* GET /api/v1/dpi/apps/{id}/flows — flow detail for an application. */
static int handle_dpi_app_flows(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    const char *app_proto = req->route_params[0];
    if (!app_proto || !*app_proto) return http_response_text(res, 400, "Missing app protocol");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT src_ip,dst_ip,src_port,dst_port,ip_proto,app_proto,confidence,"
        "ja3,sni,http_host,dns_query,mark,first_seen,last_seen,packet_count "
        "FROM dpi_flow_verdicts WHERE tenant_id=? AND app_proto=? "
        "ORDER BY last_seen DESC");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid, 2, app_proto) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

/* GET /api/v1/dpi/app-profiles — list app profiles. */
static int handle_dpi_app_profiles_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,app_proto,action,created_at,updated_at FROM dpi_app_profiles "
        "WHERE tenant_id=? ORDER BY app_proto");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

/* POST /api/v1/dpi/app-profiles — create an app profile. */
static int handle_dpi_app_profiles_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", NULL);
    const char *app_proto = json_get_string(req->json, "app_proto", NULL);
    const char *action = json_get_string(req->json, "action", "allow");
    if (!name || !*name) return http_response_text(res, 400, "Missing name");
    if (!app_proto || !*app_proto) return http_response_text(res, 400, "Missing app_proto");
    if (!nft_name_is_valid(app_proto))
        return http_response_text(res, 400, "Invalid app_proto (use A-Za-z0-9_.-, max 63)");
    const char *actions[] = {"allow","drop","reject",NULL};
    int ok = 0;
    for (int i = 0; actions[i]; i++) {
        if (strcmp(action, actions[i]) == 0) { ok = 1; break; }
    }
    if (!ok) return http_response_text(res, 400, "Invalid action (use allow|drop|reject)");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO dpi_app_profiles (tenant_id,name,app_proto,action) VALUES (?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, &tid, 2, name, 2, app_proto, 2, action);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "App profile already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

/* GET /api/v1/dpi/app-profiles/{id} — get an app profile. */
static int handle_dpi_app_profiles_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,app_proto,action,created_at,updated_at FROM dpi_app_profiles "
        "WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

/* PUT /api/v1/dpi/app-profiles/{id} — update an app profile. */
static int handle_dpi_app_profiles_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *action = json_get_string(req->json, "action", NULL);
    if (!action) return http_response_text(res, 400, "Missing action");
    const char *actions[] = {"allow","drop","reject",NULL};
    int ok = 0;
    for (int i = 0; actions[i]; i++) {
        if (strcmp(action, actions[i]) == 0) { ok = 1; break; }
    }
    if (!ok) return http_response_text(res, 400, "Invalid action (use allow|drop|reject)");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE dpi_app_profiles SET action=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND tenant_id=?");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, action, 1, &id, 1, &tid);
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 404, "Not found or DB error");
    return http_response_empty(res, 204);
}

/* DELETE /api/v1/dpi/app-profiles/{id} — delete an app profile. */
static int handle_dpi_app_profiles_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM dpi_app_profiles WHERE id=? AND tenant_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id, 1, &tid); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- DPI CA endpoints (M4) ---------- */

static int handle_dpi_ca_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,subject,issuer,not_before,not_after,serial_number,"
        "fingerprint_sha256,is_active,created_at FROM dpi_ca WHERE tenant_id=? "
        "ORDER BY name");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_dpi_ca_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", NULL);
    if (!name || !*name) return http_response_text(res, 400, "Missing name");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO dpi_ca (tenant_id,name,subject,issuer,not_before,not_after,"
        "serial_number,fingerprint_sha256,pem_certificate,pem_private_key)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    const char *subject = json_get_string(req->json, "subject", "");
    const char *issuer = json_get_string(req->json, "issuer", "");
    const char *serial = json_get_string(req->json, "serial_number", "");
    const char *fingerprint = json_get_string(req->json, "fingerprint_sha256", "");
    const char *pem_cert = json_get_string(req->json, "pem_certificate", "");
    const char *pem_key = json_get_string(req->json, "pem_private_key", NULL);
    int rc = db_stmt_exec(stmt, 1, &tid, 2, name, 2, subject, 2, issuer,
        2, "", 2, "", 2, serial, 2, fingerprint, 2, pem_cert, 2, pem_key);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_dpi_ca_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,subject,issuer,not_before,not_after,serial_number,"
        "fingerprint_sha256,pem_certificate,is_active,created_at,updated_at "
        "FROM dpi_ca WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_dpi_ca_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", NULL);
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE dpi_ca SET name=?, is_active=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND tenant_id=?");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, &tid, 2, name ? name : "", 1, &id, 1, &tid);
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 404, "Not found or DB error");
    return http_response_empty(res, 204);
}

static int handle_dpi_ca_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM dpi_ca WHERE id=? AND tenant_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id, 1, &tid); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- DPI profile endpoints (M4) ---------- */

static int handle_dpi_profiles_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,app_proto,action,created_at,updated_at FROM dpi_app_profiles "
        "WHERE tenant_id=? ORDER BY app_proto");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_dpi_profiles_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", NULL);
    const char *app_proto = json_get_string(req->json, "app_proto", NULL);
    const char *action = json_get_string(req->json, "action", "allow");
    if (!name || !*name) return http_response_text(res, 400, "Missing name");
    if (!app_proto || !*app_proto) return http_response_text(res, 400, "Missing app_proto");
    if (!nft_name_is_valid(app_proto))
        return http_response_text(res, 400, "Invalid app_proto (use A-Za-z0-9_.-, max 63)");
    const char *actions[] = {"allow","drop","reject",NULL};
    int ok = 0;
    for (int i = 0; actions[i]; i++) {
        if (strcmp(action, actions[i]) == 0) { ok = 1; break; }
    }
    if (!ok) return http_response_text(res, 400, "Invalid action (use allow|drop|reject)");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO dpi_app_profiles (tenant_id,name,app_proto,action) VALUES (?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, &tid, 2, name, 2, app_proto, 2, action);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Profile already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_dpi_profiles_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,app_proto,action,created_at,updated_at FROM dpi_app_profiles "
        "WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_dpi_profiles_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *action = json_get_string(req->json, "action", NULL);
    if (!action) return http_response_text(res, 400, "Missing action");
    const char *actions[] = {"allow","drop","reject",NULL};
    int ok = 0;
    for (int i = 0; actions[i]; i++) {
        if (strcmp(action, actions[i]) == 0) { ok = 1; break; }
    }
    if (!ok) return http_response_text(res, 400, "Invalid action (use allow|drop|reject)");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE dpi_app_profiles SET action=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND tenant_id=?");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, action, 1, &id, 1, &tid);
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 404, "Not found or DB error");
    return http_response_empty(res, 204);
}

static int handle_dpi_profiles_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM dpi_app_profiles WHERE id=? AND tenant_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id, 1, &tid); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- DPI signature endpoints (M4) ---------- */

static int handle_dpi_signatures_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,app_proto,action,signature_type,severity,created_at,updated_at "
        "FROM dpi_signatures WHERE tenant_id=? ORDER BY name");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_dpi_signatures_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", NULL);
    const char *sig_type = json_get_string(req->json, "signature_type", NULL);
    const char *sig_value = json_get_string(req->json, "signature_value", NULL);
    const char *severity = json_get_string(req->json, "severity", "medium");
    if (!name || !*name) return http_response_text(res, 400, "Missing name");
    if (!sig_type || !*sig_type) return http_response_text(res, 400, "Missing signature_type");
    if (!sig_value || !*sig_value) return http_response_text(res, 400, "Missing signature_value");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO dpi_signatures (tenant_id,name,signature_type,signature_value,severity) "
        "VALUES (?,?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    int rc = db_stmt_exec(stmt, 1, &tid, 2, name, 2, sig_type, 2, sig_value, 2, severity);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Signature already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_dpi_signatures_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,signature_type,signature_value,severity,created_at,updated_at "
        "FROM dpi_signatures WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_dpi_signatures_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM dpi_signatures WHERE id=? AND tenant_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id, 1, &tid); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

/* ---------- DPI events endpoints (M4) ---------- */

static int handle_dpi_events_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,app_proto,src_ip,dst_ip,src_port,dst_port,ip_proto,action,"
        "event_type,created_at FROM dpi_events WHERE tenant_id=? ORDER BY created_at DESC");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_dpi_events_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,app_proto,src_ip,dst_ip,src_port,dst_port,ip_proto,action,"
        "event_type,created_at FROM dpi_events WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

/* ---------- DPI status endpoint (M4) ---------- */

static int handle_dpi_status(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT COUNT(*) FROM dpi_app_profiles WHERE tenant_id=? AND enabled=1");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    json_value_t *obj = json_object();
    json_object_set(obj, "active_profiles", json_number(json_get_number(result, "COUNT(*)", 0)));
    json_free(result);
    return http_response_json(res, 200, obj);
}

/* ---------- module contract ---------- */

int firewall_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/firewall/tables", handle_tables_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/tables", handle_tables_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/tables/{id}", handle_tables_get, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/firewall/tables/{id}", handle_tables_delete, pool);

    http_server_add_route(srv, "GET", "/api/v1/firewall/tables/{table_id}/chains", handle_chains_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/tables/{table_id}/chains", handle_chains_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/chains/{id}", handle_chains_get, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/firewall/chains/{id}", handle_chains_delete, pool);

    http_server_add_route(srv, "GET", "/api/v1/firewall/chains/{chain_id}/rules", handle_rules_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/chains/{chain_id}/rules", handle_rules_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/rules/{id}/render", handle_rules_render, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/rules/{id}", handle_rules_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/firewall/rules/{id}", handle_rules_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/firewall/rules/{id}", handle_rules_delete, pool);

    http_server_add_route(srv, "POST", "/api/v1/firewall/apply", handle_apply, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/apply-history", handle_apply_history, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/rollback", handle_rollback, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/backup", handle_backup, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/restore", handle_restore, pool);

    http_server_add_route(srv, "GET", "/api/v1/dpi/app-profiles", handle_dpi_app_profiles_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/dpi/app-profiles", handle_dpi_app_profiles_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/app-profiles/{id}", handle_dpi_app_profiles_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/dpi/app-profiles/{id}", handle_dpi_app_profiles_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/dpi/app-profiles/{id}", handle_dpi_app_profiles_delete, pool);

    /* DPI application detection and app-profile policy (Milestone 3). */
    http_server_add_route(srv, "GET", "/api/v1/dpi/apps", handle_dpi_apps_list, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/apps/{id}/flows", handle_dpi_app_flows, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/app-profiles", handle_dpi_app_profiles_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/dpi/app-profiles", handle_dpi_app_profiles_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/app-profiles/{id}", handle_dpi_app_profiles_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/dpi/app-profiles/{id}", handle_dpi_app_profiles_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/dpi/app-profiles/{id}", handle_dpi_app_profiles_delete, pool);

    /* DPI profile endpoints (M4). */
    http_server_add_route(srv, "GET", "/api/v1/dpi/profiles", handle_dpi_profiles_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/dpi/profiles", handle_dpi_profiles_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/profiles/{id}", handle_dpi_profiles_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/dpi/profiles/{id}", handle_dpi_profiles_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/dpi/profiles/{id}", handle_dpi_profiles_delete, pool);

    /* DPI CA endpoints (M4). */
    http_server_add_route(srv, "GET", "/api/v1/dpi/ca", handle_dpi_ca_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/dpi/ca", handle_dpi_ca_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/ca/{id}", handle_dpi_ca_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/dpi/ca/{id}", handle_dpi_ca_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/dpi/ca/{id}", handle_dpi_ca_delete, pool);

    /* DPI signature endpoints (M4). */
    http_server_add_route(srv, "GET", "/api/v1/dpi/signatures", handle_dpi_signatures_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/dpi/signatures", handle_dpi_signatures_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/signatures/{id}", handle_dpi_signatures_get, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/dpi/signatures/{id}", handle_dpi_signatures_delete, pool);

    /* DPI events endpoint (M4). */
    http_server_add_route(srv, "GET", "/api/v1/dpi/events", handle_dpi_events_list, pool);
    http_server_add_route(srv, "GET", "/api/v1/dpi/events/{id}", handle_dpi_events_get, pool);

    /* DPI status endpoint (M4). */
    http_server_add_route(srv, "GET", "/api/v1/dpi/status", handle_dpi_status, pool);

    firewall_register_set_routes(srv, pool);
    firewall_register_transfer_routes(srv, pool);
    return 0;
}

int firewall_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void firewall_shutdown(void) {
    dpi_bridge_stop();
}
