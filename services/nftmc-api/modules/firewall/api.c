/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "firewall.h"
#include "ast.h"
#include "transfer.h"
#include "approval.h"
#include "nftmc_json.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

/* Implemented in nft.c */
extern int nft_validate_ruleset(db_pool_t *pool, int tenant_id, char **script_out, char **errmsg);
extern int nft_backup_to_file(db_pool_t *, int, const char *);
extern int nft_restore_from_file(db_pool_t *, int, const char *);
extern int nft_apply_file(const char *);
extern int nft_render_rule_text(const char *expr, const char *expr_raw, const char *comment,
                                char *out, size_t cap);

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
    int rc = stmt ? db_stmt_query_single(stmt, &row, 2, &table_id, 1, &tenant_id) : -1;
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
    int rc = stmt ? db_stmt_query_single(stmt, &row, 2, &chain_id, 1, &tenant_id) : -1;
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
    int rc = stmt ? db_stmt_query_single(stmt, &row, 2, &rule_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    int ok = (rc == 0 && row && row->type == JSON_OBJECT);
    json_free(row);
    return ok;
}

/* Render-validate an AST expression before it is persisted. Uses the same
   4096-byte budget as the apply-time renderer (nft.c render_rules_cb). */
static int expr_render_rc(const char *expr_str) {
    char rendered[4096];
    if (!expr_str) return AST_ERR_INVALID;
    return ast_render_rule_json(expr_str, rendered, sizeof(rendered));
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

/* Backup/restore is confined to the application data directory. */
static int valid_data_path(const char *path) {
    if (!path || path[0] != '/') return 0;
    if (strncmp(path, "/var/lib/nftmc/", 15) != 0) return 0;
    if (strstr(path, "..") != NULL) return 0;
    return 1;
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
    int rc = db_stmt_exec(stmt, 1, &tid, 2, &family, 2, &name);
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
    int rc = stmt ? db_stmt_query(stmt, &result, 2, &table_id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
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
    int rc = db_stmt_exec(stmt, 1, &table_id, 2, &name, 2, &type,
                          2, &hook, 1, &priority, 2, &policy);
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
    int rc = stmt ? db_stmt_query_single(stmt, &result, 2, &id, 1, &tid) : -1;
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
    int rc = stmt ? db_stmt_query(stmt, &result, 2, &chain_id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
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
    int rc = db_stmt_exec(stmt, 1, &chain_id, 1, &index, 2, &expr_str, 2, &eraw, 1, &ev, 2, &comment);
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
        if (stmt && index >= 0) rc = db_stmt_exec(stmt, 1, &index, 2, &expr_val, 2, &eraw, 2, &comment, 1, &id);
        else if (stmt) rc = db_stmt_exec(stmt, 0, 2, &expr_val, 2, &eraw, 2, &comment, 1, &id);
    } else if (expr_str) {
        stmt = db_prepare(conn, "UPDATE nft_rules SET index_in_chain=COALESCE(?,index_in_chain),expr=?,expr_version=expr_version+1,comment=? WHERE id=?");
        if (stmt && index >= 0) rc = db_stmt_exec(stmt, 1, &index, 2, &expr_str, 2, &comment, 1, &id);
        else if (stmt) rc = db_stmt_exec(stmt, 0, 2, &expr_str, 2, &comment, 1, &id);
    } else if (index >= 0) {
        stmt = db_prepare(conn, "UPDATE nft_rules SET index_in_chain=?,comment=? WHERE id=?");
        if (stmt) rc = db_stmt_exec(stmt, 1, &index, 2, &comment, 1, &id);
    } else {
        stmt = db_prepare(conn, "UPDATE nft_rules SET comment=? WHERE id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, &comment, 1, &id);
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

/* ---------- apply / backup / restore ---------- */

static int handle_apply(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (approval_require(req, res, pool, "firewall.apply", "firewall", "0", 0,
                         req->body ? req->body : "{}") != 0) return 0;
    int tid = get_tenant_id(req);
    char *script = NULL;
    char *err = NULL;

    int vrc = nft_validate_ruleset(pool, tid, &script, &err);
    if (vrc != 0) {
        json_value_t *obj = json_object();
        json_object_set(obj, "success", json_bool(0));
        json_object_set(obj, "error", json_string(err ? err : "ruleset validation failed"));
        free(script);
        free(err);
        return http_response_json(res, 400, obj);
    }

    int dry = json_get_bool(req->json, "dry_run", 0);
    int ret = 0;
    const char *apply_err = NULL;
    if (!dry) {
        char tmp[] = "/tmp/nftmc_applyXXXXXX";
        int fd = mkstemp(tmp);
        if (fd < 0) { free(script); return http_response_text(res, 500, "mkstemp failed"); }
        size_t len = strlen(script);
        ssize_t w = write(fd, script, len);
        close(fd);
        if (w < 0 || (size_t)w != len) {
            unlink(tmp);
            free(script);
            return http_response_text(res, 500, "Failed to write temp file");
        }
        ret = nft_apply_file(tmp);
        unlink(tmp);
        if (ret != 0) apply_err = "nft apply failed";
    }
    free(script);

    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(ret == 0));
    if (ret != 0) json_object_set(obj, "error", json_string(apply_err));
    return http_response_json(res, ret == 0 ? 200 : 500, obj);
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
    http_server_add_route(srv, "POST", "/api/v1/firewall/backup", handle_backup, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/restore", handle_restore, pool);
    firewall_register_transfer_routes(srv, pool);
    return 0;
}

int firewall_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void firewall_shutdown(void) {
}
