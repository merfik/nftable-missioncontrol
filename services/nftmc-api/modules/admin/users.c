/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "admin.h"
#include "approval.h"
#include "nftmc_json.h"
#include "nftmc_password.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MIN_PASSWORD_LEN 8

int admin_username_is_valid(const char *username) {
    if (!username) return 0;
    size_t n = strlen(username);
    if (n == 0 || n > 64) return 0;
    for (const unsigned char *p = (const unsigned char *)username; *p; p++) {
        if (!isalnum(*p) && *p != '_' && *p != '.' && *p != '-') return 0;
    }
    return 1;
}

int admin_role_is_valid(const char *role) {
    return role && (strcmp(role, "admin") == 0 ||
                    strcmp(role, "operator") == 0 ||
                    strcmp(role, "viewer") == 0);
}

static int parse_id(const char *s, int *out) {
    if (!s || !*s) return -1;
    long long v = 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return -1;
        int d = *p - '0';
        /* Guard before multiplying: signed overflow is UB on any platform. */
        if (v > (2147483647LL - d) / 10) return -1;
        v = v * 10 + d;
    }
    if (v == 0) return -1;
    *out = (int)v;
    return 0;
}

static int session_user_id(http_request_t *req) {
    return req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;
}

static int session_tenant_id(http_request_t *req) {
    return req->session ? atoi(json_get_string(req->session, "tenant_id", "1")) : 1;
}

/* Number of admins other than exclude_id within the same tenant (guards
 * against locking yourself out; must not count other tenants' admins). */
static int other_admin_count(db_pool_t *pool, int exclude_id, int tenant_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT COUNT(*) AS n FROM users WHERE role='admin' AND id<>? AND tenant_id=?");
    json_value_t *result = NULL;
    int n = -1;
    if (stmt && db_stmt_query_single(stmt, &result, 1, &exclude_id, 1, &tenant_id) == 0) {
        n = atoi(json_get_string(result, "n", "0"));
    }
    if (stmt) db_stmt_close(stmt);
    json_free(result);
    db_pool_release(pool, conn);
    return n;
}

static int handle_users_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tenant_id = session_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,username,role,created_at FROM users WHERE tenant_id=? ORDER BY id");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(result, &opts) != 0) {
        json_free(result);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, result);
}

static int handle_users_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *username = json_get_string(req->json, "username", "");
    const char *password = json_get_string(req->json, "password", "");
    const char *role = json_get_string(req->json, "role", "viewer");
    if (!admin_username_is_valid(username))
        return http_response_text(res, 400, "Invalid username (A-Za-z0-9_.-, max 64)");
    if (strlen(password) < MIN_PASSWORD_LEN)
        return http_response_text(res, 400, "Password must be at least 8 characters");
    if (!admin_role_is_valid(role))
        return http_response_text(res, 400, "Invalid role (admin/operator/viewer)");

    char hash[256];
    if (nftmc_password_hash(password, hash, sizeof(hash)) != 0)
        return http_response_text(res, 500, "Password hashing failed");

    int tenant_id = session_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO users (tenant_id,username,password_hash,role) VALUES (?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    char *hash_val = hash;
    int rc = db_stmt_exec(stmt, 1, &tenant_id, 2, username, 2, hash_val, 2, role);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "User already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_users_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tenant_id = session_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,username,role,created_at FROM users WHERE id=? AND tenant_id=?");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 1, &id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !result) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result->type == JSON_NULL) { json_free(result); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, result);
}

static int handle_users_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *role = json_get_string(req->json, "role", NULL);
    const char *password = json_get_string(req->json, "password", NULL);
    if (!role && !password) return http_response_text(res, 400, "role or password required");
    if (role && !admin_role_is_valid(role)) return http_response_text(res, 400, "Invalid role");
    /* Validate the password before creating any approval: approval payloads are
       readable by approvers, so never store or expose a fast password digest. */
    if (password && strlen(password) < MIN_PASSWORD_LEN)
        return http_response_text(res, 400, "Password must be at least 8 characters");

    char approval_payload[128];
    if (password)
        snprintf(approval_payload, sizeof(approval_payload),
                 "{\"role\":\"%s\",\"password_set\":true}", role ? role : "");
    else
        snprintf(approval_payload, sizeof(approval_payload),
                 "{\"role\":\"%s\"}", role ? role : "");
    if (approval_require(req, res, pool, "users.update", "user",
                         req->route_params[0], 0, approval_payload) != 0) return 0;

    int tenant_id = session_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");

    /* Current role of the target user. */
    MYSQL_STMT *get = db_prepare(conn, "SELECT role FROM users WHERE id=? AND tenant_id=?");
    json_value_t *current = NULL;
    int rc = get ? db_stmt_query_single(get, &current, 1, &id, 1, &tenant_id) : -1;
    if (get) db_stmt_close(get);
    if (rc != 0 || !current || current->type != JSON_OBJECT) {
        json_free(current);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    const char *current_role = json_get_string(current, "role", "");
    int was_admin = strcmp(current_role, "admin") == 0;
    json_free(current);

    if (was_admin && role && strcmp(role, "admin") != 0 && other_admin_count(pool, id, tenant_id) <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Cannot demote the last admin");
    }

    char hash[256];
    if (password) {
        if (strlen(password) < MIN_PASSWORD_LEN) {
            db_pool_release(pool, conn);
            return http_response_text(res, 400, "Password must be at least 8 characters");
        }
        if (nftmc_password_hash(password, hash, sizeof(hash)) != 0) {
            db_pool_release(pool, conn);
            return http_response_text(res, 500, "Password hashing failed");
        }
    }

    MYSQL_STMT *stmt = NULL;
    char *hash_val = hash;
    if (role && password) {
        stmt = db_prepare(conn, "UPDATE users SET role=?, password_hash=? WHERE id=? AND tenant_id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, role, 2, hash_val, 1, &id, 1, &tenant_id);
    } else if (role) {
        stmt = db_prepare(conn, "UPDATE users SET role=? WHERE id=? AND tenant_id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, role, 1, &id, 1, &tenant_id);
    } else {
        stmt = db_prepare(conn, "UPDATE users SET password_hash=? WHERE id=? AND tenant_id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, hash_val, 1, &id, 1, &tenant_id);
    }
    db_stmt_close(stmt);

    /* Force re-login after a credential or role change. */
    if (rc == 0) {
        MYSQL_STMT *del = db_prepare(conn, "DELETE FROM sessions WHERE user_id=?");
        if (del) { db_stmt_exec(del, 1, &id); db_stmt_close(del); }
    }
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB update failed");
    return http_response_empty(res, 204);
}

static int handle_users_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (id == session_user_id(req)) return http_response_text(res, 409, "Cannot delete your own account");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    int tenant_id = session_tenant_id(req);

    MYSQL_STMT *get = db_prepare(conn, "SELECT role FROM users WHERE id=? AND tenant_id=?");
    json_value_t *current = NULL;
    int rc = get ? db_stmt_query_single(get, &current, 1, &id, 1, &tenant_id) : -1;
    if (get) db_stmt_close(get);
    if (rc != 0 || !current || current->type != JSON_OBJECT) {
        json_free(current);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    int is_admin = strcmp(json_get_string(current, "role", ""), "admin") == 0;
    json_free(current);

    if (is_admin && other_admin_count(pool, id, tenant_id) <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Cannot delete the last admin");
    }

    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM users WHERE id=? AND tenant_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &id, 1, &tenant_id); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

static int handle_user_bindings_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int user_id;
    if (parse_id(req->route_params[0], &user_id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tenant_id = session_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT rb.id,rb.role,rb.scope_type,rb.scope_id,"
        "CASE rb.scope_type WHEN 'group' THEN g.name WHEN 'server' THEN s.name ELSE 'all' END AS scope_name "
        "FROM role_bindings rb "
        "LEFT JOIN server_groups g ON rb.scope_type='group' AND g.id=rb.scope_id "
        "LEFT JOIN servers s ON rb.scope_type='server' AND s.id=rb.scope_id "
        "WHERE rb.user_id=? AND rb.tenant_id=? ORDER BY rb.scope_type,rb.scope_id");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &user_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_user_bindings_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id;
    if (parse_id(req->route_params[0], &user_id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *role = json_get_string(req->json, "role", "");
    const char *scope_type = json_get_string(req->json, "scope_type", "global");
    int scope_id = (int)json_get_number(req->json, "scope_id", 0);
    int tenant_id = session_tenant_id(req);
    if (!admin_role_is_valid(role)) return http_response_text(res, 400, "Invalid role");
    if (strcmp(scope_type, "global") == 0) {
        scope_id = 0;
    } else if (strcmp(scope_type, "group") == 0 || strcmp(scope_type, "server") == 0) {
        if (scope_id <= 0) return http_response_text(res, 400, "scope_id required");
        const char *table = strcmp(scope_type, "group") == 0 ? "server_groups" : "servers";
        MYSQL *check = db_pool_acquire(pool);
        if (!check) return http_response_text(res, 500, "DB unavailable");
        char sql[128];
        snprintf(sql, sizeof(sql), "SELECT id FROM %s WHERE id=? AND tenant_id=?", table);
        MYSQL_STMT *cstmt = db_prepare(check, sql);
        json_value_t *row = NULL;
        int crc = cstmt ? db_stmt_query_single(cstmt, &row, 1, &scope_id, 1, &tenant_id) : -1;
        if (cstmt) db_stmt_close(cstmt);
        db_pool_release(pool, check);
        json_free(row);
        if (crc != 0) return http_response_text(res, 404, "Scope not found");
    } else {
        return http_response_text(res, 400, "Invalid scope_type");
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    /* The target user must exist in the caller's tenant. */
    MYSQL_STMT *ucheck = db_prepare(conn, "SELECT id FROM users WHERE id=? AND tenant_id=?");
    json_value_t *urow = NULL;
    int ucr = ucheck ? db_stmt_query_single(ucheck, &urow, 1, &user_id, 1, &tenant_id) : -1;
    if (ucheck) db_stmt_close(ucheck);
    int user_ok = (ucr == 0 && urow && urow->type == JSON_OBJECT);
    json_free(urow);
    if (!user_ok) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "User not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO role_bindings (tenant_id,user_id,role,scope_type,scope_id) VALUES (?,?,?,?,?)");
    char *rp = (char *)role, *stp = (char *)scope_type;
    int rc = stmt ? db_stmt_exec(stmt, 1, &tenant_id, 1, &user_id, 2, rp,
                                 2, stp, 1, &scope_id) : -1;
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Binding already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_user_bindings_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id, binding_id;
    if (parse_id(req->route_params[0], &user_id) != 0 ||
        parse_id(req->route_params[1], &binding_id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tenant_id = session_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM role_bindings WHERE id=? AND user_id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &binding_id, 1, &user_id, 1, &tenant_id) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

int users_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/users", handle_users_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/users", handle_users_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/users/{id}", handle_users_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/users/{id}", handle_users_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/users/{id}", handle_users_delete, pool);
    http_server_add_route(srv, "GET", "/api/v1/users/{id}/bindings", handle_user_bindings_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/users/{id}/bindings", handle_user_bindings_create, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/users/{id}/bindings/{bindingId}", handle_user_bindings_delete, pool);
    return 0;
}

int users_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void users_shutdown(void) {
}
