/* SPDX-License-Identifier: MIT */
#include "policy_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- helpers ---------- */

static int group_owned(db_pool_t *pool, int tenant_id, int group_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn, "SELECT id FROM server_groups WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &group_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    json_free(row);
    return rc == 0;
}

static int server_owned(db_pool_t *pool, int tenant_id, int server_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn, "SELECT id FROM servers WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &server_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    json_free(row);
    return rc == 0;
}

/* ---------- groups ---------- */

static int handle_groups_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT g.id,g.name,g.description,g.created_at,"
        "(SELECT COUNT(*) FROM server_group_members m WHERE m.group_id=g.id) AS server_count "
        "FROM server_groups g WHERE g.tenant_id=? ORDER BY g.name");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_groups_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", "");
    const char *desc = json_get_string(req->json, "description", "");
    if (!policy_name_valid(name)) return http_response_text(res, 400, "Invalid group name");
    if (strlen(desc) > 255) return http_response_text(res, 400, "Description too long");
    int tid = policy_tenant_id(req);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO server_groups (tenant_id,name,description) VALUES (?,?,?)");
    char *np = (char *)name, *dp = (char *)desc;
    int rc = stmt ? db_stmt_exec(stmt, 1, &tid, 2, np, 2, dp) : -1;
    long long id = (rc == 0) ? (long long)mysql_stmt_insert_id(stmt) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Group name already exists");
    return policy_response_id(res, 201, (int)id);
}

static int handle_groups_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT g.id,g.name,g.description,g.created_at,"
        "(SELECT COUNT(*) FROM server_group_members m WHERE m.group_id=g.id) AS server_count "
        "FROM server_groups g WHERE g.id=? AND g.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    if (!row || row->type == JSON_NULL) { json_free(row); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, row);
}

static int handle_groups_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = policy_tenant_id(req);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn,
        "SELECT name,description FROM server_groups WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int grc = get ? db_stmt_query_single(get, &row, 1, &id, 1, &tid) : -1;
    if (get) db_stmt_close(get);
    if (grc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    char name[64], desc[256];
    snprintf(name, sizeof(name), "%s",
             json_get_string(req->json, "name", json_get_string(row, "name", "")));
    snprintf(desc, sizeof(desc), "%s",
             json_get_string(req->json, "description", json_get_string(row, "description", "")));
    json_free(row);
    if (!policy_name_valid(name) || strlen(desc) > 255) {
        db_pool_release(pool, conn);
        return http_response_text(res, 400, "Invalid group fields");
    }

    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE server_groups SET name=?,description=? WHERE id=? AND tenant_id=?");
    char *np = (char *)name, *dp = (char *)desc;
    int rc = stmt ? db_stmt_exec(stmt, 2, np, 2, dp, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Update failed (duplicate name?)");
    return http_response_text(res, 204, "");
}

static int handle_groups_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM server_groups WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_group_servers_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    if (!group_owned(pool, tid, id)) return http_response_text(res, 404, "Not found");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT s.id,s.name,s.endpoint,s.status,s.role,s.enabled "
        "FROM server_group_members m JOIN servers s ON s.id=m.server_id "
        "WHERE m.group_id=? ORDER BY s.priority,s.id");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_group_servers_add(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int server_id = (int)json_get_number(req->json, "server_id", 0);
    int tid = policy_tenant_id(req);
    if (server_id <= 0) return http_response_text(res, 400, "server_id required");
    if (!group_owned(pool, tid, id)) return http_response_text(res, 404, "Group not found");
    if (!server_owned(pool, tid, server_id)) return http_response_text(res, 404, "Server not found");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT IGNORE INTO server_group_members (group_id,server_id) VALUES (?,?)");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &server_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB insert failed");
    return http_response_text(res, 204, "");
}

static int handle_group_servers_remove(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id, server_id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid group ID");
    if (policy_parse_id(req->route_params[1], &server_id) != 0) return http_response_text(res, 400, "Invalid server ID");
    int tid = policy_tenant_id(req);
    if (!group_owned(pool, tid, id)) return http_response_text(res, 404, "Group not found");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM server_group_members WHERE group_id=? AND server_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &server_id) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB delete failed");
    if (affected == 0) return http_response_text(res, 404, "Membership not found");
    return http_response_text(res, 204, "");
}

/* ---------- tags ---------- */

static int handle_tags_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,color,created_at FROM tags WHERE tenant_id=? ORDER BY name");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_tags_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", "");
    const char *color = json_get_string(req->json, "color", "");
    if (!policy_name_valid(name)) return http_response_text(res, 400, "Invalid tag name");
    if (strlen(color) > 16) return http_response_text(res, 400, "Color too long");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO tags (tenant_id,name,color) VALUES (?,?,?)");
    char *np = (char *)name, *cp = (char *)color;
    int rc = stmt ? db_stmt_exec(stmt, 1, &tid, 2, np, 2, cp) : -1;
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Tag name already exists");
    return policy_response_id(res, 201, (int)id);
}

static int handle_tags_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn, "SELECT name,color FROM tags WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int grc = get ? db_stmt_query_single(get, &row, 1, &id, 1, &tid) : -1;
    if (get) db_stmt_close(get);
    if (grc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    char name[64], color[17];
    snprintf(name, sizeof(name), "%s",
             json_get_string(req->json, "name", json_get_string(row, "name", "")));
    snprintf(color, sizeof(color), "%s",
             json_get_string(req->json, "color", json_get_string(row, "color", "")));
    json_free(row);
    if (!policy_name_valid(name) || strlen(color) > 16) {
        db_pool_release(pool, conn);
        return http_response_text(res, 400, "Invalid tag fields");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE tags SET name=?,color=? WHERE id=? AND tenant_id=?");
    char *np = (char *)name, *cp = (char *)color;
    int rc = stmt ? db_stmt_exec(stmt, 2, np, 2, cp, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Update failed (duplicate name?)");
    return http_response_text(res, 204, "");
}

static int handle_tags_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM tags WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_server_tags_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    if (!server_owned(pool, tid, id)) return http_response_text(res, 404, "Server not found");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id,t.name,t.color FROM server_tags st JOIN tags t ON t.id=st.tag_id "
        "WHERE st.server_id=? ORDER BY t.name");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_server_tags_put(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = policy_tenant_id(req);
    if (!server_owned(pool, tid, id)) return http_response_text(res, 404, "Server not found");
    json_value_t *ids = json_object_get(req->json, "tag_ids");
    if (!ids || ids->type != JSON_ARRAY) return http_response_text(res, 400, "tag_ids array required");
    if (ids->data.array.count > 64) return http_response_text(res, 400, "Too many tags");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) { db_pool_release(pool, conn); return http_response_text(res, 500, "Transaction failed"); }
    int ok = 1;
    MYSQL_STMT *del = db_prepare(conn, "DELETE FROM server_tags WHERE server_id=?");
    if (!del || db_stmt_exec(del, 1, &id) != 0) ok = 0;
    if (del) db_stmt_close(del);
    for (size_t i = 0; ok && i < ids->data.array.count; i++) {
        json_value_t *v = ids->data.array.items[i];
        if (!v || v->type != JSON_NUMBER) { ok = 0; break; }
        int tag_id = (int)v->data.number;
        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO server_tags (server_id,tag_id) SELECT ?,id FROM tags WHERE id=? AND tenant_id=?");
        if (!ins || db_stmt_exec(ins, 1, &id, 1, &tag_id, 1, &tid) != 0 ||
            mysql_stmt_affected_rows(ins) != 1) ok = 0;
        if (ins) db_stmt_close(ins);
    }
    if (ok) db_commit(conn); else db_rollback(conn);
    db_pool_release(pool, conn);
    if (!ok) return http_response_text(res, 400, "Invalid tag ids");
    return http_response_text(res, 204, "");
}

int policy_register_group_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/groups", handle_groups_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/groups", handle_groups_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/groups/{id}", handle_groups_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/groups/{id}", handle_groups_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/groups/{id}", handle_groups_delete, pool);
    http_server_add_route(srv, "GET", "/api/v1/groups/{id}/servers", handle_group_servers_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/groups/{id}/servers", handle_group_servers_add, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/groups/{id}/servers/{serverId}", handle_group_servers_remove, pool);

    http_server_add_route(srv, "GET", "/api/v1/tags", handle_tags_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/tags", handle_tags_create, pool);
    http_server_add_route(srv, "PUT", "/api/v1/tags/{id}", handle_tags_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/tags/{id}", handle_tags_delete, pool);
    http_server_add_route(srv, "GET", "/api/v1/cluster/servers/{id}/tags", handle_server_tags_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/cluster/servers/{id}/tags", handle_server_tags_put, pool);
    return 0;
}
