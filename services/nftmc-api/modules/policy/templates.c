/* SPDX-License-Identifier: MIT */
#include "policy_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int id;
    int current_version;
    char kind[32];
} template_info_t;

static int template_load(db_pool_t *pool, int tenant_id, int id, template_info_t *out) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,kind,current_version FROM policy_templates WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) { json_free(row); return -1; }
    out->id = atoi(json_get_string(row, "id", "0"));
    out->current_version = atoi(json_get_string(row, "current_version", "0"));
    snprintf(out->kind, sizeof(out->kind), "%s", json_get_string(row, "kind", ""));
    json_free(row);
    return 0;
}

static int handle_templates_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,kind,description,current_version,created_at,updated_at "
        "FROM policy_templates WHERE tenant_id=? ORDER BY name");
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

static int handle_templates_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", "");
    const char *kind = json_get_string(req->json, "kind", "firewall_baseline");
    const char *desc = json_get_string(req->json, "description", "");
    json_value_t *payload = json_object_get(req->json, "payload");
    if (!policy_name_valid(name)) return http_response_text(res, 400, "Invalid template name");
    if (strlen(desc) > 255) return http_response_text(res, 400, "Description too long");
    char err[256];
    if (!payload || policy_template_validate(kind, payload, err, sizeof(err)) != 0)
        return http_response_text(res, 400, payload ? err : "payload required");

    char *payload_str = json_stringify(payload, 0);
    char checksum[65];
    if (!payload_str || policy_sha256_hex(payload_str, strlen(payload_str), checksum, sizeof(checksum)) != 0) {
        free(payload_str);
        return http_response_text(res, 500, "Cannot checksum payload");
    }

    int tid = policy_tenant_id(req);
    int uid = policy_user_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { free(payload_str); return http_response_text(res, 500, "DB unavailable"); }
    int id = 0, ok = 0;
    if (db_begin(conn) == 0) {
        MYSQL_STMT *stmt = db_prepare(conn,
            "INSERT INTO policy_templates (tenant_id,name,kind,description,current_version,created_by) "
            "VALUES (?,?,?,?,1,?)");
        char *np = (char *)name, *kp = (char *)kind, *dp = (char *)desc;
        char *checksum_p = checksum;
        if (stmt && db_stmt_exec(stmt, 1, &tid, 2, np, 2, kp, 2, dp, 1, &uid) == 0) {
            id = (int)mysql_stmt_insert_id(stmt);
            MYSQL_STMT *ver = db_prepare(conn,
                "INSERT INTO policy_template_versions (template_id,version,payload,checksum,created_by) "
                "VALUES (?,1,?,?,?)");
            if (ver && db_stmt_exec(ver, 1, &id, 2, payload_str, 2, checksum_p, 1, &uid) == 0) ok = 1;
            if (ver) db_stmt_close(ver);
        }
        if (stmt) db_stmt_close(stmt);
        if (ok) db_commit(conn); else db_rollback(conn);
    }
    db_pool_release(pool, conn);
    free(payload_str);
    if (!ok) return http_response_text(res, 409, "Template name already exists or DB error");
    return policy_response_id(res, 201, id);
}

static int handle_templates_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id,t.name,t.kind,t.description,t.current_version,t.created_at,t.updated_at,"
        "v.payload,v.checksum FROM policy_templates t "
        "LEFT JOIN policy_template_versions v ON v.template_id=t.id AND v.version=t.current_version "
        "WHERE t.id=? AND t.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    if (!row || row->type == JSON_NULL) {
        json_free(row);
        return http_response_text(res, 404, "Not found");
    }
    const char *payload_str = json_get_string(row, "payload", "");
    json_value_t *payload = NULL;
    if (*payload_str) {
        char *perr = NULL;
        payload = json_parse(payload_str, strlen(payload_str), &perr);
        free(perr);
    }
    json_object_set(row, "payload", payload ? payload : json_null());
    return http_response_json(res, 200, row);
}

static int handle_templates_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn,
        "SELECT name,description FROM policy_templates WHERE id=? AND tenant_id=?");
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
        return http_response_text(res, 400, "Invalid template fields");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE policy_templates SET name=?,description=? WHERE id=? AND tenant_id=?");
    char *np = (char *)name, *dp = (char *)desc;
    int rc = stmt ? db_stmt_exec(stmt, 2, np, 2, dp, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Update failed (duplicate name?)");
    return http_response_text(res, 204, "");
}

static int handle_templates_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM policy_templates WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_template_versions_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    template_info_t info;
    if (template_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT version,checksum,created_at FROM policy_template_versions "
        "WHERE template_id=? ORDER BY version DESC");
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

static int handle_template_versions_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = policy_tenant_id(req);

    template_info_t info;
    if (template_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    json_value_t *payload = json_object_get(req->json, "payload");
    char err[256];
    if (!payload || policy_template_validate(info.kind, payload, err, sizeof(err)) != 0)
        return http_response_text(res, 400, payload ? err : "payload required");

    char *payload_str = json_stringify(payload, 0);
    char checksum[65];
    if (!payload_str || policy_sha256_hex(payload_str, strlen(payload_str), checksum, sizeof(checksum)) != 0) {
        free(payload_str);
        return http_response_text(res, 500, "Cannot checksum payload");
    }
    int uid = policy_user_id(req);
    int new_version = info.current_version + 1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { free(payload_str); return http_response_text(res, 500, "DB unavailable"); }
    int ok = 0;
    if (db_begin(conn) == 0) {
        MYSQL_STMT *ver = db_prepare(conn,
            "INSERT INTO policy_template_versions (template_id,version,payload,checksum,created_by) "
            "VALUES (?,?,?,?,?)");
        char *checksum_p = checksum;
        if (ver && db_stmt_exec(ver, 1, &id, 1, &new_version, 2, payload_str,
                                2, checksum_p, 1, &uid) == 0) {
            MYSQL_STMT *upd = db_prepare(conn,
                "UPDATE policy_templates SET current_version=? WHERE id=? AND tenant_id=?");
            if (upd && db_stmt_exec(upd, 1, &new_version, 1, &id, 1, &tid) == 0) ok = 1;
            if (upd) db_stmt_close(upd);
        }
        if (ver) db_stmt_close(ver);
        if (ok) db_commit(conn); else db_rollback(conn);
    }
    db_pool_release(pool, conn);
    free(payload_str);
    if (!ok) return http_response_text(res, 500, "Cannot create version");
    json_value_t *obj = json_object();
    json_object_set(obj, "version", json_number(new_version));
    json_object_set(obj, "checksum", json_string(checksum));
    return http_response_json(res, 201, obj);
}

int policy_register_template_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/policy-templates", handle_templates_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/policy-templates", handle_templates_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/policy-templates/{id}", handle_templates_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/policy-templates/{id}", handle_templates_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/policy-templates/{id}", handle_templates_delete, pool);
    http_server_add_route(srv, "GET", "/api/v1/policy-templates/{id}/versions", handle_template_versions_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/policy-templates/{id}/versions", handle_template_versions_create, pool);
    return 0;
}
