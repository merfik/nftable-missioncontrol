/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "cluster.h"
#include "approval.h"
#include "nftmc_json.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static long long now_ms_local(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int get_tenant_id(http_request_t *req) {
    if (req && req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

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

static const char *session_str(http_request_t *req, const char *key, const char *def) {
    if (!req || !req->session) return def;
    return json_get_string(req->session, key, def);
}

static int handle_servers_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,endpoint,cert_fingerprint,status,role,priority,"
        "enabled,tls_verify,last_error,latency_ms,last_seen,created_at,updated_at "
        "FROM servers WHERE tenant_id=? ORDER BY priority,id");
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

static int handle_servers_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", "");
    const char *endpoint = json_get_string(req->json, "endpoint", "");
    const char *fingerprint = json_get_string(req->json, "cert_fingerprint", "");
    const char *role = json_get_string(req->json, "role", "secondary");
    int priority = (int)json_get_number(req->json, "priority", 100);
    int enabled = json_get_bool(req->json, "enabled", 1);
    int tls_verify = json_get_bool(req->json, "tls_verify", 1);
    int tid = get_tenant_id(req);

    char err[160];
    if (cluster_validate_fields(name, endpoint, fingerprint, role, priority, err, sizeof(err)) != 0) {
        return http_response_text(res, 400, err);
    }
    if (!tls_verify && !fingerprint[0]) {
        return http_response_text(res, 400, "tls_verify=false requires a cert_fingerprint pin");
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *count_stmt = db_prepare(conn, "SELECT COUNT(*) AS n FROM servers WHERE tenant_id=?");
    json_value_t *count_row = NULL;
    int count = 0;
    if (count_stmt && db_stmt_query_single(count_stmt, &count_row, 1, &tid) == 0) {
        count = atoi(json_get_string(count_row, "n", "0"));
    }
    json_free(count_row);
    db_stmt_close(count_stmt);
    if (count >= cluster_max_servers()) {
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Server limit reached");
    }

    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO servers (tenant_id,name,endpoint,cert_fingerprint,role,priority,enabled,tls_verify) "
        "VALUES (?,?,?,?,?,?,?,?)");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    char *name_p = (char *)name, *endpoint_p = (char *)endpoint;
    char *fp_p = (char *)fingerprint, *role_p = (char *)role;
    int rc = db_stmt_exec(stmt, 1, &tid, 2, name_p, 2, endpoint_p,
                          2, fp_p, 2, role_p, 1, &priority,
                          1, &enabled, 1, &tls_verify);
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    db_stmt_close(stmt);

    if (rc == 0 && strcmp(role, "primary") == 0) {
        MYSQL_STMT *demote = db_prepare(conn,
            "UPDATE servers SET role='secondary' WHERE tenant_id=? AND id<>?");
        if (demote) {
            int new_id = (int)id;
            db_stmt_exec(demote, 1, &tid, 1, &new_id);
            db_stmt_close(demote);
        }
    }
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Server name already exists or DB error");

    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_servers_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,endpoint,cert_fingerprint,status,role,priority,"
        "enabled,tls_verify,last_error,latency_ms,last_seen,created_at,updated_at "
        "FROM servers WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    if (!row || row->type == JSON_NULL) { json_free(row); return http_response_text(res, 404, "Not found"); }
    return http_response_json(res, 200, row);
}

static int handle_servers_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = get_tenant_id(req);

    cluster_server_t current;
    if (cluster_get_server(pool, tid, id, &current) != 0) {
        /* Disabled servers cannot be fetched by cluster_get_server. */
        MYSQL *conn = db_pool_acquire(pool);
        if (!conn) return http_response_text(res, 500, "DB unavailable");
        MYSQL_STMT *stmt = db_prepare(conn,
            "SELECT name,endpoint,cert_fingerprint,role,priority,tls_verify,enabled "
            "FROM servers WHERE id=? AND tenant_id=?");
        json_value_t *row = NULL;
        int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tid) : -1;
        if (stmt) db_stmt_close(stmt);
        db_pool_release(pool, conn);
        if (rc != 0 || !row || row->type != JSON_OBJECT) {
            json_free(row);
            return http_response_text(res, 404, "Not found");
        }
        current.id = id;
        current.tenant_id = tid;
        snprintf(current.name, sizeof(current.name), "%s", json_get_string(row, "name", ""));
        snprintf(current.endpoint, sizeof(current.endpoint), "%s", json_get_string(row, "endpoint", ""));
        snprintf(current.cert_fingerprint, sizeof(current.cert_fingerprint), "%s",
                 json_get_string(row, "cert_fingerprint", ""));
        snprintf(current.role, sizeof(current.role), "%s", json_get_string(row, "role", "secondary"));
        current.priority = (int)json_get_number(row, "priority", 100);
        current.tls_verify = atoi(json_get_string(row, "tls_verify", "1")) != 0;
        current.enabled = atoi(json_get_string(row, "enabled", "1")) != 0;
        json_free(row);
    }

    const char *name = json_get_string(req->json, "name", current.name);
    const char *endpoint = json_get_string(req->json, "endpoint", current.endpoint);
    const char *fingerprint = json_get_string(req->json, "cert_fingerprint", current.cert_fingerprint);
    const char *role = json_get_string(req->json, "role",
                                       current.role[0] ? current.role : "secondary");
    int priority = (int)json_get_number(req->json, "priority",
                                        current.priority ? current.priority : 100);
    int enabled = json_get_bool(req->json, "enabled", current.enabled);
    int tls_verify = json_get_bool(req->json, "tls_verify", current.tls_verify);

    char err[160];
    if (cluster_validate_fields(name, endpoint, fingerprint, role, priority, err, sizeof(err)) != 0) {
        return http_response_text(res, 400, err);
    }
    if (!tls_verify && !fingerprint[0]) {
        return http_response_text(res, 400, "tls_verify=false requires a cert_fingerprint pin");
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE servers SET name=?,endpoint=?,cert_fingerprint=?,role=?,priority=?,"
        "enabled=?,tls_verify=? WHERE id=? AND tenant_id=?");
    if (!stmt) { db_pool_release(pool, conn); return http_response_text(res, 500, "DB prepare failed"); }
    char *name_p = (char *)name, *endpoint_p = (char *)endpoint;
    char *fp_p = (char *)fingerprint, *role_p = (char *)role;
    int rc = db_stmt_exec(stmt, 2, name_p, 2, endpoint_p, 2, fp_p, 2, role_p,
                          1, &priority, 1, &enabled, 1, &tls_verify, 1, &id, 1, &tid);
    db_stmt_close(stmt);
    if (rc == 0 && strcmp(role, "primary") == 0) {
        MYSQL_STMT *demote = db_prepare(conn,
            "UPDATE servers SET role='secondary' WHERE tenant_id=? AND id<>?");
        if (demote) {
            db_stmt_exec(demote, 1, &tid, 1, &id);
            db_stmt_close(demote);
        }
    }
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Update failed (duplicate name?)");
    return http_response_text(res, 204, "");
}

static int handle_servers_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (approval_require(req, res, pool, "cluster.server.delete", "server",
                         req->route_params[0], id, "") != 0) return 0;
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM servers WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_servers_test(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    cluster_server_t s;
    if (cluster_get_server(pool, tid, id, &s) != 0) return http_response_text(res, 404, "Not found");

    int status = 0, latency = -1;
    char err[160] = "";
    int rc = cluster_probe(&s, &status, &latency, err, sizeof(err));

    MYSQL *conn = db_pool_acquire(pool);
    if (conn) {
        MYSQL_STMT *stmt = db_prepare(conn,
            "UPDATE servers SET status=?, last_seen=IF(?='online',NOW(),last_seen), "
            "last_error=?, latency_ms=? WHERE id=? AND tenant_id=?");
        if (stmt) {
            char status_s[16];
            snprintf(status_s, sizeof(status_s), "%s",
                     (rc == 0 && status == 200) ? "online" : (status > 0 ? "degraded" : "offline"));
            char *sp = status_s;
            char *ep = err;
            db_stmt_exec(stmt, 2, sp, 2, sp, 2, ep, 1, &latency, 1, &id, 1, &tid);
            db_stmt_close(stmt);
        }
        db_pool_release(pool, conn);
    }

    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(rc == 0));
    json_object_set(obj, "status", json_string((rc == 0 && status == 200) ? "online"
                                               : (status > 0 ? "degraded" : "offline")));
    json_object_set(obj, "http_status", json_number(status));
    json_object_set(obj, "latency_ms", json_number(latency));
    json_object_set(obj, "error", json_string(err));
    return http_response_json(res, 200, obj);
}

static int handle_servers_promote(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    if (approval_require(req, res, pool, "cluster.server.promote", "server",
                         req->route_params[0], id, "") != 0) return 0;
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *check = db_prepare(conn,
        "SELECT COUNT(*) AS n FROM servers WHERE id=? AND tenant_id=? AND enabled=1");
    json_value_t *row = NULL;
    int count = 0;
    if (check && db_stmt_query_single(check, &row, 1, &id, 1, &tid) == 0) {
        count = atoi(json_get_string(row, "n", "0"));
    }
    json_free(row);
    db_stmt_close(check);
    if (count != 1) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE servers SET role=IF(id=?,'primary','secondary') WHERE tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Promote failed");
    return http_response_text(res, 204, "");
}

static void header_value(const char *in, char *out, size_t cap) {
    size_t o = 0;
    if (!out || cap == 0) return;
    for (const char *p = in; p && *p && o + 1 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\r' || c == '\n' || c == 0) continue;
        out[o++] = (char)c;
    }
    out[o] = '\0';
}

static int handle_proxy(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    const char *suffix = req->route_params[1];
    if (!cluster_proxy_suffix_valid(suffix)) return http_response_text(res, 403, "Path not allowed");

    int tid = get_tenant_id(req);
    cluster_server_t s;
    if (cluster_get_server(pool, tid, id, &s) != 0) return http_response_text(res, 404, "Server not found");

    char target[2048];
    if (cluster_proxy_target(s.endpoint, suffix, req->query, target, sizeof(target)) != 0) {
        return http_response_text(res, 400, "Invalid proxy target");
    }

    char actor[80], server_name[80], ip[64], ctype[160];
    header_value(session_str(req, "username", "unknown"), actor, sizeof(actor));
    header_value(s.name, server_name, sizeof(server_name));
    header_value(http_get_header(req, "X-Real-IP"), ip, sizeof(ip));
    header_value(http_get_header(req, "Content-Type"), ctype, sizeof(ctype));

    char extra[512];
    snprintf(extra, sizeof(extra),
             "X-Nftmc-Actor: %s\r\nX-Nftmc-Server: %s\r\nX-Real-IP: %s\r\n"
             "%s%s%s",
             actor, server_name, ip[0] ? ip : "local",
             ctype[0] ? "Content-Type: " : "", ctype[0] ? ctype : "",
             ctype[0] ? "\r\n" : "");

    int begin = cluster_request_begin(s.id);
    if (begin != 0) {
        return http_response_text(res, 503,
            begin == -1 ? "Node circuit open" : "Node busy, retry later");
    }

    nftmc_http_opts_t opts;
    cluster_tls_opts(&s, &opts);
    nftmc_http_response_t node;
    char err[200];
    long long t0 = now_ms_local();
    int rc = nftmc_http_request(target, req->method, extra, req->body, req->body_len,
                                &opts, &node, err, sizeof(err));
    long long elapsed = now_ms_local() - t0;
    cluster_request_end(s.id, rc == 0);
    if (rc != 0 && elapsed >= cluster_timeout_ms()) cluster_note_timeout();
    if (rc != 0) {
        nftmc_http_response_free(&node);
        char msg[256];
        snprintf(msg, sizeof(msg), "Node unreachable: %s", err);
        return http_response_text(res, 502, msg);
    }

    int status = node.status;
    res->status = status;
    res->body = node.body ? strdup(node.body) : strdup("");
    res->body_len = node.body_len;
    if (!res->body) {
        nftmc_http_response_free(&node);
        return http_response_text(res, 500, "Out of memory");
    }
    if (node.content_type) {
        http_response_set_header(res, "Content-Type", node.content_type);
    } else {
        http_response_set_header(res, "Content-Type", "application/json");
    }
    nftmc_http_response_free(&node);
    return 0;
}

int cluster_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/cluster/servers", handle_servers_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/cluster/servers", handle_servers_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/cluster/servers/{id}", handle_servers_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/cluster/servers/{id}", handle_servers_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/cluster/servers/{id}", handle_servers_delete, pool);
    http_server_add_route(srv, "POST", "/api/v1/cluster/servers/{id}/test", handle_servers_test, pool);
    http_server_add_route(srv, "POST", "/api/v1/cluster/servers/{id}/promote", handle_servers_promote, pool);
    http_server_add_route(srv, "*", "/api/v1/cluster/servers/{id}/proxy/*", handle_proxy, pool);
    http_server_add_stream_route(srv, "GET", "/api/v1/cluster/servers/{id}/terminal",
                                 cluster_terminal_ws, pool);
    return 0;
}
