/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "alerts.h"
#include "cluster.h"
#include "nftmc_json.h"
#include "nftmc_http_client.h"
#include <ctype.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tenant_id(http_request_t *req) {
    if (req && req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

static int parse_id(const char *s, int *out) {
    if (!s || !*s || !out) return -1;
    long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (*p - '0');
        if (v > 2147483647L) return -1;
    }
    if (v <= 0) return -1;
    *out = (int)v;
    return 0;
}

static int parse_u64(const char *s, long long *out) {
    if (!s || !*s || !out) return -1;
    long long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        int d = *p - '0';
        if (v > (LLONG_MAX - d) / 10) return -1; /* overflow guard */
        v = v * 10 + d;
    }
    if (v <= 0) return -1;
    *out = v;
    return 0;
}

static int name_valid(const char *name) {
    if (!name) return 0;
    size_t len = strlen(name);
    if (len == 0 || len > 63) return 0;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == ' ' || c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int severity_valid(const char *s) {
    return s && (strcmp(s, "info") == 0 || strcmp(s, "warning") == 0 ||
                 strcmp(s, "critical") == 0);
}

static int event_type_valid(const char *s) {
    if (!s) return 0;
    size_t len = strlen(s);
    if (len == 0 || len > 64) return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-' )) return 0;
    }
    return 1;
}

/* ---------- events ---------- */

static int handle_events_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = tenant_id(req);
    const char *state = http_get_query_param(req->query, "state");
    if (state && *state && strcmp(state, "open") != 0 && strcmp(state, "ack") != 0 &&
        strcmp(state, "resolved") != 0)
        return http_response_text(res, 400, "Invalid state");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    const char *base =
        "SELECT e.id,e.event_type,e.severity,e.server_id,s.name AS server_name,"
        "e.state,e.message,e.first_seen,e.last_seen,e.resolved_at,e.notified_at,"
        "e.notify_error FROM alert_events e LEFT JOIN servers s ON s.id=e.server_id "
        "WHERE e.tenant_id=?";
    char sql[1024];
    MYSQL_STMT *stmt;
    json_value_t *rows = NULL;
    int rc;
    if (state && *state) {
        snprintf(sql, sizeof(sql), "%s AND e.state=? ORDER BY e.id DESC", base);
        stmt = db_prepare(conn, sql);
        char *sp = (char *)state;
        rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid, 2, sp) : -1;
    } else {
        snprintf(sql, sizeof(sql), "%s ORDER BY e.id DESC", base);
        stmt = db_prepare(conn, sql);
        rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
    }
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_events_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    long long id;
    if (parse_u64(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT e.id,e.event_type,e.severity,e.server_id,s.name AS server_name,"
        "e.state,e.message,e.details,e.first_seen,e.last_seen,e.resolved_at,"
        "e.notified_at,e.notify_error FROM alert_events e "
        "LEFT JOIN servers s ON s.id=e.server_id WHERE e.id=? AND e.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 3, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    if (!row || row->type == JSON_NULL) { json_free(row); return http_response_text(res, 404, "Not found"); }
    const char *details = json_get_string(row, "details", "");
    json_value_t *doc = NULL;
    if (*details) {
        char *perr = NULL;
        doc = json_parse(details, strlen(details), &perr);
        free(perr);
    }
    json_object_set(row, "details", doc ? doc : json_null());
    return http_response_json(res, 200, row);
}

static int event_state_update(http_request_t *req, http_response_t *res,
                              db_pool_t *pool, const char *new_state) {
    long long id;
    if (parse_u64(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = strcmp(new_state, "resolved") == 0
        ? db_prepare(conn,
            "UPDATE alert_events SET state='resolved',resolved_at=NOW() "
            "WHERE id=? AND tenant_id=? AND state<>'resolved'")
        : db_prepare(conn,
            "UPDATE alert_events SET state='ack' WHERE id=? AND tenant_id=? AND state='open'");
    int rc = stmt ? db_stmt_exec(stmt, 3, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Update failed");
    if (affected == 0) return http_response_text(res, 404, "Not found or already in that state");
    return http_response_text(res, 204, "");
}

static int handle_events_ack(http_request_t *req, http_response_t *res, void *ud) {
    return event_state_update(req, res, ud, "ack");
}

static int handle_events_resolve(http_request_t *req, http_response_t *res, void *ud) {
    return event_state_update(req, res, ud, "resolved");
}

static int handle_events_summary(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT severity,state,COUNT(*) AS n FROM alert_events "
        "WHERE tenant_id=? GROUP BY severity,state");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    return http_response_json(res, 200, rows);
}

/* ---------- channels ---------- */

static int handle_channels_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,name,kind,target,enabled,created_at FROM alert_channels "
        "WHERE tenant_id=? ORDER BY name");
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

static int validate_channel(const char *name, const char *kind, const char *target,
                            char *err, size_t errcap) {
    if (!name_valid(name)) { snprintf(err, errcap, "Invalid channel name"); return -1; }
    if (!kind || (strcmp(kind, "webhook") != 0 && strcmp(kind, "email") != 0 &&
                  strcmp(kind, "journal") != 0)) {
        snprintf(err, errcap, "Invalid channel kind");
        return -1;
    }
    if (strlen(target) > 511) { snprintf(err, errcap, "Target too long"); return -1; }
    if (strcmp(kind, "webhook") == 0) {
        /* https only, and a well-formed URL. Address resolution/publicness
           is enforced again at delivery time (SSRF protection). */
        if (strncmp(target, "https://", 8) != 0) {
            snprintf(err, errcap, "Webhook target must be an https:// URL");
            return -1;
        }
        char host[256], path[2048];
        int port = 0, tls = 0;
        char perr[160];
        if (nftmc_url_parse(target, host, sizeof(host), &port, &tls,
                            path, sizeof(path), perr, sizeof(perr)) != 0) {
            snprintf(err, errcap, "Invalid webhook URL");
            return -1;
        }
        /* Resolve and reject loopback/link-local targets at creation time so
           an unusable channel can never be stored. Delivery re-checks and
           pins the address (SSRF protection). */
        char pinned_ip[INET6_ADDRSTRLEN];
        if (nftmc_resolve_public_host(host, pinned_ip, sizeof(pinned_ip),
                                      err, errcap) != 0) {
            return -1;
        }
    }
    if (strcmp(kind, "email") == 0 && strchr(target, '@') == NULL) {
        snprintf(err, errcap, "Email target must contain @");
        return -1;
    }
    return 0;
}

static int handle_channels_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *name = json_get_string(req->json, "name", "");
    const char *kind = json_get_string(req->json, "kind", "journal");
    const char *target = json_get_string(req->json, "target", "");
    int enabled = json_get_bool(req->json, "enabled", 1) ? 1 : 0;
    char err[128];
    if (validate_channel(name, kind, target, err, sizeof(err)) != 0)
        return http_response_text(res, 400, err);
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO alert_channels (tenant_id,name,kind,target,enabled) VALUES (?,?,?,?,?)");
    char *np = (char *)name, *kp = (char *)kind, *tp = (char *)target;
    int rc = stmt ? db_stmt_exec(stmt, 1, &tid, 2, np, 2, kp, 2, tp, 1, &enabled) : -1;
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Channel name already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_channels_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn,
        "SELECT name,kind,target,enabled FROM alert_channels WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int grc = get ? db_stmt_query_single(get, &row, 1, &id, 1, &tid) : -1;
    if (get) db_stmt_close(get);
    if (grc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    char name[64], kind[16], target[512];
    int enabled;
    snprintf(name, sizeof(name), "%s", json_get_string(req->json, "name", json_get_string(row, "name", "")));
    snprintf(kind, sizeof(kind), "%s", json_get_string(req->json, "kind", json_get_string(row, "kind", "journal")));
    snprintf(target, sizeof(target), "%s", json_get_string(req->json, "target", json_get_string(row, "target", "")));
    enabled = json_get_bool(req->json, "enabled", atoi(json_get_string(row, "enabled", "1")) != 0) ? 1 : 0;
    json_free(row);
    char err[128];
    if (validate_channel(name, kind, target, err, sizeof(err)) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 400, err);
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE alert_channels SET name=?,kind=?,target=?,enabled=? WHERE id=? AND tenant_id=?");
    char *np = name, *kp = kind, *tp = target;
    int rc = stmt ? db_stmt_exec(stmt, 2, np, 2, kp, 2, tp, 1, &enabled, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Update failed (duplicate name?)");
    return http_response_text(res, 204, "");
}

static int handle_channels_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM alert_channels WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_channels_test(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    char err[200] = "";
    if (alerts_send_test(pool, tenant_id(req), id, err, sizeof(err)) != 0) {
        json_value_t *obj = json_object();
        json_object_set(obj, "success", json_bool(0));
        json_object_set(obj, "error", json_string(err));
        return http_response_json(res, 502, obj);
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(1));
    return http_response_json(res, 200, obj);
}

/* ---------- rules ---------- */

static int handle_rules_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.id,r.event_type,r.severity,r.channel_id,c.name AS channel_name,"
        "r.min_interval_seconds,r.enabled,r.created_at FROM alert_rules r "
        "LEFT JOIN alert_channels c ON c.id=r.channel_id "
        "WHERE r.tenant_id=? ORDER BY r.event_type");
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

static int rule_fields(http_request_t *req, db_pool_t *pool, int *tid,
                       char **event_type, char **severity, int *channel_id,
                       int *min_interval, int *enabled) {
    if (!req->json) return -1;
    *tid = tenant_id(req);
    const char *et = json_get_string(req->json, "event_type", "");
    const char *sv = json_get_string(req->json, "severity", "warning");
    *channel_id = (int)json_get_number(req->json, "channel_id", 0);
    *min_interval = (int)json_get_number(req->json, "min_interval_seconds", 300);
    *enabled = json_get_bool(req->json, "enabled", 1) ? 1 : 0;
    if (!event_type_valid(et)) return -2;
    if (!severity_valid(sv)) return -3;
    if (*min_interval < 0 || *min_interval > 86400) return -4;
    if (*channel_id > 0) {
        MYSQL *conn = db_pool_acquire(pool);
        if (!conn) return -5;
        MYSQL_STMT *stmt = db_prepare(conn,
            "SELECT id FROM alert_channels WHERE id=? AND tenant_id=?");
        json_value_t *row = NULL;
        int rc = stmt ? db_stmt_query_single(stmt, &row, 1, channel_id, 1, tid) : -1;
        if (stmt) db_stmt_close(stmt);
        db_pool_release(pool, conn);
        json_free(row);
        if (rc != 0) return -5;
    }
    *event_type = (char *)et;
    *severity = (char *)sv;
    return 0;
}

static const char *rule_error(int code) {
    switch (code) {
        case -2: return "Invalid event_type";
        case -3: return "Invalid severity";
        case -4: return "min_interval_seconds must be 0-86400";
        case -5: return "Channel not found";
        default: return "Invalid JSON";
    }
}

static int handle_rules_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int tid, channel_id, min_interval, enabled;
    char *event_type, *severity;
    int v = rule_fields(req, pool, &tid, &event_type, &severity, &channel_id,
                        &min_interval, &enabled);
    if (v != 0) return http_response_text(res, 400, rule_error(v));
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    int channel_null = channel_id <= 0 ? 1 : 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO alert_rules (tenant_id,event_type,severity,channel_id,"
        "min_interval_seconds,enabled) VALUES (?,?,?,?,?,?)");
    int rc = -1;
    if (stmt) {
        if (channel_null)
            rc = db_stmt_exec(stmt, 1, &tid, 2, event_type, 2, severity, 0,
                              1, &min_interval, 1, &enabled);
        else
            rc = db_stmt_exec(stmt, 1, &tid, 2, event_type, 2, severity, 1, &channel_id,
                              1, &min_interval, 1, &enabled);
    }
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB insert failed");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_rules_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid, channel_id, min_interval, enabled;
    char *event_type, *severity;
    int v = rule_fields(req, pool, &tid, &event_type, &severity, &channel_id,
                        &min_interval, &enabled);
    if (v != 0) return http_response_text(res, 400, rule_error(v));
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    int channel_null = channel_id <= 0 ? 1 : 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE alert_rules SET event_type=?,severity=?,channel_id=?,"
        "min_interval_seconds=?,enabled=? WHERE id=? AND tenant_id=?");
    int rc = -1;
    if (stmt) {
        if (channel_null)
            rc = db_stmt_exec(stmt, 2, event_type, 2, severity, 0,
                              1, &min_interval, 1, &enabled, 1, &id, 1, &tid);
        else
            rc = db_stmt_exec(stmt, 2, event_type, 2, severity, 1, &channel_id,
                              1, &min_interval, 1, &enabled, 1, &id, 1, &tid);
    }
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Update failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_rules_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM alert_rules WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

/* ---------- drift baseline ---------- */

static int handle_baseline_set(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = tenant_id(req);
    char sum[65];
    if (cluster_node_checksum(pool, tid, id, sum, sizeof(sum)) != 0)
        return http_response_text(res, 502, "Node unreachable");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE servers SET config_checksum=? WHERE id=? AND tenant_id=?");
    char *sp = sum;
    int rc = stmt ? db_stmt_exec(stmt, 2, sp, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Update failed");
    json_value_t *obj = json_object();
    json_object_set(obj, "config_checksum", json_string(sum));
    return http_response_json(res, 200, obj);
}

int alerts_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/alerts/events", handle_events_list, pool);
    http_server_add_route(srv, "GET", "/api/v1/alerts/events/{id}", handle_events_get, pool);
    http_server_add_route(srv, "POST", "/api/v1/alerts/events/{id}/ack", handle_events_ack, pool);
    http_server_add_route(srv, "POST", "/api/v1/alerts/events/{id}/resolve", handle_events_resolve, pool);
    http_server_add_route(srv, "GET", "/api/v1/alerts/summary", handle_events_summary, pool);
    http_server_add_route(srv, "POST", "/api/v1/alerts/servers/{id}/baseline", handle_baseline_set, pool);

    http_server_add_route(srv, "GET", "/api/v1/alert-channels", handle_channels_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/alert-channels", handle_channels_create, pool);
    http_server_add_route(srv, "PUT", "/api/v1/alert-channels/{id}", handle_channels_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/alert-channels/{id}", handle_channels_delete, pool);
    http_server_add_route(srv, "POST", "/api/v1/alert-channels/{id}/test", handle_channels_test, pool);

    http_server_add_route(srv, "GET", "/api/v1/alert-rules", handle_rules_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/alert-rules", handle_rules_create, pool);
    http_server_add_route(srv, "PUT", "/api/v1/alert-rules/{id}", handle_rules_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/alert-rules/{id}", handle_rules_delete, pool);
    return 0;
}
