/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "admin.h"
#include "audit.h"
#include "nftmc_json.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static int session_tenant_id(http_request_t *req) {
    if (req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

static int handle_audit_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = session_tenant_id(req);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    /* Tenant-scoped: admins must never read another tenant's audit rows. */
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT a.id, a.tenant_id, a.user_id, u.username, a.action, a.target_type, "
        "a.target_id, a.ip, a.diff, a.created_at "
        "FROM audit_log a LEFT JOIN users u ON u.id=a.user_id AND u.tenant_id=a.tenant_id "
        "WHERE a.tenant_id=? "
        "ORDER BY a.id DESC");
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

static int handle_audit_export(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    const char *format = http_get_query_param(req->query, "format");
    if (format && *format && strcmp(format, "csv") != 0 && strcmp(format, "jsonl") != 0)
        return http_response_text(res, 400, "format must be jsonl or csv");
    int tid = session_tenant_id(req);
    char *text = NULL, *sig = NULL;
    size_t len = 0;
    char err[256] = "";
    if (audit_export(pool, tid, format && *format ? format : "jsonl",
                     &text, &len, &sig, err, sizeof(err)) != 0) {
        free(text); free(sig);
        return http_response_text(res, 500, err[0] ? err : "audit export failed");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "format", json_string(format && *format ? format : "jsonl"));
    json_object_set(obj, "algorithm", json_string("Ed25519"));
    json_object_set(obj, "export", json_string(text));
    json_object_set(obj, "signature", json_string(sig));
    json_object_set(obj, "key", json_string("/etc/nftmc/audit-signing.key"));
    free(text); free(sig);
    return http_response_json(res, 200, obj);
}

int audit_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/audit", handle_audit_list, pool);
    http_server_add_route(srv, "GET", "/api/v1/audit/export", handle_audit_export, pool);
    return 0;
}

int audit_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void audit_shutdown(void) {
}
