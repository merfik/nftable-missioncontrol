/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "approval_internal.h"
#include "nftmc_json.h"
#include "nftmc_sha256.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

int approval_tenant_id(http_request_t *req) {
    if (req && req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

int approval_user_id(http_request_t *req) {
    if (req && req->session)
        return atoi(json_get_string(req->session, "user_id", "0"));
    return 0;
}

int approval_parse_id(const char *s, int *out) {
    if (!s || !*s || !out) return -1;
    long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (*p - '0');
        if (v > INT_MAX) return -1;
    }
    if (v <= 0) return -1;
    *out = (int)v;
    return 0;
}

int approval_payload_hash(const char *action, const char *target_type,
                          const char *target_id, const char *payload,
                          char *out, size_t cap) {
    if (!action || !target_type || !target_id || !out || cap < 65) return -1;
    const char *body = payload ? payload : "";
    size_t len = strlen(action) + strlen(target_type) + strlen(target_id) +
                 strlen(body) + 4;
    char *buf = malloc(len);
    if (!buf) return -1;
    snprintf(buf, len, "%s\n%s\n%s\n%s", action, target_type, target_id, body);
    int rc = nftmc_sha256_hex(buf, strlen(buf), out, cap);
    free(buf);
    return rc;
}

int approval_policy_lookup(db_pool_t *pool, int tenant_id, const char *action,
                           int server_id, int *required_approvals,
                           char *approver_role, size_t role_cap,
                           int *expires_minutes) {
    if (!pool || !action) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT required_approvals,approver_role,expires_minutes "
        "FROM approval_policies WHERE tenant_id=? AND action=? AND enabled=1 AND ("
        "scope_type='global' "
        "OR (scope_type='server' AND scope_id=?) "
        "OR (scope_type='group' AND EXISTS ("
        "  SELECT 1 FROM server_group_members m "
        "  WHERE m.group_id=scope_id AND m.server_id=?))) "
        "ORDER BY FIELD(scope_type,'server','group','global') LIMIT 1");
    char *ap = (char *)action;
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &tenant_id, 2, &ap,
                                         1, &server_id, 1, &server_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) { json_free(row); return -1; }
    if (required_approvals)
        *required_approvals = atoi(json_get_string(row, "required_approvals", "1"));
    if (approver_role && role_cap)
        snprintf(approver_role, role_cap, "%s", json_get_string(row, "approver_role", "admin"));
    if (expires_minutes)
        *expires_minutes = atoi(json_get_string(row, "expires_minutes", "30"));
    json_free(row);
    return 0;
}

static int respond_428(http_response_t *res, const char *action,
                       const char *target_type, const char *target_id,
                       int approval_id, int required, const char *approver_role) {
    json_value_t *obj = json_object();
    json_object_set(obj, "error", json_string("approval_required"));
    json_object_set(obj, "message", json_string("Approval required"));
    json_object_set(obj, "approval_id", json_number(approval_id));
    json_object_set(obj, "action", json_string(action));
    json_object_set(obj, "target_type", json_string(target_type));
    json_object_set(obj, "target_id", json_string(target_id));
    json_object_set(obj, "required_approvals", json_number(required));
    json_object_set(obj, "approver_role", json_string(approver_role));
    return http_response_json(res, 428, obj);
}

int approval_require(http_request_t *req, http_response_t *res, db_pool_t *pool,
                     const char *action, const char *target_type,
                     const char *target_id, int server_id, const char *payload) {
    if (!req || !res || !pool || !action) return 0;
    target_type = target_type ? target_type : "";
    target_id = target_id ? target_id : "";

    int required = 1, expires = 30;
    char approver_role[16] = "admin";
    if (approval_policy_lookup(pool, approval_tenant_id(req), action, server_id,
                               &required, approver_role, sizeof(approver_role),
                               &expires) != 0) {
        /*
         * No matching policy. When this request is not node-targeted
         * (server_id == 0) but enabled server/group-scoped policies exist for
         * the action, the operator probably expected them to gate this action
         * as well: make that silent fail-open visible in the journal.
         */
        if (server_id == 0) {
            int tid = approval_tenant_id(req);
            MYSQL *c2 = db_pool_acquire(pool);
            if (c2) {
                MYSQL_STMT *chk = db_prepare(c2,
                    "SELECT COUNT(*) AS n FROM approval_policies "
                    "WHERE tenant_id=? AND action=? AND enabled=1 AND scope_type<>'global'");
                char *ap = (char *)action;
                json_value_t *r2 = NULL;
                int crc = chk ? db_stmt_query_single(chk, &r2, 1, &tid, 2, &ap) : -1;
                int n_scoped = (crc == 0 && r2 && r2->type == JSON_OBJECT)
                    ? atoi(json_get_string(r2, "n", "0")) : 0;
                if (chk) db_stmt_close(chk);
                json_free(r2);
                db_pool_release(pool, c2);
                if (n_scoped > 0) {
                    syslog(LOG_WARNING,
                           "approval policy for action '%s' is scoped to servers/groups; "
                           "it does not gate local (non-node) requests - use a global "
                           "policy to require approval here", action);
                }
            }
        }
        return 0; /* no policy: no approval needed */
    }

    int user_id = approval_user_id(req);
    int tenant_id = approval_tenant_id(req);
    char hash[65];
    if (user_id <= 0 ||
        approval_payload_hash(action, target_type, target_id, payload,
                              hash, sizeof(hash)) != 0) {
        http_response_text(res, 500, "Cannot hash approval payload");
        return -1;
    }

    const char *header = http_get_header(req, "X-Approval-Id");
    if (header && *header) {
        int approval_id = 0;
        if (approval_parse_id(header, &approval_id) != 0) {
            http_response_text(res, 400, "Invalid approval id");
            return -1;
        }

        MYSQL *conn = db_pool_acquire(pool);
        if (!conn) {
            http_response_text(res, 500, "DB unavailable");
            return -1;
        }
        MYSQL_STMT *stmt = db_prepare(conn,
            "SELECT status,requested_by,action,target_type,target_id,payload_hash,"
            "(expires_at <= NOW()) AS expired,"
            "(consumed_at IS NOT NULL) AS consumed "
            "FROM approval_requests WHERE id=? AND tenant_id=?");
        json_value_t *row = NULL;
        int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &approval_id, 1, &tenant_id) : -1;
        if (stmt) db_stmt_close(stmt);
        db_pool_release(pool, conn);
        if (rc != 0 || !row || row->type != JSON_OBJECT) {
            json_free(row);
            http_response_text(res, 403, "Approval not found");
            return -1;
        }
        int ok = strcmp(json_get_string(row, "status", ""), "approved") == 0 &&
                 strcmp(json_get_string(row, "expired", "1"), "0") == 0 &&
                 strcmp(json_get_string(row, "consumed", "1"), "0") == 0 &&
                 atoi(json_get_string(row, "requested_by", "0")) == user_id &&
                 strcmp(json_get_string(row, "action", ""), action) == 0 &&
                 strcmp(json_get_string(row, "target_type", ""), target_type) == 0 &&
                 strcmp(json_get_string(row, "target_id", ""), target_id) == 0 &&
                 strcmp(json_get_string(row, "payload_hash", ""), hash) == 0;
        json_free(row);
        if (!ok) {
            http_response_text(res, 403, "Invalid or expired approval");
            return -1;
        }

        conn = db_pool_acquire(pool);
        if (!conn) {
            http_response_text(res, 500, "DB unavailable");
            return -1;
        }
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE approval_requests SET status='consumed',consumed_at=NOW(),consumed_by=? "
            "WHERE id=? AND status='approved' AND consumed_at IS NULL");
        int urc = upd ? db_stmt_exec(upd, 1, &user_id, 1, &approval_id) : -1;
        my_ulonglong affected = upd ? mysql_stmt_affected_rows(upd) : 0;
        if (upd) db_stmt_close(upd);
        db_pool_release(pool, conn);
        if (urc != 0 || affected != 1) {
            http_response_text(res, 403, "Approval already used");
            return -1;
        }
        return 0;
    }

    /* Create or reuse a pending request so the retry can carry its id. */
    int approval_id = 0;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        http_response_text(res, 500, "DB unavailable");
        return -1;
    }
    MYSQL_STMT *find = db_prepare(conn,
        "SELECT id FROM approval_requests WHERE tenant_id=? AND requested_by=? "
        "AND action=? AND target_type=? AND target_id=? AND payload_hash=? "
        "AND status='pending' AND expires_at > NOW() ORDER BY id DESC LIMIT 1");
    char *ap = (char *)action, *tp = (char *)target_type, *ip = (char *)target_id;
    char *hp = hash;
    json_value_t *row = NULL;
    if (find && db_stmt_query_single(find, &row, 1, &tenant_id, 1, &user_id,
                                     2, &ap, 2, &tp, 2, &ip, 2, &hp) == 0 &&
        row && row->type == JSON_OBJECT) {
        approval_id = atoi(json_get_string(row, "id", "0"));
    }
    json_free(row);
    if (find) db_stmt_close(find);

    if (approval_id <= 0) {
        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO approval_requests (tenant_id,action,target_type,target_id,"
            "server_id,payload_hash,payload,requested_by,required_approvals,expires_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,DATE_ADD(NOW(), INTERVAL ? MINUTE))");
        char *payload_p = (char *)(payload ? payload : "");
        if (ins && db_stmt_exec(ins, 1, &tenant_id, 2, &ap, 2, &tp, 2, &ip,
                                 1, &server_id, 2, &hp, 2, &payload_p,
                                 1, &user_id, 1, &required, 1, &expires) == 0) {
            approval_id = (int)mysql_stmt_insert_id(ins);
        }
        if (ins) db_stmt_close(ins);
    }
    db_pool_release(pool, conn);
    if (approval_id <= 0) {
        http_response_text(res, 500, "Cannot create approval request");
        return -1;
    }
    respond_428(res, action, target_type, target_id, approval_id, required, approver_role);
    return -1;
}

int approval_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void approval_shutdown(void) {
}
