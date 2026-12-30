/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "approval_internal.h"
#include "nftmc_json.h"
#include "rbac.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int action_valid(const char *action) {
    if (!action) return 0;
    size_t len = strlen(action);
    if (len == 0 || len > 64) return 0;
    for (const char *p = action; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == ':')) return 0;
    }
    return 1;
}

static int scope_owned(db_pool_t *pool, int tenant_id, const char *scope_type,
                       int scope_id) {
    if (strcmp(scope_type, "global") == 0) return scope_id == 0 ? 0 : -1;
    if (scope_id <= 0) return -1;
    const char *table = strcmp(scope_type, "group") == 0 ? "server_groups" :
                        strcmp(scope_type, "server") == 0 ? "servers" : NULL;
    if (!table) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT id FROM %s WHERE id=? AND tenant_id=?", table);
    MYSQL_STMT *stmt = db_prepare(conn, sql);
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &scope_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    json_free(row);
    return rc == 0 ? 0 : -1;
}

/* ---------- approvals ---------- */

static int handle_approvals_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tenant_id = approval_tenant_id(req);
    const char *status = http_get_query_param(req->query, "status");
    static const char *allowed[] = {"pending", "approved", "rejected", "expired", "consumed", NULL};
    int valid_status = 0;
    if (status && *status) {
        for (int i = 0; allowed[i]; i++) if (strcmp(status, allowed[i]) == 0) valid_status = 1;
        if (!valid_status) return http_response_text(res, 400, "Invalid status");
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    const char *base =
        "SELECT a.id,a.action,a.target_type,a.target_id,a.server_id,a.payload_hash,"
        "a.requested_by,u.username AS requester,a.requested_at,a.status,a.expires_at,"
        "a.required_approvals,"
        "(SELECT COUNT(*) FROM approval_votes av WHERE av.request_id=a.id AND av.vote='approve') AS approve_votes,"
        "a.decided_by,du.username AS decider,a.decided_at,a.comment,a.consumed_at "
        "FROM approval_requests a LEFT JOIN users u ON u.id=a.requested_by "
        "LEFT JOIN users du ON du.id=a.decided_by WHERE a.tenant_id=?";
    MYSQL_STMT *stmt = NULL;
    json_value_t *rows = NULL;
    int rc;
    if (status && *status) {
        char sql[1024];
        snprintf(sql, sizeof(sql), "%s AND a.status=? ORDER BY a.id DESC", base);
        stmt = db_prepare(conn, sql);
        char *sp = (char *)status;
        rc = stmt ? db_stmt_query(stmt, &rows, 1, &tenant_id, 2, sp) : -1;
    } else {
        char sql[1024];
        snprintf(sql, sizeof(sql), "%s ORDER BY a.id DESC", base);
        stmt = db_prepare(conn, sql);
        rc = stmt ? db_stmt_query(stmt, &rows, 1, &tenant_id) : -1;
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

static int handle_approvals_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (approval_parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tenant_id = approval_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT a.id,a.action,a.target_type,a.target_id,a.server_id,a.payload_hash,"
        "a.payload,a.requested_by,u.username AS requester,a.requested_at,a.status,"
        "a.required_approvals,"
        "(SELECT COUNT(*) FROM approval_votes av WHERE av.request_id=a.id AND av.vote='approve') AS approve_votes,"
        "a.expires_at,(a.expires_at <= NOW()) AS expired,a.decided_by,"
        "du.username AS decider,a.decided_at,a.comment,a.consumed_at "
        "FROM approval_requests a LEFT JOIN users u ON u.id=a.requested_by "
        "LEFT JOIN users du ON du.id=a.decided_by WHERE a.id=? AND a.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    if (!row || row->type == JSON_NULL) { json_free(row); return http_response_text(res, 404, "Not found"); }

    /* Payload visibility: the requester, admins and role-eligible approvers
       only. Anyone else gets a redacted marker (metadata stays visible). */
    int requester_id = atoi(json_get_string(row, "requested_by", "0"));
    int server_id = atoi(json_get_string(row, "server_id", "0"));
    const char *action = json_get_string(row, "action", "");
    int can_see_payload = (approval_user_id(req) == requester_id);
    if (!can_see_payload) {
        char effective[16] = "viewer";
        rbac_effective_role(req, pool, server_id, effective, sizeof(effective));
        if (rbac_role_rank(effective) >= rbac_role_rank("admin")) {
            can_see_payload = 1;
        } else {
            int required = 1, expires = 30;
            char approver_role[16] = "admin";
            if (approval_policy_lookup(pool, tenant_id, action, server_id, &required,
                                       approver_role, sizeof(approver_role), &expires) == 0 &&
                rbac_role_rank(effective) >= rbac_role_rank(approver_role))
                can_see_payload = 1;
        }
    }

    const char *payload = json_get_string(row, "payload", "");
    json_value_t *doc = NULL;
    if (*payload) {
        char *perr = NULL;
        doc = json_parse(payload, strlen(payload), &perr);
        free(perr);
    }
    if (!can_see_payload) {
        json_free(doc);
        doc = json_object();
        json_object_set(doc, "redacted", json_bool(1));
        json_object_set(doc, "message",
                        json_string("Payload is visible to the requester and eligible approvers only"));
    }
    json_object_set(row, "payload", doc ? doc : json_null());
    return http_response_json(res, 200, row);
}

static int decide(http_request_t *req, http_response_t *res, db_pool_t *pool, int approve) {
    int id;
    if (approval_parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tenant_id = approval_tenant_id(req);
    int user_id = approval_user_id(req);
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");

    /* Read-only lookups first: they use their own pool connections and must
       not hold one while the decision transaction runs. */
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT requested_by,action,server_id "
        "FROM approval_requests WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    if (!row || row->type == JSON_NULL) { json_free(row); return http_response_text(res, 404, "Not found"); }

    int requester = atoi(json_get_string(row, "requested_by", "0"));
    char action[64];
    snprintf(action, sizeof(action), "%s", json_get_string(row, "action", ""));
    int server_id = atoi(json_get_string(row, "server_id", "0"));
    json_free(row);

    if (requester == user_id)
        return http_response_text(res, 403, "You cannot decide on your own request");

    int required = 1, expires = 30;
    char approver_role[16] = "admin";
    if (approval_policy_lookup(pool, tenant_id, action, server_id, &required,
                               approver_role, sizeof(approver_role), &expires) != 0) {
        snprintf(approver_role, sizeof(approver_role), "admin");
    }
    (void)required;
    (void)expires;
    char effective[16];
    rbac_effective_role(req, pool, server_id, effective, sizeof(effective));
    if (rbac_role_rank(effective) < rbac_role_rank(approver_role))
        return http_response_text(res, 403, "Insufficient role to decide this request");

    const char *comment = req->json ? json_get_string(req->json, "comment", "") : "";
    char *cp = (char *)comment;
    char vote_buf[8];
    snprintf(vote_buf, sizeof(vote_buf), "%s", approve ? "approve" : "reject");
    char *vp = vote_buf;

    /*
     * The whole decision runs in one transaction with a row lock: concurrent
     * approve/reject cannot interleave, votes are only inserted for a request
     * that is still pending under the lock, and the returned status is the
     * committed one.
     */
    conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }
    MYSQL_STMT *lock = db_prepare(conn,
        "SELECT status,(expires_at <= NOW()) AS expired,required_approvals "
        "FROM approval_requests WHERE id=? AND tenant_id=? FOR UPDATE");
    json_value_t *lrow = NULL;
    int lrc = lock ? db_stmt_query_single(lock, &lrow, 1, &id, 1, &tenant_id) : -1;
    if (lock) db_stmt_close(lock);
    if (lrc != 0 || !lrow || lrow->type != JSON_OBJECT) {
        json_free(lrow);
        db_rollback(conn);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB query failed");
    }
    char status[16];
    snprintf(status, sizeof(status), "%s", json_get_string(lrow, "status", ""));
    int expired = atoi(json_get_string(lrow, "expired", "0")) != 0;
    int required_votes = atoi(json_get_string(lrow, "required_approvals", "1"));
    json_free(lrow);

    if (strcmp(status, "pending") != 0) {
        db_rollback(conn);
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Request is not pending");
    }
    if (expired) {
        MYSQL_STMT *exp = db_prepare(conn,
            "UPDATE approval_requests SET status='expired' WHERE id=? AND status='pending'");
        if (exp) { db_stmt_exec(exp, 1, &id); db_stmt_close(exp); }
        db_commit(conn);
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Request expired");
    }

    MYSQL_STMT *vote = db_prepare(conn,
        "INSERT INTO approval_votes (request_id,user_id,vote,comment) VALUES (?,?,?,?)");
    int vrc = vote ? db_stmt_exec(vote, 1, &id, 1, &user_id, 2, vp, 2, cp) : -1;
    if (vote) db_stmt_close(vote);
    if (vrc != 0) {
        db_rollback(conn);
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "You already voted on this request");
    }

    int approvals = 0;
    MYSQL_STMT *cnt = db_prepare(conn,
        "SELECT COUNT(*) AS n FROM approval_votes WHERE request_id=? AND vote='approve'");
    json_value_t *crow = NULL;
    if (cnt && db_stmt_query_single(cnt, &crow, 1, &id) == 0)
        approvals = atoi(json_get_string(crow, "n", "0"));
    json_free(crow);
    if (cnt) db_stmt_close(cnt);

    const char *new_status = "pending";
    if (!approve) new_status = "rejected";
    else if (approvals >= required_votes) new_status = "approved";

    if (strcmp(new_status, "pending") != 0) {
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE approval_requests SET status=?,decided_by=?,decided_at=NOW(),comment=? "
            "WHERE id=? AND status='pending'");
        char *sp = (char *)new_status;
        unsigned long long affected = 0;
        if (upd) {
            db_stmt_exec(upd, 2, sp, 1, &user_id, 2, cp, 1, &id);
            affected = mysql_stmt_affected_rows(upd);
            db_stmt_close(upd);
        }
        if (affected != 1) {
            db_rollback(conn);
            db_pool_release(pool, conn);
            return http_response_text(res, 409, "Request is not pending");
        }
    }
    if (db_commit(conn) != 0) {
        db_rollback(conn);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB commit failed");
    }
    db_pool_release(pool, conn);

    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(id));
    json_object_set(obj, "status", json_string(new_status));
    json_object_set(obj, "approvals", json_number(approvals));
    json_object_set(obj, "required", json_number(required_votes));
    return http_response_json(res, 200, obj);
}

static int handle_approve(http_request_t *req, http_response_t *res, void *ud) {
    return decide(req, res, ud, 1);
}

static int handle_reject(http_request_t *req, http_response_t *res, void *ud) {
    return decide(req, res, ud, 0);
}

/* ---------- approval policies ---------- */

static int handle_policies_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tenant_id = approval_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT p.id,p.action,p.scope_type,p.scope_id,p.required_approvals,"
        "p.approver_role,p.expires_minutes,p.enabled,p.created_at,"
        "CASE p.scope_type WHEN 'group' THEN g.name WHEN 'server' THEN s.name ELSE 'all' END AS scope_name "
        "FROM approval_policies p "
        "LEFT JOIN server_groups g ON p.scope_type='group' AND g.id=p.scope_id "
        "LEFT JOIN servers s ON p.scope_type='server' AND s.id=p.scope_id "
        "WHERE p.tenant_id=? ORDER BY p.action,p.scope_type,p.scope_id");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(rows); return http_response_text(res, 500, "DB query failed"); }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int policy_fields(http_request_t *req, db_pool_t *pool, int *tenant_id,
                         char **action, char **scope_type, int *scope_id,
                         char **approver_role, int *expires, int *required, int *enabled) {
    if (!req->json) return -1;
    *tenant_id = approval_tenant_id(req);
    const char *a = json_get_string(req->json, "action", "");
    const char *st = json_get_string(req->json, "scope_type", "global");
    *scope_id = (int)json_get_number(req->json, "scope_id", 0);
    const char *ar = json_get_string(req->json, "approver_role", "admin");
    *expires = (int)json_get_number(req->json, "expires_minutes", 30);
    *required = (int)json_get_number(req->json, "required_approvals", 1);
    *enabled = json_get_bool(req->json, "enabled", 1) ? 1 : 0;
    if (!action_valid(a)) return -2;
    if (strcmp(st, "global") == 0) *scope_id = 0;
    else if (strcmp(st, "group") != 0 && strcmp(st, "server") != 0) return -3;
    if (scope_owned(pool, *tenant_id, st, *scope_id) != 0) return -4;
    if (strcmp(ar, "admin") != 0 && strcmp(ar, "operator") != 0 && strcmp(ar, "viewer") != 0) return -5;
    if (*expires < 1 || *expires > 1440) return -6;
    if (*required < 1 || *required > 5) return -7;
    *action = (char *)a;
    *scope_type = (char *)st;
    *approver_role = (char *)ar;
    return 0;
}

static const char *policy_field_error(int code) {
    switch (code) {
        case -2: return "Invalid action";
        case -3: return "Invalid scope_type";
        case -4: return "Scope not found";
        case -5: return "Invalid approver_role";
        case -6: return "expires_minutes must be 1-1440";
        case -7: return "required_approvals must be 1-5";
        default: return "Invalid JSON";
    }
}

static int handle_policies_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int tenant_id, scope_id, expires, required, enabled;
    char *action, *scope_type, *approver_role;
    int v = policy_fields(req, pool, &tenant_id, &action, &scope_type, &scope_id,
                          &approver_role, &expires, &required, &enabled);
    if (v != 0) return http_response_text(res, 400, policy_field_error(v));

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO approval_policies (tenant_id,action,scope_type,scope_id,"
        "required_approvals,approver_role,expires_minutes,enabled) VALUES (?,?,?,?,?,?,?,?)");
    int rc = stmt ? db_stmt_exec(stmt, 1, &tenant_id, 2, action, 2, scope_type,
                                 1, &scope_id, 1, &required, 2, approver_role,
                                 1, &expires, 1, &enabled) : -1;
    long long id = rc == 0 ? (long long)mysql_stmt_insert_id(stmt) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Policy already exists or DB error");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)id));
    return http_response_json(res, 201, obj);
}

static int handle_policies_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (approval_parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tenant_id, scope_id, expires, required, enabled;
    char *action, *scope_type, *approver_role;
    int v = policy_fields(req, pool, &tenant_id, &action, &scope_type, &scope_id,
                          &approver_role, &expires, &required, &enabled);
    if (v != 0) return http_response_text(res, 400, policy_field_error(v));

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE approval_policies SET action=?,scope_type=?,scope_id=?,"
        "required_approvals=?,approver_role=?,expires_minutes=?,enabled=? "
        "WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 2, action, 2, scope_type, 1, &scope_id,
                                 1, &required, 2, approver_role, 1, &expires,
                                 1, &enabled, 1, &id, 1, &tenant_id) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 409, "Update failed (duplicate policy?)");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

static int handle_policies_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (approval_parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tenant_id = approval_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM approval_policies WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tenant_id) : -1;
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "Delete failed");
    if (affected == 0) return http_response_text(res, 404, "Not found");
    return http_response_text(res, 204, "");
}

int approval_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/approvals", handle_approvals_list, pool);
    http_server_add_route(srv, "GET", "/api/v1/approvals/{id}", handle_approvals_get, pool);
    http_server_add_route(srv, "POST", "/api/v1/approvals/{id}/approve", handle_approve, pool);
    http_server_add_route(srv, "POST", "/api/v1/approvals/{id}/reject", handle_reject, pool);
    http_server_add_route(srv, "GET", "/api/v1/approval-policies", handle_policies_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/approval-policies", handle_policies_create, pool);
    http_server_add_route(srv, "PUT", "/api/v1/approval-policies/{id}", handle_policies_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/approval-policies/{id}", handle_policies_delete, pool);
    return 0;
}
