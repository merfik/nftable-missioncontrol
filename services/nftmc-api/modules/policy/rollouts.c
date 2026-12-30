/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "policy_internal.h"
#include "approval.h"
#include "cluster.h"
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROLLOUT_MAX_TARGETS 256
#define PREVIEW_THREADS 4

typedef struct {
    int id;
    int template_id;
    int template_version;
    int group_id;
    int canary_server_id;
    int batch_size;
    int max_failures;
    int auto_rollback;
    char mode[8];
    char status[24];
} rollout_info_t;

typedef struct {
    int reachable;
    int http_status;
    policy_diff_t diff;
    char err[160];
} preview_result_t;

typedef struct {
    db_pool_t *pool;
    int tenant_id;
    json_value_t *payload;
    int *server_ids;
    int count;
    char kind[32];
    preview_result_t *results;
    _Atomic size_t next;
} preview_ctx_t;

static int rollout_load(db_pool_t *pool, int tenant_id, int id, rollout_info_t *out) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,template_id,template_version,group_id,canary_server_id,"
        "mode,batch_size,max_failures,auto_rollback,status "
        "FROM rollouts WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) { json_free(row); return -1; }
    out->id = id;
    out->template_id = atoi(json_get_string(row, "template_id", "0"));
    out->template_version = atoi(json_get_string(row, "template_version", "0"));
    out->group_id = atoi(json_get_string(row, "group_id", "0"));
    out->canary_server_id = atoi(json_get_string(row, "canary_server_id", "0"));
    out->batch_size = atoi(json_get_string(row, "batch_size", "1"));
    out->max_failures = atoi(json_get_string(row, "max_failures", "1"));
    out->auto_rollback = atoi(json_get_string(row, "auto_rollback", "0"));
    snprintf(out->mode, sizeof(out->mode), "%s", json_get_string(row, "mode", "manual"));
    snprintf(out->status, sizeof(out->status), "%s", json_get_string(row, "status", "pending"));
    json_free(row);
    return 0;
}

static int rollout_payload(db_pool_t *pool, int template_id, int version,
                           json_value_t **out, char *checksum, size_t cap,
                           char *kind, size_t kindcap) {
    *out = NULL;
    if (checksum && cap) checksum[0] = '\0';
    if (kind && kindcap) kind[0] = '\0';
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT v.payload,v.checksum,t.kind FROM policy_template_versions v "
        "JOIN policy_templates t ON t.id=v.template_id "
        "WHERE v.template_id=? AND v.version=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &template_id, 1, &version) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) { json_free(row); return -1; }
    const char *p = json_get_string(row, "payload", "");
    char *perr = NULL;
    json_value_t *doc = json_parse(p, strlen(p), &perr);
    free(perr);
    if (checksum && cap) snprintf(checksum, cap, "%s", json_get_string(row, "checksum", ""));
    if (kind && kindcap) snprintf(kind, kindcap, "%s", json_get_string(row, "kind", "firewall_baseline"));
    json_free(row);
    if (!doc) return -1;
    *out = doc;
    return 0;
}

static void target_update(db_pool_t *pool, int target_id, const char *status,
                          const char *error, const char *previous_state) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE rollout_targets SET status=?,error=?,"
        "previous_state=COALESCE(?,previous_state),finished_at=NOW() WHERE id=?");
    char *sp = (char *)status;
    char *ep = (char *)(error && *error ? error : NULL);
    char *pp = (char *)(previous_state && *previous_state ? previous_state : NULL);
    if (stmt) {
        db_stmt_exec(stmt, 2, sp, 2, ep, 2, pp, 1, &target_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

static void rollout_update_status(db_pool_t *pool, int rollout_id,
                                  const char *status, int finished) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE rollouts SET status=?, started_at=COALESCE(started_at,NOW()), "
        "finished_at=IF(?,NOW(),finished_at) WHERE id=?");
    char *sp = (char *)status;
    int fin = finished ? 1 : 0;
    if (stmt) {
        db_stmt_exec(stmt, 2, sp, 1, &fin, 1, &rollout_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

/*
 * Atomically claim a rollout state transition: the UPDATE only applies when
 * the rollout is still in `from_status`. Returns 1 when this caller won the
 * transition, 0 when another caller (or a previous request) changed it first.
 */
static int rollout_claim_status(db_pool_t *pool, int rollout_id,
                                const char *from_status, const char *to_status) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE rollouts SET status=?, started_at=COALESCE(started_at,NOW()) "
        "WHERE id=? AND status=?");
    char *sp = (char *)to_status;
    char *fp = (char *)from_status;
    int won = 0;
    if (stmt) {
        db_stmt_exec(stmt, 2, sp, 1, &rollout_id, 2, fp);
        won = (mysql_stmt_affected_rows(stmt) == 1);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
    return won;
}

/* Finish a rollout unless it was never started or already rolled back
   (best effort: the caller has already rejected those states). */
static void rollout_finish_guarded(db_pool_t *pool, int rollout_id, const char *status) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE rollouts SET status=?, finished_at=NOW() "
        "WHERE id=? AND status NOT IN ('pending','rolled_back')");
    char *sp = (char *)status;
    if (stmt) {
        db_stmt_exec(stmt, 2, sp, 1, &rollout_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

/*
 * Atomically claim a single pending target for processing. Returns 1 when
 * this caller claimed it, 0 when another worker took it or abort marked it
 * 'skipped' first.
 */
static int target_claim(db_pool_t *pool, int target_id) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE rollout_targets SET status='running' WHERE id=? AND status='pending'");
    int won = 0;
    if (stmt) {
        db_stmt_exec(stmt, 1, &target_id);
        won = (mysql_stmt_affected_rows(stmt) == 1);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
    return won;
}

/* POST import (and optionally apply) a document to a node. */
static int rollout_push_document(db_pool_t *pool, int tenant_id, const char *actor,
                                 int server_id, const char *server_name,
                                 const char *kind, json_value_t *doc,
                                 char *err, size_t errcap) {
    char *body = json_stringify(doc, 0);
    if (!body) { snprintf(err, errcap, "cannot serialize document"); return -1; }
    char extra[320];
    snprintf(extra, sizeof(extra),
             "X-Nftmc-Actor: %s\r\nX-Nftmc-Server: %s\r\nContent-Type: application/json\r\n",
             actor, server_name);

    nftmc_http_response_t r;
    int rc = 0;
    if (!kind || strcmp(kind, "firewall_baseline") == 0) {
        rc = cluster_node_request(pool, tenant_id, server_id, "POST",
                                  "firewall/import", NULL, extra,
                                  body, strlen(body), &r, err, errcap);
        if (rc != 0) { free(body); return -1; }
        if (r.status < 200 || r.status >= 300) {
            snprintf(err, errcap, "import failed: HTTP %d", r.status);
            nftmc_http_response_free(&r);
            free(body);
            return -1;
        }
        nftmc_http_response_free(&r);
    }
    free(body);

    if (!json_get_bool(doc, "apply", 1)) return 0;
    const char apply_body[] = "{\"dry_run\":false}";
    rc = cluster_node_request(pool, tenant_id, server_id, "POST",
                              "firewall/apply", NULL, extra,
                              apply_body, strlen(apply_body), &r, err, errcap);
    if (rc != 0) return -1;
    if (r.status < 200 || r.status >= 300) {
        snprintf(err, errcap, "apply failed: HTTP %d", r.status);
        nftmc_http_response_free(&r);
        return -1;
    }
    nftmc_http_response_free(&r);
    return 0;
}

/* Store the node's post-change export checksum as the drift baseline. */
static void update_config_baseline(db_pool_t *pool, int tenant_id, int server_id) {
    char sum[65];
    if (cluster_node_checksum(pool, tenant_id, server_id, sum, sizeof(sum)) != 0) return;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE servers SET config_checksum=? WHERE id=? AND tenant_id=?");
    char *sp = sum;
    if (stmt) {
        db_stmt_exec(stmt, 2, sp, 1, &server_id, 1, &tenant_id);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

/*
 * Snapshot the node's current export, then push the template. The snapshot
 * is returned for rollback and must be freed by the caller.
 */
static int rollout_apply_target(db_pool_t *pool, int tenant_id, const char *actor,
                                int server_id, const char *server_name,
                                const char *kind, json_value_t *payload,
                                char *err, size_t errcap, char **previous_out) {
    *previous_out = NULL;
    if (server_id <= 0) { snprintf(err, errcap, "server removed"); return -1; }

    char extra[256];
    snprintf(extra, sizeof(extra),
             "X-Nftmc-Actor: %s\r\nX-Nftmc-Server: %s\r\n", actor, server_name);
    nftmc_http_response_t cur;
    if (cluster_node_request(pool, tenant_id, server_id, "GET",
                             "firewall/export", NULL, extra, NULL, 0,
                             &cur, err, errcap) != 0) {
        return -1;
    }
    if (cur.status < 200 || cur.status >= 300) {
        snprintf(err, errcap, "export failed: HTTP %d", cur.status);
        nftmc_http_response_free(&cur);
        return -1;
    }
    char *prev = cur.body ? strndup(cur.body, cur.body_len) : strdup("{}");
    nftmc_http_response_free(&cur);

    /* Keep the snapshot even if the push fails halfway: rollback can use it. */
    *previous_out = prev;
    if (rollout_push_document(pool, tenant_id, actor, server_id, server_name,
                              kind, payload, err, errcap) != 0) {
        return -1;
    }
    update_config_baseline(pool, tenant_id, server_id);
    return 0;
}

/* ---------- preview ---------- */

static void *preview_worker(void *arg) {
    preview_ctx_t *ctx = arg;
    for (;;) {
        size_t i = atomic_fetch_add_explicit(&ctx->next, 1, memory_order_relaxed);
        if (i >= (size_t)ctx->count) break;
        char err[160] = "";
        nftmc_http_response_t r;
        if (cluster_node_request(ctx->pool, ctx->tenant_id, ctx->server_ids[i],
                                 "GET", "firewall/export", NULL, NULL, NULL, 0,
                                 &r, err, sizeof(err)) != 0) {
            snprintf(ctx->results[i].err, sizeof(ctx->results[i].err), "%s", err);
            continue;
        }
        ctx->results[i].http_status = r.status;
        if (r.status < 200 || r.status >= 300) {
            snprintf(ctx->results[i].err, sizeof(ctx->results[i].err),
                     "export failed: HTTP %d", r.status);
            nftmc_http_response_free(&r);
            continue;
        }
        if (strcmp(ctx->kind, "firewall_apply") == 0) {
            ctx->results[i].reachable = 1;
            nftmc_http_response_free(&r);
            continue;
        }
        char *perr = NULL;
        json_value_t *doc = json_parse(r.body, r.body_len, &perr);
        free(perr);
        nftmc_http_response_free(&r);
        if (!doc) {
            snprintf(ctx->results[i].err, sizeof(ctx->results[i].err), "invalid node document");
            continue;
        }
        if (policy_diff_documents(doc, ctx->payload, &ctx->results[i].diff) == 0)
            ctx->results[i].reachable = 1;
        else
            snprintf(ctx->results[i].err, sizeof(ctx->results[i].err), "diff failed");
        json_free(doc);
    }
    return NULL;
}

/* ---------- handlers ---------- */

static int handle_rollouts_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = policy_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.id,r.status,r.mode,r.batch_size,r.max_failures,r.template_id,"
        "t.name AS template_name,r.group_id,g.name AS group_name,"
        "r.canary_server_id,s.name AS canary_name,r.created_at,r.started_at,r.finished_at,"
        "(SELECT COUNT(*) FROM rollout_targets rt WHERE rt.rollout_id=r.id) AS target_count,"
        "(SELECT COUNT(*) FROM rollout_targets rt WHERE rt.rollout_id=r.id AND rt.status='applied') AS applied_count,"
        "(SELECT COUNT(*) FROM rollout_targets rt WHERE rt.rollout_id=r.id AND rt.status='failed') AS failed_count "
        "FROM rollouts r LEFT JOIN policy_templates t ON t.id=r.template_id "
        "LEFT JOIN server_groups g ON g.id=r.group_id "
        "LEFT JOIN servers s ON s.id=r.canary_server_id "
        "WHERE r.tenant_id=? ORDER BY r.id DESC");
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

/*
 * Create a pending rollout for a server group from an existing template
 * version. Shared by the rollout API and the threat-feed apply path so both
 * use identical target ordering, canary selection, hashing and inserts.
 */
int rollout_create_for_group(db_pool_t *pool, int tenant_id, int template_id,
                             int group_id, int canary_server_id,
                             const char *mode, int batch_size, int max_failures,
                             int auto_rollback, int user_id, int *rollout_id_out,
                             char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (rollout_id_out) *rollout_id_out = 0;
    if (!pool || !rollout_id_out) {
        if (err && errcap) snprintf(err, errcap, "invalid arguments");
        return -1;
    }
    if (!mode || (strcmp(mode, "manual") != 0 && strcmp(mode, "auto") != 0)) {
        if (err && errcap) snprintf(err, errcap, "mode must be manual or auto");
        return -1;
    }
    if (batch_size < 1 || batch_size > 50) batch_size = 1;
    if (max_failures < 0 || max_failures > 50) max_failures = 1;

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        if (err && errcap) snprintf(err, errcap, "DB unavailable");
        return -1;
    }

    MYSQL_STMT *tstmt = db_prepare(conn,
        "SELECT t.current_version,v.checksum FROM policy_templates t "
        "LEFT JOIN policy_template_versions v ON v.template_id=t.id AND v.version=t.current_version "
        "WHERE t.id=? AND t.tenant_id=?");
    json_value_t *trow = NULL;
    int trc = tstmt ? db_stmt_query_single(tstmt, &trow, 1, &template_id, 1, &tenant_id) : -1;
    if (tstmt) db_stmt_close(tstmt);
    if (trc != 0 || !trow || trow->type != JSON_OBJECT) {
        json_free(trow);
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "Template not found");
        return -1;
    }
    int version = atoi(json_get_string(trow, "current_version", "0"));
    char checksum[65] = "";
    snprintf(checksum, sizeof(checksum), "%s", json_get_string(trow, "checksum", ""));
    json_free(trow);
    if (version <= 0 || checksum[0] == '\0') {
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "Template has no versions");
        return -1;
    }

    MYSQL_STMT *gstmt = db_prepare(conn,
        "SELECT s.id FROM server_group_members m "
        "JOIN servers s ON s.id=m.server_id "
        "JOIN server_groups g ON g.id=m.group_id "
        "WHERE m.group_id=? AND g.tenant_id=? ORDER BY s.priority,s.id");
    json_value_t *rows = NULL;
    int grc = gstmt ? db_stmt_query(gstmt, &rows, 1, &group_id, 1, &tenant_id) : -1;
    if (gstmt) db_stmt_close(gstmt);
    if (grc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "Group not found");
        return -1;
    }
    int ids[ROLLOUT_MAX_TARGETS];
    int count = 0;
    for (size_t i = 0; i < rows->data.array.count && count < ROLLOUT_MAX_TARGETS; i++) {
        int sid = atoi(json_get_string(rows->data.array.items[i], "id", "0"));
        if (sid > 0) ids[count++] = sid;
    }
    json_free(rows);
    if (count == 0) {
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "No target servers");
        return -1;
    }

    int canary = canary_server_id;
    int canary_ok = 0;
    for (int i = 0; i < count; i++) if (ids[i] == canary) canary_ok = 1;
    if (!canary_ok) canary = ids[0];

    int sorted[ROLLOUT_MAX_TARGETS];
    memcpy(sorted, ids, sizeof(int) * (size_t)count);
    for (int i = 1; i < count; i++) {
        int v = sorted[i], j = i - 1;
        while (j >= 0 && sorted[j] > v) { sorted[j + 1] = sorted[j]; j--; }
        sorted[j + 1] = v;
    }
    char hash_input[65 + ROLLOUT_MAX_TARGETS * 12];
    size_t off = (size_t)snprintf(hash_input, sizeof(hash_input), "%s:", checksum);
    for (int i = 0; i < count; i++)
        off += (size_t)snprintf(hash_input + off, sizeof(hash_input) - off, "%d,", sorted[i]);
    char target_hash[65];
    if (policy_sha256_hex(hash_input, strlen(hash_input), target_hash, sizeof(target_hash)) != 0) {
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "Cannot hash targets");
        return -1;
    }

    int rollout_id = 0, ok = 0;
    if (db_begin(conn) == 0) {
        MYSQL_STMT *rstmt = db_prepare(conn,
            "INSERT INTO rollouts (tenant_id,template_id,template_version,group_id,"
            "canary_server_id,mode,batch_size,max_failures,auto_rollback,"
            "target_hash,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)");
        char *mp = (char *)mode;
        char *hash_p = target_hash;
        int gid = group_id;
        int insert_rc = rstmt ? db_stmt_exec(rstmt, 1, &tenant_id, 1, &template_id,
                                             1, &version, 1, &gid, 1, &canary,
                                             2, mp, 1, &batch_size, 1, &max_failures,
                                             1, &auto_rollback,
                                             2, hash_p, 1, &user_id) : -1;
        if (insert_rc == 0) {
            rollout_id = (int)mysql_stmt_insert_id(rstmt);
            ok = 1;
            MYSQL_STMT *tins = db_prepare(conn,
                "INSERT INTO rollout_targets (rollout_id,server_id,is_canary) VALUES (?,?,?)");
            for (int i = 0; ok && i < count; i++) {
                int is_canary = ids[i] == canary ? 1 : 0;
                if (!tins || db_stmt_exec(tins, 1, &rollout_id, 1, &ids[i], 1, &is_canary) != 0)
                    ok = 0;
            }
            if (tins) db_stmt_close(tins);
        }
        if (rstmt) db_stmt_close(rstmt);
        if (ok) db_commit(conn); else db_rollback(conn);
    }
    db_pool_release(pool, conn);
    if (!ok) {
        if (err && errcap) snprintf(err, errcap, "Cannot create rollout");
        return -1;
    }
    *rollout_id_out = rollout_id;
    return 0;
}

static int handle_rollouts_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    int tid = policy_tenant_id(req);
    int uid = policy_user_id(req);
    int template_id = (int)json_get_number(req->json, "template_id", 0);
    int group_id = (int)json_get_number(req->json, "group_id", 0);
    int canary = (int)json_get_number(req->json, "canary_server_id", 0);
    const char *mode = json_get_string(req->json, "mode", "manual");
    int batch_size = (int)json_get_number(req->json, "batch_size", 1);
    int max_failures = (int)json_get_number(req->json, "max_failures", 1);
    int auto_rollback = json_get_bool(req->json, "auto_rollback", 0) ? 1 : 0;
    json_value_t *explicit_ids = json_object_get(req->json, "server_ids");
    if (template_id <= 0) return http_response_text(res, 400, "template_id required");
    if (strcmp(mode, "manual") != 0 && strcmp(mode, "auto") != 0)
        return http_response_text(res, 400, "mode must be manual or auto");
    if (batch_size < 1 || batch_size > 50) batch_size = 1;
    if (max_failures < 0 || max_failures > 50) max_failures = 1;
    if (group_id <= 0 && (!explicit_ids || explicit_ids->type != JSON_ARRAY ||
                          explicit_ids->data.array.count == 0))
        return http_response_text(res, 400, "group_id or server_ids required");

    char checksum[65];
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *tstmt = db_prepare(conn,
        "SELECT t.current_version,v.checksum FROM policy_templates t "
        "LEFT JOIN policy_template_versions v ON v.template_id=t.id AND v.version=t.current_version "
        "WHERE t.id=? AND t.tenant_id=?");
    json_value_t *trow = NULL;
    int trc = tstmt ? db_stmt_query_single(tstmt, &trow, 1, &template_id, 1, &tid) : -1;
    if (tstmt) db_stmt_close(tstmt);
    if (trc != 0 || !trow || trow->type != JSON_OBJECT) {
        json_free(trow);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Template not found");
    }
    int version = atoi(json_get_string(trow, "current_version", "0"));
    snprintf(checksum, sizeof(checksum), "%s", json_get_string(trow, "checksum", ""));
    json_free(trow);
    if (version <= 0 || checksum[0] == '\0') {
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Template has no versions");
    }

    int ids[ROLLOUT_MAX_TARGETS];
    int count = 0;
    if (group_id > 0) {
        MYSQL_STMT *gstmt = db_prepare(conn,
            "SELECT s.id FROM server_group_members m "
            "JOIN servers s ON s.id=m.server_id "
            "JOIN server_groups g ON g.id=m.group_id "
            "WHERE m.group_id=? AND g.tenant_id=? ORDER BY s.priority,s.id");
        json_value_t *rows = NULL;
        int grc = gstmt ? db_stmt_query(gstmt, &rows, 1, &group_id, 1, &tid) : -1;
        if (gstmt) db_stmt_close(gstmt);
        if (grc != 0 || !rows || rows->type != JSON_ARRAY) {
            json_free(rows);
            db_pool_release(pool, conn);
            return http_response_text(res, 404, "Group not found");
        }
        for (size_t i = 0; i < rows->data.array.count && count < ROLLOUT_MAX_TARGETS; i++) {
            int sid = atoi(json_get_string(rows->data.array.items[i], "id", "0"));
            if (sid > 0) ids[count++] = sid;
        }
        json_free(rows);
    } else {
        for (size_t i = 0; i < explicit_ids->data.array.count && count < ROLLOUT_MAX_TARGETS; i++) {
            json_value_t *v = explicit_ids->data.array.items[i];
            if (!v || v->type != JSON_NUMBER) continue;
            double d = v->data.number;
            if (!(d >= INT_MIN && d <= INT_MAX)) continue; /* reject out-of-range */
            int sid = (int)d;
            if (sid <= 0) continue;
            /* Explicit ids must belong to this tenant (no cross-tenant targets). */
            MYSQL_STMT *sstmt = db_prepare(conn, "SELECT id FROM servers WHERE id=? AND tenant_id=?");
            json_value_t *srow = NULL;
            int src = sstmt ? db_stmt_query_single(sstmt, &srow, 1, &sid, 1, &tid) : -1;
            if (sstmt) db_stmt_close(sstmt);
            int owned = (src == 0 && srow && srow->type == JSON_OBJECT);
            json_free(srow);
            if (!owned) continue;
            int dup = 0;
            for (int j = 0; j < count; j++) if (ids[j] == sid) { dup = 1; break; }
            if (!dup) ids[count++] = sid;
        }
    }
    if (count == 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 400, "No target servers");
    }

    /* Canary must be a target; default to the first target. */
    int canary_ok = 0;
    for (int i = 0; i < count; i++) if (ids[i] == canary) canary_ok = 1;
    if (!canary_ok) canary = ids[0];

    /* Stable target hash: sorted ids plus the template checksum. */
    int sorted[ROLLOUT_MAX_TARGETS];
    memcpy(sorted, ids, sizeof(int) * (size_t)count);
    for (int i = 1; i < count; i++) {
        int v = sorted[i], j = i - 1;
        while (j >= 0 && sorted[j] > v) { sorted[j + 1] = sorted[j]; j--; }
        sorted[j + 1] = v;
    }
    char hash_input[65 + ROLLOUT_MAX_TARGETS * 12];
    size_t off = (size_t)snprintf(hash_input, sizeof(hash_input), "%s:", checksum);
    for (int i = 0; i < count; i++)
        off += (size_t)snprintf(hash_input + off, sizeof(hash_input) - off, "%d,", sorted[i]);
    char target_hash[65];
    if (policy_sha256_hex(hash_input, strlen(hash_input), target_hash, sizeof(target_hash)) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot hash targets");
    }

    int rollout_id = 0, ok = 0;
    if (db_begin(conn) == 0) {
        MYSQL_STMT *rstmt = db_prepare(conn,
            "INSERT INTO rollouts (tenant_id,template_id,template_version,group_id,"
            "canary_server_id,mode,batch_size,max_failures,auto_rollback,"
            "target_hash,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)");
        char *mp = (char *)mode;
        char *hash_p = target_hash;
        int insert_rc = -1;
        if (rstmt) {
            if (group_id > 0) {
                int gid = group_id;
                insert_rc = db_stmt_exec(rstmt, 1, &tid, 1, &template_id, 1, &version,
                                         1, &gid, 1, &canary, 2, mp, 1, &batch_size,
                                         1, &max_failures, 1, &auto_rollback,
                                         2, hash_p, 1, &uid);
            } else {
                insert_rc = db_stmt_exec(rstmt, 1, &tid, 1, &template_id, 1, &version,
                                         0, 1, &canary, 2, mp, 1, &batch_size,
                                         1, &max_failures, 1, &auto_rollback,
                                         2, hash_p, 1, &uid);
            }
        }
        if (insert_rc == 0) {
            rollout_id = (int)mysql_stmt_insert_id(rstmt);
            ok = 1;
            MYSQL_STMT *tins = db_prepare(conn,
                "INSERT INTO rollout_targets (rollout_id,server_id,is_canary) VALUES (?,?,?)");
            for (int i = 0; ok && i < count; i++) {
                int is_canary = ids[i] == canary ? 1 : 0;
                if (!tins || db_stmt_exec(tins, 1, &rollout_id, 1, &ids[i], 1, &is_canary) != 0)
                    ok = 0;
            }
            if (tins) db_stmt_close(tins);
        }
        if (rstmt) db_stmt_close(rstmt);
        if (ok) db_commit(conn); else db_rollback(conn);
    }
    db_pool_release(pool, conn);
    if (!ok) return http_response_text(res, 500, "Cannot create rollout");
    return policy_response_id(res, 201, rollout_id);
}

static int handle_rollouts_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    rollout_info_t info;
    if (rollout_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.id,r.status,r.mode,r.batch_size,r.max_failures,r.auto_rollback,"
        "r.template_id,r.template_version,r.group_id,r.canary_server_id,"
        "r.target_hash,r.created_at,r.started_at,r.finished_at "
        "FROM rollouts r WHERE r.id=? AND r.tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }

    MYSQL_STMT *tstmt = db_prepare(conn,
        "SELECT t.id,t.server_id,t.is_canary,t.status,t.error,t.started_at,t.finished_at,"
        "s.name,s.endpoint FROM rollout_targets t LEFT JOIN servers s ON s.id=t.server_id AND s.tenant_id=? "
        "WHERE t.rollout_id=? ORDER BY t.is_canary DESC,t.id");
    json_value_t *targets = NULL;
    int trc = tstmt ? db_stmt_query(tstmt, &targets, 1, &tid, 1, &id) : -1;
    if (tstmt) db_stmt_close(tstmt);
    db_pool_release(pool, conn);
    if (trc != 0) { json_free(row); json_free(targets); return http_response_text(res, 500, "DB query failed"); }
    json_object_set(row, "targets", targets ? targets : json_array());
    return http_response_json(res, 200, row);
}

static int handle_rollouts_preview(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    rollout_info_t info;
    if (rollout_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    json_value_t *payload = NULL;
    char kind[32];
    if (rollout_payload(pool, info.template_id, info.template_version, &payload, NULL, 0,
                        kind, sizeof(kind)) != 0)
        return http_response_text(res, 409, "Template payload unavailable");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { json_free(payload); return http_response_text(res, 500, "DB unavailable"); }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.server_id,t.is_canary,s.name,s.endpoint FROM rollout_targets t "
        "LEFT JOIN servers s ON s.id=t.server_id AND s.tenant_id=? WHERE t.rollout_id=? ORDER BY t.is_canary DESC,t.id");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        json_free(payload);
        return http_response_text(res, 500, "DB query failed");
    }

    int count = (int)rows->data.array.count;
    int *server_ids = calloc(count ? (size_t)count : 1, sizeof(int));
    preview_result_t *results = calloc(count ? (size_t)count : 1, sizeof(preview_result_t));
    if (!server_ids || !results) {
        free(server_ids); free(results); json_free(rows); json_free(payload);
        return http_response_text(res, 500, "Out of memory");
    }
    for (int i = 0; i < count; i++) {
        server_ids[i] = atoi(json_get_string(rows->data.array.items[i], "server_id", "0"));
    }

    preview_ctx_t ctx = {
        .pool = pool, .tenant_id = tid, .payload = payload,
        .server_ids = server_ids, .count = count, .results = results,
    };
    snprintf(ctx.kind, sizeof(ctx.kind), "%s", kind);
    atomic_init(&ctx.next, 0);
    pthread_t tids[PREVIEW_THREADS];
    int started = 0;
    int want = count < PREVIEW_THREADS ? count : PREVIEW_THREADS;
    for (int i = 0; i < want; i++) {
        if (pthread_create(&tids[started], NULL, preview_worker, &ctx) != 0) break;
        started++;
    }
    if (started == 0) preview_worker(&ctx);
    for (int i = 0; i < started; i++) pthread_join(tids[i], NULL);

    policy_diff_t summary = {0};
    json_value_t *targets = json_array();
    for (int i = 0; i < count; i++) {
        json_value_t *row = rows->data.array.items[i];
        json_value_t *obj = json_object();
        json_object_set(obj, "server_id", json_number(atoi(json_get_string(row, "server_id", "0"))));
        json_object_set(obj, "name", json_string(json_get_string(row, "name", "")));
        json_object_set(obj, "endpoint", json_string(json_get_string(row, "endpoint", "")));
        json_object_set(obj, "is_canary", json_bool(atoi(json_get_string(row, "is_canary", "0")) != 0));
        json_object_set(obj, "reachable", json_bool(results[i].reachable));
        json_object_set(obj, "http_status", json_number(results[i].http_status));
        json_object_set(obj, "error", json_string(results[i].err));
        json_value_t *diff = json_object();
        json_object_set(diff, "tables_added", json_number(results[i].diff.tables_added));
        json_object_set(diff, "tables_removed", json_number(results[i].diff.tables_removed));
        json_object_set(diff, "chains_added", json_number(results[i].diff.chains_added));
        json_object_set(diff, "chains_removed", json_number(results[i].diff.chains_removed));
        json_object_set(diff, "rules_added", json_number(results[i].diff.rules_added));
        json_object_set(diff, "rules_removed", json_number(results[i].diff.rules_removed));
        json_object_set(diff, "rules_changed", json_number(results[i].diff.rules_changed));
        json_object_set(diff, "sets_added", json_number(results[i].diff.sets_added));
        json_object_set(diff, "sets_removed", json_number(results[i].diff.sets_removed));
        json_object_set(diff, "sets_changed", json_number(results[i].diff.sets_changed));
        json_object_set(diff, "set_elements_added", json_number(results[i].diff.set_elements_added));
        json_object_set(diff, "set_elements_removed", json_number(results[i].diff.set_elements_removed));
        json_object_set(diff, "set_elements_changed", json_number(results[i].diff.set_elements_changed));
        json_object_set(obj, "diff", diff);
        json_array_push(targets, obj);
        summary.tables_added += results[i].diff.tables_added;
        summary.tables_removed += results[i].diff.tables_removed;
        summary.chains_added += results[i].diff.chains_added;
        summary.chains_removed += results[i].diff.chains_removed;
        summary.rules_added += results[i].diff.rules_added;
        summary.rules_removed += results[i].diff.rules_removed;
        summary.rules_changed += results[i].diff.rules_changed;
        summary.sets_added += results[i].diff.sets_added;
        summary.sets_removed += results[i].diff.sets_removed;
        summary.sets_changed += results[i].diff.sets_changed;
        summary.set_elements_added += results[i].diff.set_elements_added;
        summary.set_elements_removed += results[i].diff.set_elements_removed;
        summary.set_elements_changed += results[i].diff.set_elements_changed;
    }

    json_value_t *out = json_object();
    json_object_set(out, "rollout_id", json_number(id));
    json_object_set(out, "template_id", json_number(info.template_id));
    json_object_set(out, "template_version", json_number(info.template_version));
    json_object_set(out, "targets", targets);
    json_value_t *sum = json_object();
    json_object_set(sum, "targets", json_number(count));
    json_object_set(sum, "tables_added", json_number(summary.tables_added));
    json_object_set(sum, "tables_removed", json_number(summary.tables_removed));
    json_object_set(sum, "chains_added", json_number(summary.chains_added));
    json_object_set(sum, "chains_removed", json_number(summary.chains_removed));
    json_object_set(sum, "rules_added", json_number(summary.rules_added));
    json_object_set(sum, "rules_removed", json_number(summary.rules_removed));
    json_object_set(sum, "rules_changed", json_number(summary.rules_changed));
    json_object_set(sum, "sets_added", json_number(summary.sets_added));
    json_object_set(sum, "sets_removed", json_number(summary.sets_removed));
    json_object_set(sum, "sets_changed", json_number(summary.sets_changed));
    json_object_set(sum, "set_elements_added", json_number(summary.set_elements_added));
    json_object_set(sum, "set_elements_removed", json_number(summary.set_elements_removed));
    json_object_set(sum, "set_elements_changed", json_number(summary.set_elements_changed));
    json_object_set(out, "summary", sum);

    free(server_ids);
    free(results);
    json_free(rows);
    json_free(payload);
    return http_response_json(res, 200, out);
}

/* Apply one pending batch. Returns 1 when more targets remain, 0 when done,
   -1 when paused because of failures. */
static int rollout_rollback_targets(db_pool_t *pool, int tid, const char *actor,
                                    int rollout_id, int *ok_out, int *fail_out,
                                    char *err, size_t errcap);

static int rollout_run_batch(db_pool_t *pool, int tid, const char *actor,
                             int rollout_id, rollout_info_t *info,
                             const char *kind, json_value_t *payload) {
    int limit = info->batch_size > 0 ? info->batch_size : 1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id,t.server_id,s.name FROM rollout_targets t "
        "LEFT JOIN servers s ON s.id=t.server_id "
        "WHERE t.rollout_id=? AND t.status='pending' AND t.is_canary=0 "
        "ORDER BY t.id LIMIT ?");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &rollout_id, 1, &limit) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        return -1;
    }

    int failures = 0;
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        int target_id = atoi(json_get_string(row, "id", "0"));
        int server_id = atoi(json_get_string(row, "server_id", "0"));
        const char *name = json_get_string(row, "name", "unknown");
        char err[160] = "";
        char *prev = NULL;
        /* Atomic claim: another worker (or an abort) may have taken this
           target while the batch list was being built. */
        if (!target_claim(pool, target_id)) continue;
        if (rollout_apply_target(pool, tid, actor, server_id, name, kind, payload,
                                 err, sizeof(err), &prev) == 0) {
            target_update(pool, target_id, "applied", NULL, prev);
        } else {
            target_update(pool, target_id, "failed", err, prev);
            failures++;
        }
        free(prev);
    }
    json_free(rows);

    conn = db_pool_acquire(pool);
    int pending = 0;
    int prior_failures = 0;
    if (conn) {
        MYSQL_STMT *pstmt = db_prepare(conn,
            "SELECT COUNT(*) AS n FROM rollout_targets WHERE rollout_id=? AND status='pending'");
        json_value_t *prow = NULL;
        if (pstmt && db_stmt_query_single(pstmt, &prow, 1, &rollout_id) == 0)
            pending = atoi(json_get_string(prow, "n", "0"));
        json_free(prow);
        if (pstmt) db_stmt_close(pstmt);
        /* Cumulative failure budget: must not reset per batch, or every node
           could fail without the rollout ever pausing. */
        MYSQL_STMT *fstmt = db_prepare(conn,
            "SELECT COUNT(*) AS n FROM rollout_targets WHERE rollout_id=? AND status='failed'");
        json_value_t *frow = NULL;
        if (fstmt && db_stmt_query_single(fstmt, &frow, 1, &rollout_id) == 0)
            prior_failures = atoi(json_get_string(frow, "n", "0"));
        json_free(frow);
        if (fstmt) db_stmt_close(fstmt);
        db_pool_release(pool, conn);
    }

    if (prior_failures + failures > info->max_failures) {
        if (info->auto_rollback) {
            /* Failure budget exceeded: automatically re-push saved state to
               every applied node before finalising the rollout. */
            int rb = 0, rf = 0;
            char rerr[160] = "";
            if (rollout_rollback_targets(pool, tid, actor, rollout_id,
                                         &rb, &rf, rerr, sizeof(rerr)) != 0) {
                rollout_update_status(pool, rollout_id, "paused", 0);
            }
        } else {
            rollout_update_status(pool, rollout_id, "paused", 0);
        }
        return -1;
    }
    if (pending == 0) {
        rollout_update_status(pool, rollout_id, "completed", 1);
        return 0;
    }
    rollout_update_status(pool, rollout_id, "rolling", 0);
    return 1;
}

static int respond_status(http_response_t *res, int id, const char *status) {
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(id));
    json_object_set(obj, "status", json_string(status));
    return http_response_json(res, 200, obj);
}

static int handle_rollouts_start(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    rollout_info_t info;
    if (rollout_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    if (strcmp(info.status, "pending") != 0) return http_response_text(res, 409, "Rollout already started");
    if (approval_require(req, res, pool, "rollout.start", "rollout",
                         req->route_params[0], 0, "") != 0) return 0;
    /* Atomic claim: two concurrent /start calls cannot both apply the canary. */
    if (!rollout_claim_status(pool, id, "pending", "canary_running"))
        return http_response_text(res, 409, "Rollout already started");

    json_value_t *payload = NULL;
    char kind[32];
    if (rollout_payload(pool, info.template_id, info.template_version, &payload, NULL, 0,
                        kind, sizeof(kind)) != 0) {
        rollout_update_status(pool, id, "pending", 0);
        return http_response_text(res, 409, "Template payload unavailable");
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { json_free(payload); return http_response_text(res, 500, "DB unavailable"); }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id,t.server_id,s.name FROM rollout_targets t "
        "LEFT JOIN servers s ON s.id=t.server_id "
        "WHERE t.rollout_id=? AND t.is_canary=1 AND t.status='pending'");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row); json_free(payload);
        return http_response_text(res, 409, "No pending canary target");
    }
    int target_id = atoi(json_get_string(row, "id", "0"));
    int server_id = atoi(json_get_string(row, "server_id", "0"));
    char name[65];
    snprintf(name, sizeof(name), "%s", json_get_string(row, "name", "unknown"));
    json_free(row);

    const char *actor = req->session ? json_get_string(req->session, "username", "rollout") : "rollout";
    char err[160] = "";
    char *prev = NULL;
    /* Atomic target claim (the row was selected as pending a moment ago). */
    if (!target_claim(pool, target_id)) {
        json_free(payload);
        rollout_update_status(pool, id, "pending", 0);
        return http_response_text(res, 409, "Canary target is no longer pending");
    }
    int ok = rollout_apply_target(pool, tid, actor, server_id, name, kind, payload,
                                  err, sizeof(err), &prev) == 0;
    if (ok) target_update(pool, target_id, "applied", NULL, prev);
    else target_update(pool, target_id, "failed", err, prev);
    free(prev);
    if (!ok) {
        rollout_update_status(pool, id, "failed", 1);
        json_free(payload);
        return respond_status(res, id, "failed");
    }
    rollout_update_status(pool, id, "canary_ok", 0);

    if (strcmp(info.mode, "auto") == 0) {
        int guard = 0;
        int more = 1;
        while (more == 1 && guard++ < 1000) more = rollout_run_batch(pool, tid, actor, id, &info, kind, payload);
    }
    json_free(payload);

    rollout_info_t updated;
    if (rollout_load(pool, tid, id, &updated) != 0) return respond_status(res, id, "canary_ok");
    return respond_status(res, id, updated.status);
}

static int handle_rollouts_advance(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    rollout_info_t info;
    if (rollout_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    if (strcmp(info.status, "canary_ok") != 0 && strcmp(info.status, "rolling") != 0 &&
        strcmp(info.status, "paused") != 0)
        return http_response_text(res, 409, "Rollout is not in an advanceable state");
    if (approval_require(req, res, pool, "rollout.advance", "rollout",
                         req->route_params[0], 0, "") != 0) return 0;

    json_value_t *payload = NULL;
    char kind[32];
    if (rollout_payload(pool, info.template_id, info.template_version, &payload, NULL, 0,
                        kind, sizeof(kind)) != 0)
        return http_response_text(res, 409, "Template payload unavailable");
    const char *actor = req->session ? json_get_string(req->session, "username", "rollout") : "rollout";
    if (strcmp(info.status, "canary_ok") == 0)
        rollout_update_status(pool, id, "rolling", 0);
    (void)rollout_run_batch(pool, tid, actor, id, &info, kind, payload);
    json_free(payload);

    rollout_info_t updated;
    if (rollout_load(pool, tid, id, &updated) != 0) return respond_status(res, id, "rolling");
    return respond_status(res, id, updated.status);
}

static int handle_rollouts_abort(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    rollout_info_t info;
    if (rollout_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    if (strcmp(info.status, "completed") == 0 || strcmp(info.status, "aborted") == 0 ||
        strcmp(info.status, "rolled_back") == 0)
        return http_response_text(res, 409, "Rollout already finished");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE rollout_targets SET status='skipped',finished_at=NOW() "
        "WHERE rollout_id=? AND status='pending'");
    if (stmt) { db_stmt_exec(stmt, 1, &id); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    /* Guarded finish: never resurrect a pending/rolled_back rollout. */
    rollout_finish_guarded(pool, id, "aborted");
    return respond_status(res, id, "aborted");
}

/*
 * Re-push each applied/failed target's saved previous_state (replace+apply).
 * Used by the manual rollback endpoint and by auto-rollback when a rollout
 * exceeds its failure budget. Sets the final rollout status (rolled_back when
 * every target rolled back, failed otherwise).
 */
static int rollout_rollback_targets(db_pool_t *pool, int tid, const char *actor,
                                    int rollout_id, int *ok_out, int *fail_out,
                                    char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    int ok = 0, fail = 0;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        if (err && errcap) snprintf(err, errcap, "DB unavailable");
        return -1;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id,t.server_id,s.name,t.previous_state FROM rollout_targets t "
        "LEFT JOIN servers s ON s.id=t.server_id "
        "WHERE t.rollout_id=? AND t.status IN ('applied','failed') "
        "AND t.previous_state IS NOT NULL ORDER BY t.id");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &rollout_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        if (err && errcap) snprintf(err, errcap, "DB query failed");
        return -1;
    }
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        int target_id = atoi(json_get_string(row, "id", "0"));
        int server_id = atoi(json_get_string(row, "server_id", "0"));
        const char *name = json_get_string(row, "name", "unknown");
        const char *prev = json_get_string(row, "previous_state", "");
        char terr[160] = "";
        if (!*prev || server_id <= 0) {
            target_update(pool, target_id, "rollback_failed", "missing previous state", NULL);
            fail++;
            continue;
        }
        char *perr = NULL;
        json_value_t *doc = json_parse(prev, strlen(prev), &perr);
        free(perr);
        if (!doc) {
            target_update(pool, target_id, "rollback_failed", "invalid previous state", NULL);
            fail++;
            continue;
        }
        json_object_set(doc, "replace", json_bool(1));
        json_object_set(doc, "apply", json_bool(1));
        if (rollout_push_document(pool, tid, actor, server_id, name,
                                  "firewall_baseline", doc, terr, sizeof(terr)) == 0) {
            target_update(pool, target_id, "rolled_back", NULL, NULL);
            update_config_baseline(pool, tid, server_id);
            ok++;
        } else {
            target_update(pool, target_id, "rollback_failed", terr, NULL);
            fail++;
        }
        json_free(doc);
    }
    json_free(rows);
    if (ok_out) *ok_out = ok;
    if (fail_out) *fail_out = fail;
    rollout_finish_guarded(pool, rollout_id, fail == 0 ? "rolled_back" : "failed");
    return 0;
}

static int handle_rollouts_rollback(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (policy_parse_id(req->route_params[0], &id) != 0) return http_response_text(res, 400, "Invalid ID");
    int tid = policy_tenant_id(req);
    rollout_info_t info;
    if (rollout_load(pool, tid, id, &info) != 0) return http_response_text(res, 404, "Not found");
    /* Rollback pushes saved state to every applied node (a firewall change):
       gate it like start/advance and refuse meaningless states. */
    if (strcmp(info.status, "pending") == 0)
        return http_response_text(res, 409, "Rollout was never started");
    if (strcmp(info.status, "rolled_back") == 0)
        return http_response_text(res, 409, "Rollout already rolled back");
    if (approval_require(req, res, pool, "rollout.rollback", "rollout",
                         req->route_params[0], 0, "") != 0) return 0;

    const char *actor = req->session ? json_get_string(req->session, "username", "rollback") : "rollback";
    int ok = 0, fail = 0;
    char rerr[160] = "";
    if (rollout_rollback_targets(pool, tid, actor, id, &ok, &fail,
                                 rerr, sizeof(rerr)) != 0) {
        return http_response_text(res, 500, rerr[0] ? rerr : "Rollback failed");
    }
    return respond_status(res, id, fail == 0 ? "rolled_back" : "failed");
}

int policy_register_rollout_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/rollouts", handle_rollouts_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/rollouts", handle_rollouts_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/rollouts/{id}", handle_rollouts_get, pool);
    http_server_add_route(srv, "GET", "/api/v1/rollouts/{id}/preview", handle_rollouts_preview, pool);
    http_server_add_route(srv, "POST", "/api/v1/rollouts/{id}/start", handle_rollouts_start, pool);
    http_server_add_route(srv, "POST", "/api/v1/rollouts/{id}/advance", handle_rollouts_advance, pool);
    http_server_add_route(srv, "POST", "/api/v1/rollouts/{id}/abort", handle_rollouts_abort, pool);
    http_server_add_route(srv, "POST", "/api/v1/rollouts/{id}/rollback", handle_rollouts_rollback, pool);
    return 0;
}
