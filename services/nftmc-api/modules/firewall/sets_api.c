/* SPDX-License-Identifier: MIT */
/*
 * Named nftables set CRUD API: set definitions (create/list/get/update/delete)
 * and elements (list/add/update/delete). Every mutation validates the full
 * definition/element list through nft_set_validate_definition(), bumps the
 * set revision and writes an immutable checksummed snapshot to
 * nft_set_revisions inside the same transaction.
 */
#define _GNU_SOURCE
#include "firewall.h"
#include "sets.h"
#include "transfer.h"
#include "nftmc_json.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int get_tenant_id(http_request_t *req) {
    if (req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

static int get_user_id(http_request_t *req) {
    if (req->session) {
        const char *u = json_get_string(req->session, "user_id", NULL);
        if (u) return atoi(u);
    }
    return 0;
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

static int table_owned_by_tenant(MYSQL *conn, int table_id, int tenant_id) {
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id FROM nft_tables WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &table_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    int ok = (rc == 0 && row && row->type == JSON_OBJECT);
    json_free(row);
    return ok;
}

/* Fetch one set row visible to the tenant. 1 = found, 0 = not found, -1 = error. */
static int fetch_set_row(MYSQL *conn, int set_id, int tenant_id, int lock,
                         json_value_t **row_out) {
    if (row_out) *row_out = NULL;
    const char *sql = lock
        ? "SELECT s.id,s.table_id,s.name,s.type,s.flags,s.timeout_secs,s.system_owned,"
          "s.revision,s.render_error,s.created_at,s.updated_at "
          "FROM nft_sets s JOIN nft_tables t ON t.id=s.table_id "
          "WHERE s.id=? AND t.tenant_id=? FOR UPDATE"
        : "SELECT s.id,s.table_id,s.name,s.type,s.flags,s.timeout_secs,s.system_owned,"
          "s.revision,s.render_error,s.created_at,s.updated_at "
          "FROM nft_sets s JOIN nft_tables t ON t.id=s.table_id "
          "WHERE s.id=? AND t.tenant_id=?";
    MYSQL_STMT *stmt = db_prepare(conn, sql);
    if (!stmt) return -1;
    json_value_t *row = NULL;
    int rc = db_stmt_query_single(stmt, &row, 1, &set_id, 1, &tenant_id);
    db_stmt_close(stmt);
    if (rc != 0) { json_free(row); return -1; }
    if (!row || row->type != JSON_OBJECT) { json_free(row); return 0; }
    if (row_out) *row_out = row;
    else json_free(row);
    return 1;
}

/*
 * True when a set row is system-owned (nft_sets.system_owned, ROADMAP-2.0
 * Milestone 2): the nftmc-dpi quarantine sets are read-only for tenants —
 * mutating endpoints refuse them, reads stay available.
 */
static int set_row_is_system(const json_value_t *row) {
    const char *so = json_get_string((json_value_t *)row, "system_owned", "");
    return so && *so;
}

/* Fetch elements ordered by value; with_ids includes the element row id. */
static int fetch_set_elements(MYSQL *conn, int set_id, int with_ids,
                              json_value_t **out) {
    if (out) *out = NULL;
    json_value_t *arr = json_array();
    if (!arr) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,elem_value,timeout_secs FROM nft_set_elements "
        "WHERE set_id=? ORDER BY elem_value ASC, id ASC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &set_id) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        json_free(arr);
        return -1;
    }
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        json_value_t *obj = json_object();
        if (!obj) {
            json_free(rows);
            json_free(arr);
            return -1;
        }
        if (with_ids)
            json_object_set(obj, "id",
                            json_number(json_get_number(row, "id", 0)));
        json_object_set(obj, "value",
                        json_string(json_get_string(row, "elem_value", "")));
        double t = json_get_number(row, "timeout_secs", 0);
        json_object_set(obj, "timeout", t > 0 ? json_number(t) : json_null());
        if (json_array_push(arr, obj) != 0) {
            json_free(obj);
            json_free(rows);
            json_free(arr);
            return -1;
        }
    }
    json_free(rows);
    *out = arr;
    return 0;
}

static int insert_set_element(MYSQL *conn, int set_id, const char *value,
                              int timeout) {
    MYSQL_STMT *ins = db_prepare(conn,
        "INSERT INTO nft_set_elements (set_id,elem_value,timeout_secs) VALUES (?,?,?)");
    if (!ins) return -1;
    int rc;
    if (timeout > 0)
        rc = db_stmt_exec(ins, 1, &set_id, 2, value, 1, &timeout);
    else
        rc = db_stmt_exec(ins, 1, &set_id, 2, value, 0);
    db_stmt_close(ins);
    return rc;
}

static int insert_set_elements(MYSQL *conn, int set_id,
                               const json_value_t *elems) {
    for (size_t i = 0; elems && elems->type == JSON_ARRAY &&
                       i < elems->data.array.count; i++) {
        json_value_t *e = elems->data.array.items[i];
        const char *value = json_get_string(e, "value", NULL);
        if (!value) return -1;
        int timeout = (int)json_get_number(e, "timeout", 0);
        if (insert_set_element(conn, set_id, value, timeout) != 0) return -1;
    }
    return 0;
}

/* Build a definition object from a set row; takes ownership of elements_owned. */
static json_value_t *set_definition_from_row(const json_value_t *row,
                                             json_value_t *elements_owned) {
    json_value_t *def = json_object();
    if (!def) {
        json_free(elements_owned);
        return NULL;
    }
    json_value_t *r = (json_value_t *)row;
    json_object_set(def, "name", json_string(json_get_string(r, "name", "")));
    json_object_set(def, "type", json_string(json_get_string(r, "type", "")));
    json_object_set(def, "flags", json_string(json_get_string(r, "flags", "")));
    double t = json_get_number(r, "timeout_secs", 0);
    json_object_set(def, "timeout", t > 0 ? json_number(t) : json_null());
    json_object_set(def, "elements", elements_owned ? elements_owned : json_array());
    return def;
}

/* Format a set row for API responses; takes ownership of elements_owned. */
static json_value_t *format_set_row(const json_value_t *row,
                                    json_value_t *elements_owned) {
    json_value_t *obj = json_object();
    if (!obj) {
        json_free(elements_owned);
        return NULL;
    }
    json_value_t *r = (json_value_t *)row;
    json_object_set(obj, "id", json_number(json_get_number(r, "id", 0)));
    json_object_set(obj, "table_id", json_number(json_get_number(r, "table_id", 0)));
    json_object_set(obj, "name", json_string(json_get_string(r, "name", "")));
    json_object_set(obj, "type", json_string(json_get_string(r, "type", "")));
    json_object_set(obj, "flags", json_string(json_get_string(r, "flags", "")));
    double t = json_get_number(r, "timeout_secs", 0);
    json_object_set(obj, "timeout", t > 0 ? json_number(t) : json_null());
    json_object_set(obj, "revision", json_number(json_get_number(r, "revision", 1)));
    const char *re = json_get_string(r, "render_error", NULL);
    json_object_set(obj, "render_error", (re && *re) ? json_string(re) : json_null());
    const char *so = json_get_string(r, "system_owned", "");
    json_object_set(obj, "system_owned", (so && *so) ? json_string(so) : json_null());
    if (elements_owned) {
        json_object_set(obj, "elements", elements_owned);
        json_object_set(obj, "element_count",
                        json_number((double)elements_owned->data.array.count));
    } else {
        json_object_set(obj, "element_count",
                        json_number(json_get_number(r, "element_count", 0)));
    }
    const char *ca = json_get_string(r, "created_at", NULL);
    const char *ua = json_get_string(r, "updated_at", NULL);
    json_object_set(obj, "created_at", ca ? json_string(ca) : json_null());
    json_object_set(obj, "updated_at", ua ? json_string(ua) : json_null());
    return obj;
}

static int cmp_cstr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int contains_cstr(char **sorted, size_t n, const char *v) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(sorted[mid], v);
        if (c == 0) return 1;
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

static void free_cstr_array(char **arr, size_t n) {
    if (!arr) return;
    for (size_t i = 0; i < n; i++) free(arr[i]);
    free(arr);
}

/* ---------- set handlers ---------- */

static int handle_sets_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int table_id;
    if (parse_id(req->route_params[0], &table_id) != 0)
        return http_response_text(res, 400, "Invalid table ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (!table_owned_by_tenant(conn, table_id, tid)) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }
    /*
     * Tenant view (default): system-owned sets are excluded — they are
     * operational state, not tenant configuration. ?system=true is the
     * read-only view of the nftmc system-owned sets (ROADMAP-2.0 M2).
     */
    const char *qsys = http_get_query_param(req->query, "system");
    int want_system = qsys && (strcmp(qsys, "1") == 0 || strcasecmp(qsys, "true") == 0);
    MYSQL_STMT *stmt = db_prepare(conn, want_system
        ? "SELECT s.id,s.table_id,s.name,s.type,s.flags,s.timeout_secs,s.system_owned,"
          "s.revision,s.render_error,s.created_at,s.updated_at,"
          "(SELECT COUNT(*) FROM nft_set_elements e WHERE e.set_id=s.id) AS element_count "
          "FROM nft_sets s WHERE s.table_id=? AND s.system_owned<>'' "
          "ORDER BY s.name ASC, s.id ASC"
        : "SELECT s.id,s.table_id,s.name,s.type,s.flags,s.timeout_secs,s.system_owned,"
          "s.revision,s.render_error,s.created_at,s.updated_at,"
          "(SELECT COUNT(*) FROM nft_set_elements e WHERE e.set_id=s.id) AS element_count "
          "FROM nft_sets s WHERE s.table_id=? AND (s.system_owned IS NULL OR s.system_owned='') "
          "ORDER BY s.name ASC, s.id ASC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &table_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        return http_response_text(res, 500, "DB query failed");
    }
    json_value_t *out = json_array();
    if (!out) {
        json_free(rows);
        return http_response_text(res, 500, "Out of memory");
    }
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *obj = format_set_row(rows->data.array.items[i], NULL);
        if (!obj || json_array_push(out, obj) != 0) {
            json_free(obj);
            json_free(out);
            json_free(rows);
            return http_response_text(res, 500, "Out of memory");
        }
    }
    json_free(rows);
    if (nftmc_list_result_apply(out, &opts) != 0) {
        json_free(out);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, out);
}

static int handle_sets_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int table_id;
    if (parse_id(req->route_params[0], &table_id) != 0)
        return http_response_text(res, 400, "Invalid table ID");
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");

    /* Reserved system-set names can never be tenant-created (M2 system-owned
       sets — the nftmc-dpi quarantine flow provisions them). */
    if (nft_set_name_is_system(json_get_string(req->json, "name", "")))
        return http_response_text(res, 403,
            "Set name is reserved for nftmc system-owned sets");

    char err[256] = "";
    char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "";
    int timeout = 0;
    json_value_t *norm_elems = NULL;
    if (nft_set_validate_definition(req->json, &norm_elems, flags, sizeof(flags),
                                    &timeout, err, sizeof(err)) != 0) {
        json_free(norm_elems);
        return http_response_text(res, 400, err[0] ? err : "Invalid set definition");
    }
    const char *name = json_get_string(req->json, "name", "");
    const char *type = json_get_string(req->json, "type", "");
    char *flags_p = flags;
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);
    int rev = 1;

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        json_free(norm_elems);
        return http_response_text(res, 500, "DB unavailable");
    }
    if (!table_owned_by_tenant(conn, table_id, tid)) {
        json_free(norm_elems);
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Not found");
    }

    int status = 500;
    const char *msg = "DB error";
    int committed = 0, set_id = 0, added = 0;
    if (db_begin(conn) != 0) {
        msg = "Cannot start transaction";
    } else {
        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO nft_sets (table_id,name,type,flags,timeout_secs,revision) "
            "VALUES (?,?,?,?,?,?)");
        int rc = -1, dup = 0;
        long long new_id = 0;
        if (ins) {
            if (timeout > 0)
                rc = db_stmt_exec(ins, 1, &table_id, 2, name, 2, type,
                                  2, flags_p, 1, &timeout, 1, &rev);
            else
                rc = db_stmt_exec(ins, 1, &table_id, 2, name, 2, type,
                                  2, flags_p, 0, 1, &rev);
            if (rc == 0) new_id = (long long)mysql_stmt_insert_id(ins);
            else if (mysql_stmt_errno(ins) == 1062) dup = 1;
            db_stmt_close(ins);
        }
        if (rc != 0) {
            status = dup ? 409 : 500;
            msg = dup ? "Set already exists" : "DB insert failed";
        } else if (new_id <= 0) {
            msg = "DB insert failed";
        } else if (insert_set_elements(conn, (int)new_id, norm_elems) != 0) {
            msg = "Element insert failed";
        } else if (transfer_store_set_revision(conn, (int)new_id, rev, name, type,
                                               flags, timeout, norm_elems, uid,
                                               err, sizeof(err)) != 0) {
            msg = err[0] ? err : "Revision snapshot failed";
        } else if (db_commit(conn) != 0) {
            msg = "DB commit failed";
        } else {
            committed = 1;
            set_id = (int)new_id;
            added = (int)norm_elems->data.array.count;
            status = 201;
        }
        if (!committed) db_rollback(conn);
    }
    json_free(norm_elems);
    db_pool_release(pool, conn);
    if (!committed) return http_response_text(res, status, msg);

    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(set_id));
    json_object_set(obj, "revision", json_number(rev));
    json_object_set(obj, "element_count", json_number(added));
    return http_response_json(res, 201, obj);
}

static int handle_sets_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_set_row(conn, id, tid, 0, &row);
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    json_value_t *elems = NULL;
    if (fetch_set_elements(conn, id, 1, &elems) != 0) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB query failed");
    }
    db_pool_release(pool, conn);
    json_value_t *out = format_set_row(row, elems);
    json_free(row);
    if (!out) return http_response_text(res, 500, "Out of memory");
    return http_response_json(res, 200, out);
}

static int handle_sets_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }

    char err[256] = "";
    int status = 500, committed = 0, new_rev = 0, elem_count = 0;
    const char *msg = "DB update failed";
    json_value_t *row = NULL, *existing_elems = NULL, *merged = NULL,
                 *norm_elems = NULL;

    int fr = fetch_set_row(conn, id, tid, 1, &row);
    if (fr <= 0) {
        status = fr == 0 ? 404 : 500;
        msg = fr == 0 ? "Not found" : "DB query failed";
    } else if (set_row_is_system(row)) {
        status = 403;
        msg = "System-owned set is read-only";
    } else if (fetch_set_elements(conn, id, 0, &existing_elems) != 0) {
        msg = "DB query failed";
    } else {
        json_value_t *existing_def = set_definition_from_row(row, existing_elems);
        existing_elems = NULL;
        merged = existing_def ? nft_set_definition_merge(existing_def, req->json) : NULL;
        json_free(existing_def);
        if (!merged) {
            status = 400;
            msg = "Invalid set update";
        } else {
            char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "";
            int timeout = 0;
            if (nft_set_validate_definition(merged, &norm_elems, flags, sizeof(flags),
                                            &timeout, err, sizeof(err)) != 0) {
                status = 400;
                msg = err[0] ? err : "Invalid set definition";
            } else {
                const char *name = json_get_string(merged, "name", "");
                const char *type = json_get_string(merged, "type", "");
                char *flags_p = flags;
                new_rev = (int)json_get_number(row, "revision", 1) + 1;
                MYSQL_STMT *upd = db_prepare(conn,
                    "UPDATE nft_sets SET name=?,type=?,flags=?,timeout_secs=?,"
                    "revision=?,render_error=NULL WHERE id=?");
                int rc = -1, dup = 0;
                if (upd) {
                    if (timeout > 0)
                        rc = db_stmt_exec(upd, 2, name, 2, type, 2, flags_p,
                                          1, &timeout, 1, &new_rev, 1, &id);
                    else
                        rc = db_stmt_exec(upd, 2, name, 2, type, 2, flags_p,
                                          0, 1, &new_rev, 1, &id);
                    if (rc != 0 && mysql_stmt_errno(upd) == 1062) dup = 1;
                    db_stmt_close(upd);
                }
                if (rc != 0) {
                    status = dup ? 409 : 500;
                    msg = dup ? "Set name already exists" : "DB update failed";
                } else {
                    MYSQL_STMT *del = db_prepare(conn,
                        "DELETE FROM nft_set_elements WHERE set_id=?");
                    int drc = -1;
                    if (del) { drc = db_stmt_exec(del, 1, &id); db_stmt_close(del); }
                    if (drc != 0) {
                        msg = "Element update failed";
                    } else if (insert_set_elements(conn, id, norm_elems) != 0) {
                        msg = "Element insert failed";
                    } else if (transfer_store_set_revision(conn, id, new_rev, name,
                                                           type, flags, timeout,
                                                           norm_elems, uid, err,
                                                           sizeof(err)) != 0) {
                        msg = err[0] ? err : "Revision snapshot failed";
                    } else if (db_commit(conn) != 0) {
                        msg = "DB commit failed";
                    } else {
                        committed = 1;
                        elem_count = (int)norm_elems->data.array.count;
                        status = 200;
                    }
                }
            }
        }
    }
    if (!committed) db_rollback(conn);
    json_free(merged);
    json_free(norm_elems);
    json_free(existing_elems);
    json_free(row);
    db_pool_release(pool, conn);
    if (!committed) return http_response_text(res, status, msg);

    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(id));
    json_object_set(obj, "revision", json_number(new_rev));
    json_object_set(obj, "element_count", json_number(elem_count));
    return http_response_json(res, 200, obj);
}

static int handle_sets_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_set_row(conn, id, tid, 0, &row);
    int is_sys = fr > 0 && set_row_is_system(row);
    json_free(row);
    if (is_sys) {
        db_pool_release(pool, conn);
        return http_response_text(res, 403, "System-owned set is read-only");
    }
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM nft_sets WHERE id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB delete failed");
    return http_response_empty(res, 204);
}

/* ---------- element handlers ---------- */

static int handle_set_elements_list(http_request_t *req, http_response_t *res,
                                    void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int set_id;
    if (parse_id(req->route_params[0], &set_id) != 0)
        return http_response_text(res, 400, "Invalid set ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_set_row(conn, set_id, tid, 0, &row);
    json_free(row);
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    json_value_t *elems = NULL;
    if (fetch_set_elements(conn, set_id, 1, &elems) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB query failed");
    }
    db_pool_release(pool, conn);
    if (nftmc_list_result_apply(elems, &opts) != 0) {
        json_free(elems);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, elems);
}

static int handle_set_elements_create(http_request_t *req, http_response_t *res,
                                      void *ud) {
    db_pool_t *pool = ud;
    int set_id;
    if (parse_id(req->route_params[0], &set_id) != 0)
        return http_response_text(res, 400, "Invalid set ID");
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    json_value_t *batch = json_object_get(req->json, "elements");
    if (batch && batch->type == JSON_NULL) batch = NULL;
    size_t incoming_count = 0;
    if (batch) {
        if (batch->type != JSON_ARRAY)
            return http_response_text(res, 400, "elements must be an array");
        incoming_count = batch->data.array.count;
    } else {
        incoming_count = 1;
    }
    if (incoming_count == 0)
        return http_response_text(res, 400, "elements must not be empty");
    if (incoming_count > NFT_SET_MAX_ELEMENTS)
        return http_response_text(res, 400, "too many elements (max 65536)");

    int tid = get_tenant_id(req);
    int uid = get_user_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }

    char err[256] = "";
    int status = 500, committed = 0, new_rev = 0, added = 0;
    const char *msg = "DB update failed";
    json_value_t *row = NULL, *existing = NULL, *all = NULL, *def = NULL,
                 *norm = NULL;
    char **old_values = NULL;
    size_t old_n = 0;

    int fr = fetch_set_row(conn, set_id, tid, 1, &row);
    if (fr <= 0) {
        status = fr == 0 ? 404 : 500;
        msg = fr == 0 ? "Not found" : "DB query failed";
    } else if (set_row_is_system(row)) {
        status = 403;
        msg = "System-owned set is read-only";
    } else if (fetch_set_elements(conn, set_id, 0, &existing) != 0) {
        msg = "DB query failed";
    } else if (existing->data.array.count + incoming_count > NFT_SET_MAX_ELEMENTS) {
        status = 400;
        msg = "too many elements (max 65536)";
    } else {
        old_n = existing->data.array.count;
        old_values = old_n ? calloc(old_n, sizeof(char *)) : NULL;
        int ok = (old_n == 0 || old_values != NULL);
        for (size_t i = 0; ok && i < old_n; i++) {
            const char *v = json_get_string(existing->data.array.items[i], "value", "");
            old_values[i] = strdup(v);
            if (!old_values[i]) ok = 0;
        }
        if (ok && old_n > 1) qsort(old_values, old_n, sizeof(char *), cmp_cstr);
        if (!ok) {
            msg = "Out of memory";
        } else {
            all = existing;
            existing = NULL;
            if (batch) {
                for (size_t i = 0; i < incoming_count && ok; i++) {
                    json_value_t *copy = json_clone(batch->data.array.items[i]);
                    if (!copy || json_array_push(all, copy) != 0) {
                        json_free(copy);
                        ok = 0;
                    }
                }
            } else {
                json_value_t *copy = json_clone(req->json);
                if (!copy || json_array_push(all, copy) != 0) {
                    json_free(copy);
                    ok = 0;
                }
            }
            if (!ok) {
                msg = "Out of memory";
            } else {
                def = set_definition_from_row(row, all);
                all = NULL;
                if (!def) {
                    msg = "Out of memory";
                } else {
                    char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "";
                    int timeout = 0;
                    if (nft_set_validate_definition(def, &norm, flags, sizeof(flags),
                                                    &timeout, err, sizeof(err)) != 0) {
                        status = 400;
                        msg = err[0] ? err : "Invalid element";
                    } else {
                        const char *name = json_get_string(row, "name", "");
                        const char *type = json_get_string(row, "type", "");
                        new_rev = (int)json_get_number(row, "revision", 1) + 1;
                        MYSQL_STMT *upd = db_prepare(conn,
                            "UPDATE nft_sets SET revision=?,render_error=NULL WHERE id=?");
                        int urc = -1;
                        if (upd) {
                            urc = db_stmt_exec(upd, 1, &new_rev, 1, &set_id);
                            db_stmt_close(upd);
                        }
                        if (urc != 0) {
                            msg = "DB update failed";
                        } else {
                            int failed = 0;
                            for (size_t i = 0; i < norm->data.array.count; i++) {
                                json_value_t *e = norm->data.array.items[i];
                                const char *v = json_get_string(e, "value", "");
                                if (contains_cstr(old_values, old_n, v)) continue;
                                int et = (int)json_get_number(e, "timeout", 0);
                                if (insert_set_element(conn, set_id, v, et) != 0) {
                                    failed = 1;
                                    break;
                                }
                                added++;
                            }
                            if (failed) {
                                msg = "Element insert failed";
                            } else if (transfer_store_set_revision(conn, set_id, new_rev,
                                                                   name, type, flags,
                                                                   timeout, norm, uid,
                                                                   err, sizeof(err)) != 0) {
                                msg = err[0] ? err : "Revision snapshot failed";
                            } else if (db_commit(conn) != 0) {
                                msg = "DB commit failed";
                            } else {
                                committed = 1;
                                status = 201;
                            }
                        }
                    }
                }
            }
        }
    }
    if (!committed) db_rollback(conn);
    free_cstr_array(old_values, old_n);
    json_free(row);
    json_free(existing);
    json_free(all);
    json_free(def);
    json_free(norm);
    db_pool_release(pool, conn);
    if (!committed) return http_response_text(res, status, msg);

    json_value_t *obj = json_object();
    json_object_set(obj, "revision", json_number(new_rev));
    json_object_set(obj, "added", json_number(added));
    return http_response_json(res, 201, obj);
}

static int handle_set_elements_update(http_request_t *req, http_response_t *res,
                                      void *ud) {
    db_pool_t *pool = ud;
    int set_id, element_id;
    if (parse_id(req->route_params[0], &set_id) != 0 ||
        parse_id(req->route_params[1], &element_id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }

    char err[256] = "";
    int status = 500, committed = 0, new_rev = 0;
    const char *msg = "DB update failed";
    json_value_t *row = NULL, *erow = NULL, *replacement = NULL, *all = NULL,
                 *def = NULL, *norm = NULL;
    char resp_value[NFT_SET_MAX_VALUE_LEN + 1] = "";
    int resp_timeout = 0;

    int fr = fetch_set_row(conn, set_id, tid, 1, &row);
    if (fr <= 0) {
        status = fr == 0 ? 404 : 500;
        msg = fr == 0 ? "Not found" : "DB query failed";
    } else if (set_row_is_system(row)) {
        status = 403;
        msg = "System-owned set is read-only";
    } else {
        MYSQL_STMT *sel = db_prepare(conn,
            "SELECT elem_value,timeout_secs FROM nft_set_elements "
            "WHERE id=? AND set_id=?");
        int src = sel ? db_stmt_query_single(sel, &erow, 1, &element_id, 1, &set_id) : -1;
        if (sel) db_stmt_close(sel);
        if (src != 0) {
            msg = "DB query failed";
        } else if (!erow || erow->type != JSON_OBJECT) {
            status = 404;
            msg = "Element not found";
        } else {
            const char *old_value = json_get_string(erow, "elem_value", "");
            int old_timeout = (int)json_get_number(erow, "timeout_secs", 0);
            json_value_t *pv = json_object_get(req->json, "value");
            json_value_t *pt = json_object_get(req->json, "timeout");
            if (pv && pv->type != JSON_STRING) {
                status = 400;
                msg = "value must be a string";
            } else {
                const char *new_value = pv ? pv->data.string : old_value;
                replacement = json_object();
                json_object_set(replacement, "value", json_string(new_value));
                if (pt)
                    json_object_set(replacement, "timeout", json_clone(pt));
                else
                    json_object_set(replacement, "timeout",
                                    old_timeout > 0 ? json_number(old_timeout) : json_null());

                json_value_t *with_ids = NULL;
                if (fetch_set_elements(conn, set_id, 1, &with_ids) != 0) {
                    msg = "DB query failed";
                } else {
                    all = json_array();
                    int ok = all != NULL;
                    for (size_t i = 0; ok && i < with_ids->data.array.count; i++) {
                        json_value_t *item = with_ids->data.array.items[i];
                        int eid = (int)json_get_number(item, "id", 0);
                        json_value_t *push;
                        if (eid == element_id) {
                            push = json_clone(replacement);
                        } else {
                            push = json_object();
                            if (push) {
                                json_object_set(push, "value",
                                                json_string(json_get_string(item, "value", "")));
                                double t = json_get_number(item, "timeout", 0);
                                json_object_set(push, "timeout",
                                                t > 0 ? json_number(t) : json_null());
                            }
                        }
                        if (!push || json_array_push(all, push) != 0) {
                            json_free(push);
                            ok = 0;
                        }
                    }
                    json_free(with_ids);
                    if (!ok) {
                        msg = "Out of memory";
                    } else {
                        def = set_definition_from_row(row, all);
                        all = NULL;
                        if (!def) {
                            msg = "Out of memory";
                        } else {
                            char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "";
                            int timeout = 0;
                            if (nft_set_validate_definition(def, &norm, flags,
                                                            sizeof(flags), &timeout,
                                                            err, sizeof(err)) != 0) {
                                status = 400;
                                msg = err[0] ? err : "Invalid element";
                            } else {
                                int interval = nft_set_flags_has(flags, "interval");
                                const char *type = json_get_string(row, "type", "");
                                if (nft_set_element_normalize(type, interval, new_value,
                                                              resp_value, sizeof(resp_value)) != 0) {
                                    status = 400;
                                    msg = "Invalid element";
                                } else {
                                    resp_timeout = (int)json_get_number(replacement, "timeout", 0);
                                    char *nv = resp_value;
                                    int et = resp_timeout;
                                    MYSQL_STMT *upd = db_prepare(conn,
                                        "UPDATE nft_set_elements SET elem_value=?,timeout_secs=? "
                                        "WHERE id=? AND set_id=?");
                                    int urc = -1, dup = 0;
                                    if (upd) {
                                        if (et > 0)
                                            urc = db_stmt_exec(upd, 2, nv, 1, &et,
                                                               1, &element_id, 1, &set_id);
                                        else
                                            urc = db_stmt_exec(upd, 2, nv, 0,
                                                               1, &element_id, 1, &set_id);
                                        if (urc != 0 && mysql_stmt_errno(upd) == 1062) dup = 1;
                                        db_stmt_close(upd);
                                    }
                                    if (urc != 0) {
                                        status = dup ? 409 : 500;
                                        msg = dup ? "Duplicate element" : "DB update failed";
                                    } else {
                                        const char *name = json_get_string(row, "name", "");
                                        new_rev = (int)json_get_number(row, "revision", 1) + 1;
                                        MYSQL_STMT *urev = db_prepare(conn,
                                            "UPDATE nft_sets SET revision=?,render_error=NULL WHERE id=?");
                                        int rrc = -1;
                                        if (urev) {
                                            rrc = db_stmt_exec(urev, 1, &new_rev, 1, &set_id);
                                            db_stmt_close(urev);
                                        }
                                        if (rrc != 0) {
                                            msg = "DB update failed";
                                        } else if (transfer_store_set_revision(conn, set_id, new_rev,
                                                                               name, type, flags, timeout,
                                                                               norm, uid, err,
                                                                               sizeof(err)) != 0) {
                                            msg = err[0] ? err : "Revision snapshot failed";
                                        } else if (db_commit(conn) != 0) {
                                            msg = "DB commit failed";
                                        } else {
                                            committed = 1;
                                            status = 200;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if (!committed) db_rollback(conn);
    json_free(row);
    json_free(erow);
    json_free(replacement);
    json_free(all);
    json_free(def);
    json_free(norm);
    db_pool_release(pool, conn);
    if (!committed) return http_response_text(res, status, msg);

    json_value_t *obj = json_object();
    json_object_set(obj, "revision", json_number(new_rev));
    json_value_t *eo = json_object();
    json_object_set(eo, "id", json_number(element_id));
    json_object_set(eo, "value", json_string(resp_value));
    json_object_set(eo, "timeout",
                    resp_timeout > 0 ? json_number(resp_timeout) : json_null());
    json_object_set(obj, "element", eo);
    return http_response_json(res, 200, obj);
}

static int handle_set_elements_delete(http_request_t *req, http_response_t *res,
                                      void *ud) {
    db_pool_t *pool = ud;
    int set_id, element_id;
    if (parse_id(req->route_params[0], &set_id) != 0 ||
        parse_id(req->route_params[1], &element_id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }

    char err[256] = "";
    int status = 500, committed = 0, new_rev = 0;
    const char *msg = "DB delete failed";
    json_value_t *row = NULL, *remaining = NULL;

    int fr = fetch_set_row(conn, set_id, tid, 1, &row);
    if (fr <= 0) {
        status = fr == 0 ? 404 : 500;
        msg = fr == 0 ? "Not found" : "DB query failed";
    } else if (set_row_is_system(row)) {
        status = 403;
        msg = "System-owned set is read-only";
    } else {
        MYSQL_STMT *del = db_prepare(conn,
            "DELETE FROM nft_set_elements WHERE id=? AND set_id=?");
        int drc = del ? db_stmt_exec(del, 1, &element_id, 1, &set_id) : -1;
        my_ulonglong affected = (del && drc == 0) ? mysql_stmt_affected_rows(del) : 0;
        if (del) db_stmt_close(del);
        if (drc != 0) {
            msg = "DB delete failed";
        } else if (affected == 0) {
            status = 404;
            msg = "Element not found";
        } else if (fetch_set_elements(conn, set_id, 0, &remaining) != 0) {
            msg = "DB query failed";
        } else {
            const char *name = json_get_string(row, "name", "");
            const char *type = json_get_string(row, "type", "");
            const char *flags = json_get_string(row, "flags", "");
            int timeout = (int)json_get_number(row, "timeout_secs", 0);
            new_rev = (int)json_get_number(row, "revision", 1) + 1;
            MYSQL_STMT *urev = db_prepare(conn,
                "UPDATE nft_sets SET revision=?,render_error=NULL WHERE id=?");
            int rrc = -1;
            if (urev) {
                rrc = db_stmt_exec(urev, 1, &new_rev, 1, &set_id);
                db_stmt_close(urev);
            }
            if (rrc != 0) {
                msg = "DB update failed";
            } else if (transfer_store_set_revision(conn, set_id, new_rev, name, type,
                                                   flags, timeout, remaining, uid,
                                                   err, sizeof(err)) != 0) {
                msg = err[0] ? err : "Revision snapshot failed";
            } else if (db_commit(conn) != 0) {
                msg = "DB commit failed";
            } else {
                committed = 1;
                status = 204;
            }
        }
    }
    if (!committed) db_rollback(conn);
    json_free(row);
    json_free(remaining);
    db_pool_release(pool, conn);
    if (!committed) return http_response_text(res, status, msg);
    return http_response_empty(res, 204);
}

int firewall_register_set_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/firewall/tables/{table_id}/sets",
                          handle_sets_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/tables/{table_id}/sets",
                          handle_sets_create, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/sets/{id}",
                          handle_sets_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/firewall/sets/{id}",
                          handle_sets_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/firewall/sets/{id}",
                          handle_sets_delete, pool);
    http_server_add_route(srv, "GET", "/api/v1/firewall/sets/{set_id}/elements",
                          handle_set_elements_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/sets/{set_id}/elements",
                          handle_set_elements_create, pool);
    http_server_add_route(srv, "PUT", "/api/v1/firewall/sets/{set_id}/elements/{element_id}",
                          handle_set_elements_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/firewall/sets/{set_id}/elements/{element_id}",
                          handle_set_elements_delete, pool);
    return 0;
}
