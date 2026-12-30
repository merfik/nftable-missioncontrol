/* SPDX-License-Identifier: MIT */
/*
 * Threat-intel feed CRUD + fetch API (v0.9.5). Feed definitions, manual
 * fetches, immutable revisions and rollback. Fetch failures record a failed
 * revision and keep the last good revision (current_revision only advances on
 * success), so rollouts never apply an empty or broken feed.
 */
#define _GNU_SOURCE
#include "feeds_api.h"
#include "feeds.h"
#include "feed_fetch.h"
#include "sets.h"
#include "transfer.h"
#include "approval.h"
#include "policy.h"
#include "nftmc_json.h"
#include "nftmc_sha256.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FEED_MAX_REFRESH 86400
#define FEED_MAX_TIMEOUT 300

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

static int valid_feed_name(const char *name) {
    size_t n = strlen(name);
    if (n == 0 || n > 64) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_' || c == '.' || c == '-')) return 0;
    }
    return 1;
}

static int valid_kind(const char *kind) {
    return kind && (strcmp(kind, "url") == 0 || strcmp(kind, "file") == 0 ||
                    strcmp(kind, "resolver") == 0);
}

static int valid_set_type(const char *t) {
    return t && (strcmp(t, "ipv4_addr") == 0 || strcmp(t, "ipv6_addr") == 0);
}

static int valid_trust(const char *t) {
    return t && (strcmp(t, "ip") == 0 || strcmp(t, "domain") == 0);
}

/* Fetch one feed row for the tenant. 1 found, 0 missing, -1 error. */
static int fetch_feed_row(MYSQL *conn, int feed_id, int tenant_id,
                          json_value_t **row_out) {
    if (row_out) *row_out = NULL;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,kind,source,set_type,set_name,trust,enabled,"
        "refresh_seconds,timeout_seconds,max_elements,auth_username,auth_password,"
        "etag,last_modified,last_fetch_at,last_success_at,last_error,"
        "current_revision,created_at,updated_at "
        "FROM threat_feeds WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &feed_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc != 0) { json_free(row); return -1; }
    if (!row || row->type != JSON_OBJECT) { json_free(row); return 0; }
    if (row_out) *row_out = row;
    else json_free(row);
    return 1;
}

/* Response shape: never exposes auth_password. */
static json_value_t *format_feed_row(json_value_t *row) {
    json_value_t *obj = json_object();
    if (!obj) return NULL;
    json_value_t *r = row;
    json_object_set(obj, "id", json_number(json_get_number(r, "id", 0)));
    json_object_set(obj, "name", json_string(json_get_string(r, "name", "")));
    json_object_set(obj, "kind", json_string(json_get_string(r, "kind", "")));
    json_object_set(obj, "source", json_string(json_get_string(r, "source", "")));
    json_object_set(obj, "set_type", json_string(json_get_string(r, "set_type", "")));
    json_object_set(obj, "set_name", json_string(json_get_string(r, "set_name", "")));
    json_object_set(obj, "target_family", json_string(json_get_string(r, "target_family", "inet")));
    json_object_set(obj, "target_table", json_string(json_get_string(r, "target_table", "filter")));
    json_object_set(obj, "trust", json_string(json_get_string(r, "trust", "ip")));
    json_object_set(obj, "enabled", json_bool(json_get_number(r, "enabled", 0) != 0));
    json_object_set(obj, "refresh_seconds", json_number(json_get_number(r, "refresh_seconds", 3600)));
    json_object_set(obj, "timeout_seconds", json_number(json_get_number(r, "timeout_seconds", 30)));
    json_object_set(obj, "max_elements", json_number(json_get_number(r, "max_elements", 65536)));
    json_object_set(obj, "auth_username", json_string(json_get_string(r, "auth_username", "")));
    json_object_set(obj, "auth_header", json_string(json_get_string(r, "auth_header", "")));
    json_object_set(obj, "etag", json_string(json_get_string(r, "etag", "")));
    json_object_set(obj, "last_modified", json_string(json_get_string(r, "last_modified", "")));
    const char *lfa = json_get_string(r, "last_fetch_at", NULL);
    const char *lsa = json_get_string(r, "last_success_at", NULL);
    json_object_set(obj, "last_fetch_at", lfa ? json_string(lfa) : json_null());
    json_object_set(obj, "last_success_at", lsa ? json_string(lsa) : json_null());
    json_object_set(obj, "last_error", json_string(json_get_string(r, "last_error", "")));
    json_object_set(obj, "current_revision", json_number(json_get_number(r, "current_revision", 0)));
    const char *ca = json_get_string(r, "created_at", NULL);
    const char *ua = json_get_string(r, "updated_at", NULL);
    json_object_set(obj, "created_at", ca ? json_string(ca) : json_null());
    json_object_set(obj, "updated_at", ua ? json_string(ua) : json_null());
    return obj;
}

static int next_revision(MYSQL *conn, int feed_id) {
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT COALESCE(MAX(revision),0)+1 FROM threat_feed_revisions WHERE feed_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &feed_id) : -1;
    if (stmt) db_stmt_close(stmt);
    int rev = 1;
    if (rc == 0 && row && row->type == JSON_OBJECT)
        rev = (int)json_get_number(row, "COALESCE(MAX(revision),0)+1", 1);
    json_free(row);
    return rev > 0 ? rev : 1;
}

static int record_revision(MYSQL *conn, int feed_id, int revision,
                           const char *status, int element_count,
                           const char *snapshot, const char *checksum,
                           const char *error, int created_by) {
    MYSQL_STMT *ins = db_prepare(conn,
        "INSERT INTO threat_feed_revisions (feed_id,revision,status,element_count,"
        "snapshot,checksum,error,created_by) VALUES (?,?,?,?,?,?,?,?)");
    if (!ins) return -1;
    char *snapshot_p = (char *)(snapshot && *snapshot ? snapshot : NULL);
    char *checksum_p = (char *)(checksum && *checksum ? checksum : NULL);
    /* error is NOT NULL: always bind a string (empty for successful revisions). */
    char *error_p = (char *)(error ? error : "");
    int rc;
    if (created_by > 0) {
        rc = db_stmt_exec(ins, 1, &feed_id, 1, &revision, 2, status,
                          1, &element_count, 2, snapshot_p, 2, checksum_p,
                          2, error_p, 1, &created_by);
    } else {
        rc = db_stmt_exec(ins, 1, &feed_id, 1, &revision, 2, status,
                          1, &element_count, 2, snapshot_p, 2, checksum_p,
                          2, error_p, 0);
    }
    db_stmt_close(ins);
    return rc;
}

/* ---------- handlers ---------- */

static int handle_feeds_list(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,kind,source,set_type,set_name,trust,enabled,"
        "refresh_seconds,timeout_seconds,max_elements,auth_username,auth_password,"
        "etag,last_modified,last_fetch_at,last_success_at,last_error,"
        "current_revision,created_at,updated_at "
        "FROM threat_feeds WHERE tenant_id=? ORDER BY name ASC, id ASC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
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
        json_value_t *obj = format_feed_row(rows->data.array.items[i]);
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

/* Validate/collect feed fields from a JSON body. Fills defaults when patch is
   NULL (create) or leaves them untouched when patch only carries some fields.
   Returns 0 on success, -1 with err. */
static int validate_feed_body(json_value_t *body, int is_create,
                              json_value_t *existing,
                              char *name, size_t name_cap,
                              char *kind, size_t kind_cap,
                              char *source, size_t source_cap,
                              char *set_type, size_t set_type_cap,
                              char *set_name, size_t set_name_cap,
                              char *family, size_t family_cap,
                              char *table, size_t table_cap,
                              char *trust, size_t trust_cap,
                              int *enabled,
                              int *refresh, int *timeout, int *max_elements,
                              char *auth_user, size_t auth_user_cap,
                              char *auth_pass, size_t auth_pass_cap,
                              char *auth_header, size_t auth_header_cap,
                              int *clear_pass, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (clear_pass) *clear_pass = 0;

    /* name */
    if (is_create || json_object_get(body, "name")) {
        const char *v = json_get_string(body, "name", "");
        if (!valid_feed_name(v)) {
            if (err && errcap) snprintf(err, errcap, "invalid feed name");
            return -1;
        }
        snprintf(name, name_cap, "%s", v);
    } else {
        snprintf(name, name_cap, "%s", json_get_string(existing, "name", ""));
    }

    /* kind */
    if (is_create || json_object_get(body, "kind")) {
        const char *v = json_get_string(body, "kind", "url");
        if (!valid_kind(v)) {
            if (err && errcap) snprintf(err, errcap, "invalid feed kind");
            return -1;
        }
        if (snprintf(kind, kind_cap, "%s", v) >= (int)kind_cap) {
            if (err && errcap) snprintf(err, errcap, "feed kind too long");
            return -1;
        }
    } else {
        snprintf(kind, kind_cap, "%s", json_get_string(existing, "kind", "url"));
    }

    /* source */
    if (is_create || json_object_get(body, "source")) {
        const char *v = json_get_string(body, "source", "");
        if (!v[0]) {
            if (err && errcap) snprintf(err, errcap, "feed source required");
            return -1;
        }
        snprintf(source, source_cap, "%s", v);
    } else {
        snprintf(source, source_cap, "%s", json_get_string(existing, "source", ""));
    }

    /* set_type */
    if (is_create || json_object_get(body, "set_type")) {
        const char *v = json_get_string(body, "set_type", "ipv4_addr");
        if (!valid_set_type(v)) {
            if (err && errcap) snprintf(err, errcap, "invalid set_type");
            return -1;
        }
        snprintf(set_type, set_type_cap, "%s", v);
    } else {
        snprintf(set_type, set_type_cap, "%s", json_get_string(existing, "set_type", "ipv4_addr"));
    }

    /* set_name (optional) */
    if (is_create || json_object_get(body, "set_name")) {
        json_value_t *v = json_object_get(body, "set_name");
        if (v && v->type == JSON_NULL) {
            set_name[0] = '\0';
        } else {
            const char *s = json_get_string(body, "set_name", "");
            if (s[0] && !nft_set_name_is_valid(s)) {
                if (err && errcap) snprintf(err, errcap, "invalid set_name");
                return -1;
            }
            snprintf(set_name, set_name_cap, "%s", s);
        }
    } else {
        snprintf(set_name, set_name_cap, "%s", json_get_string(existing, "set_name", ""));
    }

    /* trust */
    if (is_create || json_object_get(body, "trust")) {
        const char *v = json_get_string(body, "trust", "ip");
        if (!valid_trust(v)) {
            if (err && errcap) snprintf(err, errcap, "invalid trust");
            return -1;
        }
        snprintf(trust, trust_cap, "%s", v);
    } else {
        snprintf(trust, trust_cap, "%s", json_get_string(existing, "trust", "ip"));
    }

    /* enabled */
    if (is_create || json_object_get(body, "enabled")) {
        *enabled = json_get_bool(body, "enabled", 1) ? 1 : 0;
    } else {
        *enabled = (int)json_get_number(existing, "enabled", 1) ? 1 : 0;
    }

    /* numeric bounds */
    int def_refresh = is_create ? 3600 : (int)json_get_number(existing, "refresh_seconds", 3600);
    int def_timeout = is_create ? 30 : (int)json_get_number(existing, "timeout_seconds", 30);
    int def_max = is_create ? 65536 : (int)json_get_number(existing, "max_elements", 65536);
    if (is_create || json_object_get(body, "refresh_seconds")) {
        *refresh = (int)json_get_number(body, "refresh_seconds", def_refresh);
        if (*refresh < 60 || *refresh > FEED_MAX_REFRESH) {
            if (err && errcap) snprintf(err, errcap, "refresh_seconds must be 60..%d", FEED_MAX_REFRESH);
            return -1;
        }
    } else *refresh = def_refresh;
    if (is_create || json_object_get(body, "timeout_seconds")) {
        *timeout = (int)json_get_number(body, "timeout_seconds", def_timeout);
        if (*timeout < 1 || *timeout > FEED_MAX_TIMEOUT) {
            if (err && errcap) snprintf(err, errcap, "timeout_seconds must be 1..%d", FEED_MAX_TIMEOUT);
            return -1;
        }
    } else *timeout = def_timeout;
    if (is_create || json_object_get(body, "max_elements")) {
        *max_elements = (int)json_get_number(body, "max_elements", def_max);
        if (*max_elements < 1 || *max_elements > NFT_SET_MAX_ELEMENTS) {
            if (err && errcap) snprintf(err, errcap, "max_elements must be 1..%d", NFT_SET_MAX_ELEMENTS);
            return -1;
        }
    } else *max_elements = def_max;

    /* credentials */
    if (is_create || json_object_get(body, "auth_username")) {
        const char *v = json_get_string(body, "auth_username", "");
        if (strlen(v) >= auth_user_cap) {
            if (err && errcap) snprintf(err, errcap, "auth_username too long");
            return -1;
        }
        snprintf(auth_user, auth_user_cap, "%s", v);
    } else {
        snprintf(auth_user, auth_user_cap, "%s", json_get_string(existing, "auth_username", ""));
    }
    if (is_create || json_object_get(body, "auth_password")) {
        json_value_t *v = json_object_get(body, "auth_password");
        if (!v || v->type == JSON_NULL) {
            auth_pass[0] = '\0';
            if (clear_pass) *clear_pass = 1;
        } else {
            const char *s = json_get_string(body, "auth_password", "");
            if (strlen(s) >= auth_pass_cap) {
                if (err && errcap) snprintf(err, errcap, "auth_password too long");
                return -1;
            }
            snprintf(auth_pass, auth_pass_cap, "%s", s);
        }
    } else {
        auth_pass[0] = '\0';
        if (clear_pass) *clear_pass = 0;
    }

    /* auth_header (only "Auth-Key" or empty) */
    if (is_create || json_object_get(body, "auth_header")) {
        json_value_t *v = json_object_get(body, "auth_header");
        if (!v || v->type == JSON_NULL) {
            auth_header[0] = '\0';
        } else {
            const char *h = json_get_string(body, "auth_header", "");
            if (h[0] && strcasecmp(h, "Auth-Key") != 0) {
                if (err && errcap) snprintf(err, errcap, "auth_header must be Auth-Key");
                return -1;
            }
            if (strlen(h) >= auth_header_cap) {
                if (err && errcap) snprintf(err, errcap, "auth_header too long");
                return -1;
            }
            snprintf(auth_header, auth_header_cap, "%s", h);
        }
    } else {
        snprintf(auth_header, auth_header_cap, "%s", json_get_string(existing, "auth_header", ""));
    }

    /* target family/table */
    if (is_create || json_object_get(body, "target_family") ||
        json_object_get(body, "target_table")) {
        const char *f = is_create || json_object_get(body, "target_family")
            ? json_get_string(body, "target_family", "inet")
            : json_get_string(existing, "target_family", "inet");
        const char *t = is_create || json_object_get(body, "target_table")
            ? json_get_string(body, "target_table", "filter")
            : json_get_string(existing, "target_table", "filter");
        if (!feed_target_valid(f, t)) {
            if (err && errcap) snprintf(err, errcap, "invalid target_family/target_table");
            return -1;
        }
        snprintf(family, family_cap, "%s", f);
        snprintf(table, table_cap, "%s", t);
    } else {
        snprintf(family, family_cap, "%s", json_get_string(existing, "target_family", "inet"));
        snprintf(table, table_cap, "%s", json_get_string(existing, "target_table", "filter"));
    }

    /* Final source validation against the resolved kind. */
    char serr[160];
    if (feed_source_validate(kind, source, serr, sizeof(serr)) != 0) {
        if (err && errcap) snprintf(err, errcap, "%s", serr);
        return -1;
    }
    return 0;
}

static int handle_feeds_create(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);

    char name[65] = "", kind[16] = "", source[1025] = "", set_type[32] = "",
         set_name[65] = "", family[17] = "", table[65] = "", trust[16] = "",
         auth_user[129] = "", auth_pass[256] = "", auth_header[33] = "";
    int enabled = 1, refresh = 3600, timeout = 30, max_elements = 65536;
    char err[256] = "";
    if (validate_feed_body(req->json, 1, NULL, name, sizeof(name), kind, sizeof(kind),
                           source, sizeof(source), set_type, sizeof(set_type),
                           set_name, sizeof(set_name), family, sizeof(family),
                           table, sizeof(table), trust, sizeof(trust),
                           &enabled, &refresh, &timeout, &max_elements,
                           auth_user, sizeof(auth_user), auth_pass, sizeof(auth_pass),
                           auth_header, sizeof(auth_header), NULL, err, sizeof(err)) != 0) {
        return http_response_text(res, 400, err[0] ? err : "Invalid feed");
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *ins = db_prepare(conn,
        "INSERT INTO threat_feeds (tenant_id,name,kind,source,set_type,set_name,"
        "target_family,target_table,trust,enabled,refresh_seconds,timeout_seconds,"
        "max_elements,auth_username,auth_password,auth_header,created_by) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    int rc = -1, dup = 0;
    long long new_id = 0;
    if (ins) {
        char *p_name = name, *p_kind = kind, *p_source = source;
        char *p_set_type = set_type, *p_set_name = set_name;
        char *p_family = family, *p_table = table, *p_trust = trust;
        char *p_auth_user = auth_user, *p_auth_pass = auth_pass;
        char *p_auth_header = auth_header;
        rc = db_stmt_exec(ins, 1, &tid, 2, p_name, 2, p_kind, 2, p_source,
                          2, p_set_type, 2, p_set_name, 2, p_family, 2, p_table,
                          2, p_trust, 1, &enabled,
                          1, &refresh, 1, &timeout, 1, &max_elements,
                          2, p_auth_user, 2, p_auth_pass, 2, p_auth_header,
                          1, &uid);
        if (rc == 0) new_id = (long long)mysql_stmt_insert_id(ins);
        else if (mysql_stmt_errno(ins) == 1062) dup = 1;
        db_stmt_close(ins);
    }
    db_pool_release(pool, conn);
    if (rc != 0) {
        return http_response_text(res, dup ? 409 : 500,
                                  dup ? "Feed already exists" : "DB insert failed");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)new_id));
    return http_response_json(res, 201, obj);
}

static int handle_feeds_get(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    db_pool_release(pool, conn);
    if (fr <= 0) {
        json_free(row);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    json_value_t *out = format_feed_row(row);
    json_free(row);
    if (!out) return http_response_text(res, 500, "Out of memory");
    return http_response_json(res, 200, out);
}

static int handle_feeds_update(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    int tid = get_tenant_id(req);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *existing = NULL;
    int fr = fetch_feed_row(conn, id, tid, &existing);
    if (fr <= 0) {
        json_free(existing);
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }

    char name[65] = "", kind[16] = "", source[1025] = "", set_type[32] = "",
         set_name[65] = "", family[17] = "", table[65] = "", trust[16] = "",
         auth_user[129] = "", auth_pass[256] = "", auth_header[33] = "";
    int enabled = 1, refresh = 3600, timeout = 30, max_elements = 65536;
    int clear_pass = 0;
    char err[256] = "";
    if (validate_feed_body(req->json, 0, existing, name, sizeof(name), kind, sizeof(kind),
                           source, sizeof(source), set_type, sizeof(set_type),
                           set_name, sizeof(set_name), family, sizeof(family),
                           table, sizeof(table), trust, sizeof(trust),
                           &enabled, &refresh, &timeout, &max_elements,
                           auth_user, sizeof(auth_user), auth_pass, sizeof(auth_pass),
                           auth_header, sizeof(auth_header),
                           &clear_pass, err, sizeof(err)) != 0) {
        json_free(existing);
        db_pool_release(pool, conn);
        return http_response_text(res, 400, err[0] ? err : "Invalid feed");
    }
    json_free(existing);

    MYSQL_STMT *upd = db_prepare(conn,
        "UPDATE threat_feeds SET name=?,kind=?,source=?,set_type=?,set_name=?,"
        "target_family=?,target_table=?,trust=?,enabled=?,refresh_seconds=?,"
        "timeout_seconds=?,max_elements=?,auth_username=?,auth_password=?,"
        "auth_header=? WHERE id=? AND tenant_id=?");
    int rc = -1, dup = 0;
    if (upd) {
        char *p_name = name, *p_kind = kind, *p_source = source;
        char *p_set_type = set_type, *p_set_name = set_name;
        char *p_family = family, *p_table = table, *p_trust = trust;
        char *p_auth_user = auth_user, *p_auth_pass = auth_pass;
        char *p_auth_header = auth_header;
        if (clear_pass) {
            rc = db_stmt_exec(upd, 2, p_name, 2, p_kind, 2, p_source,
                              2, p_set_type, 2, p_set_name, 2, p_family,
                              2, p_table, 2, p_trust,
                              1, &enabled, 1, &refresh, 1, &timeout,
                              1, &max_elements, 2, p_auth_user, 0,
                              2, p_auth_header, 1, &id, 1, &tid);
        } else {
            rc = db_stmt_exec(upd, 2, p_name, 2, p_kind, 2, p_source,
                              2, p_set_type, 2, p_set_name, 2, p_family,
                              2, p_table, 2, p_trust,
                              1, &enabled, 1, &refresh, 1, &timeout,
                              1, &max_elements, 2, p_auth_user,
                              2, p_auth_pass, 2, p_auth_header,
                              1, &id, 1, &tid);
        }
        if (rc != 0 && mysql_stmt_errno(upd) == 1062) dup = 1;
        db_stmt_close(upd);
    }
    db_pool_release(pool, conn);
    if (rc != 0) {
        return http_response_text(res, dup ? 409 : 500,
                                  dup ? "Feed name already exists" : "DB update failed");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(id));
    return http_response_json(res, 200, obj);
}

static int handle_feeds_delete(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    json_free(row);
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM threat_feeds WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB delete failed");
    return http_response_empty(res, 204);
}

static int handle_feeds_fetch(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (approval_require(req, res, pool, "feed.fetch", "feed", "0", 0,
                         req->body ? req->body : "{}") != 0)
        return 0;
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);

    /* Load feed configuration, then release the connection for the network I/O. */
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    if (fr <= 0) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    /* Copy the fetch-relevant fields out before releasing the row JSON: the
       pointers inside it would dangle across the network I/O below. */
    char kind[16] = "", source[1025] = "", auth_user[129] = "", auth_pass[256] = "";
    char etag[256] = "", lm[256] = "", set_type[32] = "", auth_header[33] = "";
    snprintf(kind, sizeof(kind), "%s", json_get_string(row, "kind", "url"));
    snprintf(source, sizeof(source), "%s", json_get_string(row, "source", ""));
    snprintf(auth_user, sizeof(auth_user), "%s", json_get_string(row, "auth_username", ""));
    snprintf(auth_pass, sizeof(auth_pass), "%s", json_get_string(row, "auth_password", ""));
    snprintf(etag, sizeof(etag), "%s", json_get_string(row, "etag", ""));
    snprintf(lm, sizeof(lm), "%s", json_get_string(row, "last_modified", ""));
    snprintf(set_type, sizeof(set_type), "%s", json_get_string(row, "set_type", "ipv4_addr"));
    snprintf(auth_header, sizeof(auth_header), "%s", json_get_string(row, "auth_header", ""));
    feed_fetch_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.kind = kind;
    opts.source = source;
    opts.auth_username = auth_user[0] ? auth_user : NULL;
    opts.auth_password = auth_pass[0] ? auth_pass : NULL;
    opts.auth_header = auth_header[0] ? auth_header : NULL;
    opts.etag = etag[0] ? etag : NULL;
    opts.last_modified = lm[0] ? lm : NULL;
    opts.timeout_seconds = (int)json_get_number(row, "timeout_seconds", 30);
    opts.set_type = set_type;
    int max_elements = (int)json_get_number(row, "max_elements", 65536);
    /* Bound the download by the configured element cap (worst-case line size). */
    size_t max_bytes = (size_t)max_elements * 64 + 4096;
    if (max_bytes > 16 * 1024 * 1024) max_bytes = 16 * 1024 * 1024;
    opts.max_bytes = max_bytes;
    json_free(row);
    db_pool_release(pool, conn);

    feed_fetch_result_t result;
    memset(&result, 0, sizeof(result));
    char ferr[256] = "";
    int frc = feed_fetch(&opts, &result, ferr, sizeof(ferr));

    conn = db_pool_acquire(pool);
    if (!conn) {
        feed_fetch_result_free(&result);
        return http_response_text(res, 500, "DB unavailable");
    }

    if (frc != 0) {
        /* Record a failed revision; current_revision stays on the last good one. */
        int rev = next_revision(conn, id);
        char errtxt[256];
        snprintf(errtxt, sizeof(errtxt), "fetch failed: %.200s", ferr);
        record_revision(conn, id, rev, "failed", 0, NULL, NULL, errtxt, uid);
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE threat_feeds SET last_fetch_at=NOW(), last_error=? "
            "WHERE id=? AND tenant_id=?");
        char *ep = errtxt;
        int urc = upd ? db_stmt_exec(upd, 2, ep, 1, &id, 1, &tid) : -1;
        (void)urc;
        if (upd) db_stmt_close(upd);
        db_pool_release(pool, conn);
        feed_fetch_result_free(&result);
        return http_response_text(res, 502, ferr[0] ? ferr : "Feed fetch failed");
    }

    if (result.not_modified) {
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE threat_feeds SET last_fetch_at=NOW(), last_error='' "
            "WHERE id=? AND tenant_id=?");
        int urc = upd ? db_stmt_exec(upd, 1, &id, 1, &tid) : -1;
        (void)urc;
        if (upd) db_stmt_close(upd);
        db_pool_release(pool, conn);
        feed_fetch_result_free(&result);
        json_value_t *obj = json_object();
        json_object_set(obj, "not_modified", json_bool(1));
        return http_response_json(res, 200, obj);
    }

    /* Parse the fetched body through the pure feed parser, with the built-in
       never-block ranges plus any tenant-configured allowlist CIDRs. */
    json_value_t *allowlist = feed_default_allowlist();
    if (allowlist) {
        MYSQL_STMT *als = db_prepare(conn,
            "SELECT cidr FROM threat_feed_allowlists WHERE tenant_id=? ORDER BY id");
        json_value_t *arows = NULL;
        int arc = als ? db_stmt_query(als, &arows, 1, &tid) : -1;
        if (als) db_stmt_close(als);
        if (arc == 0 && arows && arows->type == JSON_ARRAY) {
            for (size_t i = 0; i < arows->data.array.count; i++) {
                const char *cidr = json_get_string(arows->data.array.items[i],
                                                   "cidr", "");
                if (!cidr || !*cidr) continue;
                json_value_t *v = json_string(cidr);
                if (!v || json_array_push(allowlist, v) != 0) json_free(v);
            }
        }
        json_free(arows);
    }
    json_value_t *elems = NULL;
    feed_parse_stats_t stats;
    char perr[256] = "";
    int prc = feed_parse_elements(set_type, result.body, result.body_len,
                                  max_elements, allowlist, &elems, &stats,
                                  perr, sizeof(perr));
    json_free(allowlist);
    if (prc != 0) {
        int rev = next_revision(conn, id);
        char errtxt[256];
        snprintf(errtxt, sizeof(errtxt), "parse failed: %.200s", perr);
        record_revision(conn, id, rev, "failed", 0, NULL, NULL, errtxt, uid);
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE threat_feeds SET last_fetch_at=NOW(), last_error=? "
            "WHERE id=? AND tenant_id=?");
        char *ep = errtxt;
        int urc = upd ? db_stmt_exec(upd, 2, ep, 1, &id, 1, &tid) : -1;
        (void)urc;
        if (upd) db_stmt_close(upd);
        db_pool_release(pool, conn);
        json_free(elems);
        feed_fetch_result_free(&result);
        return http_response_text(res, 400, perr[0] ? perr : "Feed parse failed");
    }

    char checksum[65] = "";
    if (nftmc_sha256_hex(result.body, result.body_len, checksum,
                         sizeof(checksum)) != 0) {
        json_free(elems);
        feed_fetch_result_free(&result);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "checksum failed");
    }
    char *snapshot = elems ? json_stringify(elems, 0) : strdup("[]");
    if (!snapshot) {
        json_free(elems);
        feed_fetch_result_free(&result);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Out of memory");
    }
    int rev = next_revision(conn, id);
    if (db_begin(conn) != 0) {
        free(snapshot);
        json_free(elems);
        feed_fetch_result_free(&result);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }
    int committed = 0;
    const char *msg = "DB write failed";
    if (record_revision(conn, id, rev, "ok", stats.accepted, snapshot,
                        checksum, "", uid) != 0) {
        msg = "Revision insert failed";
    } else {
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE threat_feeds SET current_revision=?, "
            "etag=COALESCE(?,etag), last_modified=COALESCE(?,last_modified), "
            "last_fetch_at=NOW(), last_success_at=NOW(), last_error='' "
            "WHERE id=? AND tenant_id=?");
        char *etag_p = result.etag;
        char *lm_p = result.last_modified;
        int urc = -1;
        if (upd) {
            urc = db_stmt_exec(upd, 1, &rev, 2, etag_p, 2, lm_p,
                               1, &id, 1, &tid);
            db_stmt_close(upd);
        }
        if (urc != 0) msg = "Feed update failed";
        else if (db_commit(conn) == 0) committed = 1;
        else msg = "DB commit failed";
    }
    if (!committed) db_rollback(conn);
    free(snapshot);
    json_free(elems);
    feed_fetch_result_free(&result);
    db_pool_release(pool, conn);
    if (!committed) return http_response_text(res, 500, msg);

    json_value_t *obj = json_object();
    json_object_set(obj, "revision", json_number(rev));
    json_object_set(obj, "elements", json_number(stats.accepted));
    json_object_set(obj, "accepted", json_number(stats.accepted));
    json_object_set(obj, "duplicates", json_number(stats.duplicates));
    json_object_set(obj, "allowlisted", json_number(stats.allowlisted));
    json_object_set(obj, "rejected", json_number(stats.rejected));
    json_object_set(obj, "checksum", json_string(checksum));
    return http_response_json(res, 200, obj);
}

static int handle_feed_revisions_list(http_request_t *req, http_response_t *res,
                                      void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    json_free(row);
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,revision,status,element_count,checksum,error,created_at "
        "FROM threat_feed_revisions WHERE feed_id=? "
        "ORDER BY revision DESC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &id) : -1;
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
        json_value_t *r = rows->data.array.items[i];
        json_value_t *obj = json_object();
        if (!obj) {
            json_free(out);
            json_free(rows);
            return http_response_text(res, 500, "Out of memory");
        }
        json_object_set(obj, "revision", json_number(json_get_number(r, "revision", 0)));
        json_object_set(obj, "status", json_string(json_get_string(r, "status", "")));
        json_object_set(obj, "element_count", json_number(json_get_number(r, "element_count", 0)));
        const char *cs = json_get_string(r, "checksum", NULL);
        json_object_set(obj, "checksum", cs ? json_string(cs) : json_null());
        json_object_set(obj, "error", json_string(json_get_string(r, "error", "")));
        const char *ca = json_get_string(r, "created_at", NULL);
        json_object_set(obj, "created_at", ca ? json_string(ca) : json_null());
        if (json_array_push(out, obj) != 0) {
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

static int handle_feed_revision_get(http_request_t *req, http_response_t *res,
                                    void *ud) {
    db_pool_t *pool = ud;
    int id, rev;
    if (parse_id(req->route_params[0], &id) != 0 ||
        parse_id(req->route_params[1], &rev) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    json_free(row);
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT revision,status,element_count,checksum,snapshot,error,created_at "
        "FROM threat_feed_revisions WHERE feed_id=? AND revision=?");
    json_value_t *rrow = NULL;
    int src = stmt ? db_stmt_query_single(stmt, &rrow, 1, &id, 1, &rev) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (src != 0) {
        json_free(rrow);
        return http_response_text(res, 500, "DB query failed");
    }
    if (!rrow || rrow->type != JSON_OBJECT) {
        json_free(rrow);
        return http_response_text(res, 404, "Revision not found");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "revision", json_number(json_get_number(rrow, "revision", rev)));
    json_object_set(obj, "status", json_string(json_get_string(rrow, "status", "")));
    json_object_set(obj, "element_count", json_number(json_get_number(rrow, "element_count", 0)));
    const char *cs = json_get_string(rrow, "checksum", NULL);
    json_object_set(obj, "checksum", cs ? json_string(cs) : json_null());
    json_object_set(obj, "error", json_string(json_get_string(rrow, "error", "")));
    const char *ca = json_get_string(rrow, "created_at", NULL);
    json_object_set(obj, "created_at", ca ? json_string(ca) : json_null());
    const char *snap = json_get_string(rrow, "snapshot", NULL);
    if (snap && *snap) {
        char *perr = NULL;
        json_value_t *parsed = json_parse(snap, strlen(snap), &perr);
        free(perr);
        json_object_set(obj, "snapshot", parsed ? parsed : json_string(snap));
    } else {
        json_object_set(obj, "snapshot", json_null());
    }
    json_free(rrow);
    return http_response_json(res, 200, obj);
}

static int handle_feed_rollback(http_request_t *req, http_response_t *res,
                                void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    int rev = (int)json_get_number(req->json, "revision", 0);
    if (rev <= 0) return http_response_text(res, 400, "revision required");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    json_free(row);
    if (fr <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id FROM threat_feed_revisions "
        "WHERE feed_id=? AND revision=? AND status='ok'");
    json_value_t *rrow = NULL;
    int src = stmt ? db_stmt_query_single(stmt, &rrow, 1, &id, 1, &rev) : -1;
    if (stmt) db_stmt_close(stmt);
    int found = (src == 0 && rrow && rrow->type == JSON_OBJECT);
    json_free(rrow);
    if (src != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB query failed");
    }
    if (!found) {
        db_pool_release(pool, conn);
        return http_response_text(res, 404, "Good revision not found");
    }
    MYSQL_STMT *upd = db_prepare(conn,
        "UPDATE threat_feeds SET current_revision=? WHERE id=? AND tenant_id=?");
    int urc = upd ? db_stmt_exec(upd, 1, &rev, 1, &id, 1, &tid) : -1;
    if (upd) db_stmt_close(upd);
    db_pool_release(pool, conn);
    if (urc != 0) return http_response_text(res, 500, "DB update failed");
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(id));
    json_object_set(obj, "revision", json_number(rev));
    return http_response_json(res, 200, obj);
}

static int handle_feed_apply(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    int tid = get_tenant_id(req);
    int uid = get_user_id(req);
    char id_str[16];
    snprintf(id_str, sizeof(id_str), "%d", id);
    if (approval_require(req, res, pool, "feed.apply", "feed", id_str, 0,
                         req->body ? req->body : "{}") != 0)
        return 0;

    int group_id = (int)json_get_number(req->json, "group_id", 0);
    if (group_id <= 0) return http_response_text(res, 400, "group_id required");
    int canary = (int)json_get_number(req->json, "canary_server_id", 0);
    const char *mode = json_get_string(req->json, "mode", "manual");
    int batch_size = (int)json_get_number(req->json, "batch_size", 1);
    int max_failures = (int)json_get_number(req->json, "max_failures", 1);

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    json_value_t *row = NULL;
    int fr = fetch_feed_row(conn, id, tid, &row);
    if (fr <= 0) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, fr == 0 ? 404 : 500,
                                  fr == 0 ? "Not found" : "DB query failed");
    }
    int current_rev = (int)json_get_number(row, "current_revision", 0);
    if (current_rev <= 0) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Feed has no successful revision");
    }
    char family[17] = "", table[65] = "", set_type[32] = "", set_name[65] = "";
    snprintf(family, sizeof(family), "%s", json_get_string(row, "target_family", "inet"));
    snprintf(table, sizeof(table), "%s", json_get_string(row, "target_table", "filter"));
    snprintf(set_type, sizeof(set_type), "%s", json_get_string(row, "set_type", "ipv4_addr"));
    const char *feed_set_name = json_get_string(row, "set_name", "");
    const char *feed_name = json_get_string(row, "name", "");
    snprintf(set_name, sizeof(set_name), "%s",
             feed_set_name[0] ? feed_set_name : feed_name);

    /* Load the current good revision snapshot. */
    MYSQL_STMT *rstmt = db_prepare(conn,
        "SELECT snapshot FROM threat_feed_revisions "
        "WHERE feed_id=? AND revision=? AND status='ok'");
    json_value_t *rrow = NULL;
    int src = rstmt ? db_stmt_query_single(rstmt, &rrow, 1, &id, 1, &current_rev) : -1;
    if (rstmt) db_stmt_close(rstmt);
    if (src != 0 || !rrow || rrow->type != JSON_OBJECT) {
        json_free(rrow);
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 409, "Current revision snapshot unavailable");
    }
    char *snap = (char *)json_get_string(rrow, "snapshot", "");
    char *perr = NULL;
    json_value_t *elements = snap && *snap ? json_parse(snap, strlen(snap), &perr) : NULL;
    free(perr);
    json_free(rrow);
    json_free(row);
    db_pool_release(pool, conn);
    if (!elements || elements->type != JSON_ARRAY) {
        json_free(elements);
        return http_response_text(res, 409, "Revision snapshot is not an element list");
    }

    json_value_t *doc = NULL;
    char derr[256] = "";
    if (feed_build_document(elements, family, table, set_name, set_type,
                            &doc, derr, sizeof(derr)) != 0) {
        json_free(elements);
        return http_response_text(res, 400, derr[0] ? derr : "Cannot build document");
    }
    json_free(elements);
    if (transfer_validate_document(doc, derr, sizeof(derr)) != 0 ||
        policy_template_validate("firewall_baseline", doc, derr, sizeof(derr)) != 0) {
        json_free(doc);
        return http_response_text(res, 400, derr[0] ? derr : "Document invalid");
    }
    char *payload_str = json_stringify(doc, 0);
    if (!payload_str) {
        json_free(doc);
        return http_response_text(res, 500, "Out of memory");
    }
    char checksum[65] = "";
    if (nftmc_sha256_hex(payload_str, strlen(payload_str), checksum,
                         sizeof(checksum)) != 0) {
        free(payload_str);
        json_free(doc);
        return http_response_text(res, 500, "Checksum failed");
    }

    /* Create or version the feed's policy template. */
    char template_name[32];
    snprintf(template_name, sizeof(template_name), "feed-%d", id);
    int template_id = 0, template_version = 0, ok = 0;
    conn = db_pool_acquire(pool);
    if (!conn) {
        free(payload_str);
        json_free(doc);
        return http_response_text(res, 500, "DB unavailable");
    }
    if (db_begin(conn) == 0) {
        MYSQL_STMT *sel = db_prepare(conn,
            "SELECT id,current_version FROM policy_templates "
            "WHERE tenant_id=? AND name=?");
        json_value_t *trow = NULL;
        char *tnp = template_name;
        int trc = sel ? db_stmt_query_single(sel, &trow, 1, &tid, 2, tnp) : -1;
        if (sel) db_stmt_close(sel);
        if (trc == 0 && trow && trow->type == JSON_OBJECT) {
            template_id = (int)json_get_number(trow, "id", 0);
            template_version = (int)json_get_number(trow, "current_version", 0) + 1;
        } else {
            template_id = 0;
            template_version = 1;
        }
        json_free(trow);
        if (template_id == 0) {
            MYSQL_STMT *ins = db_prepare(conn,
                "INSERT INTO policy_templates (tenant_id,name,kind,description,"
                "current_version,created_by) VALUES (?,?,'firewall_baseline',?,1,?)");
            char *tnp = template_name;
            char *desc = (char *)"threat-intel feed";
            if (ins && db_stmt_exec(ins, 1, &tid, 2, tnp, 2, desc, 1, &uid) == 0) {
                template_id = (int)mysql_stmt_insert_id(ins);
            }
            if (ins) db_stmt_close(ins);
        }
        if (template_id > 0) {
            MYSQL_STMT *ver = db_prepare(conn,
                "INSERT INTO policy_template_versions (template_id,version,payload,"
                "checksum,created_by) VALUES (?,?,?,?,?)");
            char *checksum_p = checksum;
            if (ver && db_stmt_exec(ver, 1, &template_id, 1, &template_version,
                                    2, payload_str, 2, checksum_p, 1, &uid) == 0) {
                if (template_version == 1) {
                    ok = 1; /* template insert already set current_version=1 */
                } else {
                    MYSQL_STMT *upd = db_prepare(conn,
                        "UPDATE policy_templates SET current_version=? WHERE id=?");
                    ok = (upd && db_stmt_exec(upd, 1, &template_version, 1, &template_id) == 0);
                    if (upd) db_stmt_close(upd);
                }
            }
            if (ver) db_stmt_close(ver);
        }
        if (ok) db_commit(conn); else db_rollback(conn);
    }
    free(payload_str);
    json_free(doc);
    if (!ok || template_id <= 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot version feed template");
    }

    int auto_rollback = json_get_bool(req->json, "auto_rollback", 0) ? 1 : 0;
    int rollout_id = 0;
    char rerr[256] = "";
    int rrc = rollout_create_for_group(pool, tid, template_id, group_id, canary,
                                       mode, batch_size, max_failures,
                                       auto_rollback, uid,
                                       &rollout_id, rerr, sizeof(rerr));
    db_pool_release(pool, conn);
    if (rrc != 0) {
        return http_response_text(res, rrc == -1 && strstr(rerr, "not found") ? 404 : 500,
                                  rerr[0] ? rerr : "Cannot create rollout");
    }

    json_value_t *obj = json_object();
    json_object_set(obj, "rollout_id", json_number(rollout_id));
    json_object_set(obj, "template_id", json_number(template_id));
    json_object_set(obj, "template_version", json_number(template_version));
    json_object_set(obj, "revision", json_number(current_rev));
    return http_response_json(res, 201, obj);
}

/* ---------- tenant never-block allowlist ---------- */

static int handle_feed_allowlists_list(http_request_t *req, http_response_t *res,
                                       void *ud) {
    db_pool_t *pool = ud;
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,cidr,created_at FROM threat_feed_allowlists "
        "WHERE tenant_id=? ORDER BY id");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        return http_response_text(res, 500, "DB query failed");
    }
    if (nftmc_list_result_apply(rows, &opts) != 0) {
        json_free(rows);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, rows);
}

static int handle_feed_allowlists_create(http_request_t *req, http_response_t *res,
                                         void *ud) {
    db_pool_t *pool = ud;
    if (!req->json || req->json->type != JSON_OBJECT)
        return http_response_text(res, 400, "Invalid JSON");
    const char *cidr = json_get_string(req->json, "cidr", "");
    char norm[64];
    if (feed_allowlist_normalize(cidr, norm, sizeof(norm)) != 0)
        return http_response_text(res, 400, "invalid cidr");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *ins = db_prepare(conn,
        "INSERT INTO threat_feed_allowlists (tenant_id,cidr) VALUES (?,?)");
    int rc = -1, dup = 0;
    long long new_id = 0;
    if (ins) {
        char *np = norm;
        rc = db_stmt_exec(ins, 1, &tid, 2, np);
        if (rc == 0) new_id = (long long)mysql_stmt_insert_id(ins);
        else if (mysql_stmt_errno(ins) == 1062) dup = 1;
        db_stmt_close(ins);
    }
    db_pool_release(pool, conn);
    if (rc != 0) {
        return http_response_text(res, dup ? 409 : 500,
                                  dup ? "Allowlist entry already exists" : "DB insert failed");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number((double)new_id));
    json_object_set(obj, "cidr", json_string(norm));
    return http_response_json(res, 201, obj);
}

static int handle_feed_allowlists_delete(http_request_t *req, http_response_t *res,
                                         void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (parse_id(req->route_params[0], &id) != 0)
        return http_response_text(res, 400, "Invalid ID");
    int tid = get_tenant_id(req);
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "DELETE FROM threat_feed_allowlists WHERE id=? AND tenant_id=?");
    int rc = stmt ? db_stmt_exec(stmt, 1, &id, 1, &tid) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB delete failed");
    return http_response_empty(res, 204);
}

int feeds_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/feeds", handle_feeds_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/feeds", handle_feeds_create, pool);
    /* Literal sub-resources must be registered before the /feeds/{id} catch. */
    http_server_add_route(srv, "GET", "/api/v1/feeds/allowlists",
                          handle_feed_allowlists_list, pool);
    http_server_add_route(srv, "POST", "/api/v1/feeds/allowlists",
                          handle_feed_allowlists_create, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/feeds/allowlists/{id}",
                          handle_feed_allowlists_delete, pool);
    http_server_add_route(srv, "GET", "/api/v1/feeds/{id}", handle_feeds_get, pool);
    http_server_add_route(srv, "PUT", "/api/v1/feeds/{id}", handle_feeds_update, pool);
    http_server_add_route(srv, "DELETE", "/api/v1/feeds/{id}", handle_feeds_delete, pool);
    http_server_add_route(srv, "POST", "/api/v1/feeds/{id}/fetch", handle_feeds_fetch, pool);
    http_server_add_route(srv, "GET", "/api/v1/feeds/{id}/revisions",
                          handle_feed_revisions_list, pool);
    http_server_add_route(srv, "GET", "/api/v1/feeds/{id}/revisions/{rev}",
                          handle_feed_revision_get, pool);
    http_server_add_route(srv, "POST", "/api/v1/feeds/{id}/rollback",
                          handle_feed_rollback, pool);
    http_server_add_route(srv, "POST", "/api/v1/feeds/{id}/apply",
                          handle_feed_apply, pool);
    return 0;
}

int feeds_init(db_pool_t *pool) { (void)pool; return 0; }
void feeds_shutdown(void) {}
