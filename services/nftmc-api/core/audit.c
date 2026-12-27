/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "audit.h"
#include "nftmc_json.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

int audit_should_log(const char *method) {
    return method &&
           (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 ||
            strcmp(method, "PATCH") == 0 || strcmp(method, "DELETE") == 0);
}

static const char *next_segment(const char **p, char *out, size_t cap) {
    if (!p || !*p || !out || cap == 0) return NULL;
    while (**p == '/') (*p)++;
    if (!**p) { out[0] = '\0'; return NULL; }
    const char *start = *p;
    while (**p && **p != '/') (*p)++;
    size_t len = (size_t)(*p - start);
    if (len >= cap) len = cap - 1;
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

static const char *resource_name(const char *seg) {
    if (strcmp(seg, "tables") == 0) return "table";
    if (strcmp(seg, "chains") == 0) return "chain";
    if (strcmp(seg, "rules") == 0) return "rule";
    if (strcmp(seg, "sets") == 0) return "set";
    if (strcmp(seg, "elements") == 0) return "set_element";
    if (strcmp(seg, "feeds") == 0) return "feed";
    if (strcmp(seg, "allowlists") == 0) return "feed_allowlist";
    if (strcmp(seg, "revisions") == 0) return "feed_revision";
    return NULL;
}

static int all_digits(const char *s) {
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return 0;
    return 1;
}

void audit_describe(const char *method, const char *path,
                    char *action, size_t action_cap,
                    char *target_type, size_t type_cap,
                    char *target_id, size_t id_cap) {
    if (action && action_cap) action[0] = '\0';
    if (target_type && type_cap) target_type[0] = '\0';
    if (target_id && id_cap) target_id[0] = '\0';
    if (!method || !path || !action || !target_type || !target_id) return;

    const char *p = path;
    if (strncmp(p, "/api/v1", 7) == 0) p += 7;

    char seg[64];
    char first[64] = "";
    next_segment(&p, first, sizeof(first));

    if (strcmp(first, "auth") == 0) {
        char second[64] = "";
        next_segment(&p, second, sizeof(second));
        snprintf(action, action_cap, "%s", second[0] ? second : "auth");
        snprintf(target_type, type_cap, "auth");
        return;
    }

    if (strcmp(first, "firewall") == 0) {
        char last_res[32] = "firewall";
        char last_id[64] = "";
        while (next_segment(&p, seg, sizeof(seg))) {
            if (strcmp(seg, "apply") == 0 || strcmp(seg, "backup") == 0 ||
                strcmp(seg, "restore") == 0 || strcmp(seg, "import") == 0 ||
                strcmp(seg, "export") == 0) {
                snprintf(action, action_cap, "%s", seg);
                snprintf(target_type, type_cap, "firewall");
                return;
            }
            const char *res = resource_name(seg);
            if (res) snprintf(last_res, sizeof(last_res), "%s", res);
            else if (all_digits(seg)) snprintf(last_id, sizeof(last_id), "%s", seg);
        }
        snprintf(target_type, type_cap, "%s", last_res);
        snprintf(target_id, id_cap, "%s", last_id);
    } else if (strcmp(first, "users") == 0) {
        snprintf(target_type, type_cap, "user");
        char second[64] = "";
        next_segment(&p, second, sizeof(second));
        if (all_digits(second)) snprintf(target_id, id_cap, "%s", second);
    } else if (strcmp(first, "audit") == 0) {
        snprintf(target_type, type_cap, "audit");
    } else if (strcmp(first, "feeds") == 0) {
        /* Threat-intel feeds: track the last named sub-resource and numeric id. */
        char last_res[32] = "feed";
        char last_id[64] = "";
        while (next_segment(&p, seg, sizeof(seg))) {
            const char *res = resource_name(seg);
            if (res) snprintf(last_res, sizeof(last_res), "%s", res);
            else if (all_digits(seg)) snprintf(last_id, sizeof(last_id), "%s", seg);
        }
        snprintf(target_type, type_cap, "%s", last_res);
        snprintf(target_id, id_cap, "%s", last_id);
    } else {
        snprintf(target_type, type_cap, "%s", first[0] ? first : "api");
    }

    if (strcmp(method, "POST") == 0) snprintf(action, action_cap, "create");
    else if (strcmp(method, "PUT") == 0 || strcmp(method, "PATCH") == 0) snprintf(action, action_cap, "update");
    else if (strcmp(method, "DELETE") == 0) snprintf(action, action_cap, "delete");
    else snprintf(action, action_cap, "%s", method);
}

const char *request_client_ip(http_request_t *req) {
    static _Thread_local char buf[46];
    const char *ip = req ? http_get_header(req, "X-Real-IP") : NULL;
    if (!ip || !*ip) return "local";
    size_t n = strlen(ip);
    if (n == 0 || n > 45) return "local";
    /*
     * Accept genuine IP literals only. The login rate limiter is keyed by
     * this value, so arbitrary tokens (e.g. "a", "1") would let a caller
     * rotate keys and bypass brute-force lockouts.
     */
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip, &a4) != 1 && inet_pton(AF_INET6, ip, &a6) != 1)
        return "local";
    memcpy(buf, ip, n);
    buf[n] = '\0';
    return buf;
}

static void audit_write(db_pool_t *pool, int tenant_id, int user_id,
                        const char *action, const char *target_type,
                        const char *target_id, const char *ip, json_value_t *diff) {
    if (!pool) return;
    char *diff_str = diff ? json_stringify(diff, 0) : NULL;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        free(diff_str);
        syslog(LOG_ERR, "audit: no DB connection; %s entry not recorded",
               action ? action : "?");
        return;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO audit_log (tenant_id,user_id,action,target_type,target_id,ip,diff) "
        "VALUES (?,?,?,?,?,?,?)");
    if (!stmt) {
        /* Audit failures must be visible: a silently dropped entry is a
           compliance gap, so log every one. */
        syslog(LOG_ERR, "audit: INSERT prepare failed for %s (%s); entry not recorded",
               action ? action : "?", mysql_error(conn));
        db_pool_release(pool, conn);
        free(diff_str);
        return;
    }
    const char *a = action, *tt = target_type, *ti = target_id, *ipv = ip;
    int rc = (user_id > 0)
        ? db_stmt_exec(stmt, 1, &tenant_id, 1, &user_id, 2, &a, 2, &tt, 2, &ti, 2, &ipv, 2, &diff_str)
        : db_stmt_exec(stmt, 1, &tenant_id, 0, 2, &a, 2, &tt, 2, &ti, 2, &ipv, 2, &diff_str);
    if (rc != 0) {
        syslog(LOG_ERR, "audit: INSERT failed for %s (%s); entry not recorded",
               action ? action : "?", mysql_stmt_error(stmt));
    }
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
    free(diff_str);
}

void audit_request(http_request_t *req, int status, const char *response_body, void *user_data) {
    db_pool_t *pool = user_data;
    if (!req || !req->method || !req->path) return;
    if (!audit_should_log(req->method)) return;
    /* 401s have no identity; login attempts are audited by the handler. */
    if (!req->session) return;
    if (strcmp(req->path, "/api/v1/auth/login") == 0) return;

    int tenant_id = atoi(json_get_string(req->session, "tenant_id", "1"));
    int user_id = atoi(json_get_string(req->session, "user_id", "0"));

    char action[48], target_type[32], target_id[64];
    audit_describe(req->method, req->path, action, sizeof(action),
                   target_type, sizeof(target_type), target_id, sizeof(target_id));

    json_value_t *diff = json_object();
    json_object_set(diff, "status", json_number(status));
    json_object_set(diff, "method", json_string(req->method));
    json_object_set(diff, "path", json_string(req->path));
    /* A node accepts proxied calls as the cluster service identity; keep the
       real actor and origin visible in the node's audit trail. */
    const char *session_user = json_get_string(req->session, "username", "");
    const char *actor = http_get_header(req, "X-Nftmc-Actor");
    const char *via_server = http_get_header(req, "X-Nftmc-Server");
    if (actor && *actor && strcmp(session_user, "cluster-main") == 0) {
        json_object_set(diff, "actor", json_string(actor));
        if (via_server && *via_server) json_object_set(diff, "via_server", json_string(via_server));
    }
    if (status >= 400 && response_body && *response_body) {
        char err[256];
        snprintf(err, sizeof(err), "%.255s", response_body);
        json_object_set(diff, "error", json_string(err));
    }
    audit_write(pool, tenant_id, user_id, action, target_type, target_id,
                request_client_ip(req), diff);
    json_free(diff);
}

void audit_login_attempt(db_pool_t *pool, http_request_t *req, const char *username,
                         int user_id, int tenant_id, int status) {
    json_value_t *diff = json_object();
    json_object_set(diff, "status", json_number(status));
    json_object_set(diff, "username", json_string(username ? username : ""));
    audit_write(pool, tenant_id > 0 ? tenant_id : 1, user_id, "login", "auth", "",
                request_client_ip(req), diff);
    json_free(diff);
}
