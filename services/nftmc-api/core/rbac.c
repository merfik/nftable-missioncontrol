/* SPDX-License-Identifier: MIT */
#include "rbac.h"
#include "nftmc_json.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FIREWALL_PREFIX "/api/v1/firewall/"
#define CLUSTER_SERVER_PREFIX "/api/v1/cluster/servers/"

/* True when path is exactly prefix, or prefix followed by a '/' segment
   boundary (so "/api/v1/users" never matches "/api/v1/usersXYZ"). */
static int path_under(const char *path, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

int rbac_allowed(const char *role, const char *method, const char *path) {
    if (!role || !method || !path) return 0;

    /* User, audit, metrics and shell access is admin-only, even for reads. */
    if (path_under(path, "/api/v1/users") ||
        path_under(path, "/api/v1/audit") ||
        path_under(path, "/api/v1/metrics") ||
        path_under(path, "/api/v1/terminal")) {
        return strcmp(role, "admin") == 0;
    }

    /* Approval policy management is admin-only (docs/API.md). */
    if (path_under(path, "/api/v1/approval-policies"))
        return strcmp(role, "admin") == 0;

    /* Alert channel targets may embed webhook secrets: admin-only. */
    if (path_under(path, "/api/v1/alert-channels"))
        return strcmp(role, "admin") == 0;

    /* Threat-intel feed configuration can embed fetch credentials: admin-only. */
    if (path_under(path, "/api/v1/feeds"))
        return strcmp(role, "admin") == 0;

    /* Host reconnaissance (services, journal, interfaces, routes, ping/ss/
       conntrack) requires operator or admin. */
    if (path_under(path, "/api/v1/system") ||
        path_under(path, "/api/v1/network") ||
        path_under(path, "/api/v1/diagnostics")) {
        return rbac_role_rank(role) >= rbac_role_rank("operator");
    }

    /* Approval decisions are role-checked by the handler (scoped approvers). */
    if (strncmp(path, "/api/v1/approvals", 17) == 0 &&
        (path[17] == '\0' || path[17] == '/')) {
        if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) return 1;
        if (strstr(path, "/approve") || strstr(path, "/reject")) return 1;
        return strcmp(role, "admin") == 0;
    }

    /*
     * Cluster registry: reads are available to every role, mutations and the
     * terminal are admin-only. Proxied API calls are authorised as if they
     * targeted the local API (so operator/viewer keep their usual powers).
     */
    if (strncmp(path, "/api/v1/cluster/", 16) == 0) {
        if (strstr(path, "/terminal") != NULL) return strcmp(role, "admin") == 0;
        const char *proxy = strstr(path, "/proxy/");
        if (proxy) {
            char inner[512];
            int n = snprintf(inner, sizeof(inner), "/api/v1/%s", proxy + 7);
            if (n < 0 || (size_t)n >= sizeof(inner)) return 0;
            return rbac_allowed(role, method, inner);
        }
        if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) return 1;
        return strcmp(role, "admin") == 0;
    }

    /* Session self-service (list/revoke/logout) is available to every role. */
    if (path_under(path, "/api/v1/auth")) return 1;

    /* Every authenticated role may read. */
    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) return 1;

    if (strcmp(role, "admin") == 0) return 1;

    if (strcmp(role, "operator") == 0) {
        /* Logging out is never privileged. */
        if (strcmp(path, "/api/v1/auth/logout") == 0) return 1;
        /* Firewall CRUD, apply, backup and restore. */
        if (strncmp(path, FIREWALL_PREFIX, strlen(FIREWALL_PREFIX)) == 0) return 1;
    }
    return 0;
}

int rbac_role_rank(const char *role) {
    if (!role) return 0;
    if (strcmp(role, "admin") == 0) return 3;
    if (strcmp(role, "operator") == 0) return 2;
    if (strcmp(role, "viewer") == 0) return 1;
    return 0;
}

const char *rbac_max_role(const char *a, const char *b) {
    return rbac_role_rank(a) >= rbac_role_rank(b) ? a : b;
}

int rbac_path_server_id(const char *path) {
    if (!path || strncmp(path, CLUSTER_SERVER_PREFIX, strlen(CLUSTER_SERVER_PREFIX)) != 0)
        return -1;
    const char *p = path + strlen(CLUSTER_SERVER_PREFIX);
    if (*p < '0' || *p > '9') return -1;
    long v = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        if (v > INT_MAX) return -1;
        p++;
    }
    if (*p != '\0' && *p != '/') return -1;
    return v > 0 ? (int)v : -1;
}

int rbac_effective_role(http_request_t *req, db_pool_t *pool, int server_id,
                        char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    const char *base = (req && req->session)
        ? json_get_string(req->session, "role", "viewer") : "viewer";
    char best[16];
    snprintf(best, sizeof(best), "%s", base ? base : "viewer");
    if (!req || !req->session || !pool || server_id <= 0) {
        snprintf(out, cap, "%s", best);
        return 0;
    }

    int user_id = atoi(json_get_string(req->session, "user_id", "0"));
    int tenant_id = atoi(json_get_string(req->session, "tenant_id", "1"));
    if (user_id <= 0) {
        snprintf(out, cap, "%s", best);
        return 0;
    }

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        snprintf(out, cap, "%s", best);
        return 0;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT DISTINCT rb.role FROM role_bindings rb "
        "WHERE rb.user_id=? AND rb.tenant_id=? AND ("
        "rb.scope_type='global' "
        "OR (rb.scope_type='server' AND rb.scope_id=?) "
        "OR (rb.scope_type='group' AND EXISTS ("
        "  SELECT 1 FROM server_group_members m "
        "  WHERE m.group_id=rb.scope_id AND m.server_id=?)))");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &user_id, 1, &tenant_id,
                                  1, &server_id, 1, &server_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        snprintf(out, cap, "%s", best);
        return 0;
    }

    for (size_t i = 0; i < rows->data.array.count; i++) {
        const char *role = json_get_string(rows->data.array.items[i], "role", NULL);
        if (role && rbac_role_rank(role) > rbac_role_rank(best))
            snprintf(best, sizeof(best), "%s", role);
    }
    snprintf(out, cap, "%s", best);
    json_free(rows);
    return 0;
}

int rbac_access(http_request_t *req, void *user_data) {
    /*
     * No session means a public endpoint (health, login): the auth guard has
     * already rejected every other unauthenticated request.
     */
    if (!req->session) return 0;
    const char *base = json_get_string(req->session, "role", NULL);
    int server_id = rbac_path_server_id(req->path);
    char effective[16];
    if (server_id > 0 && user_data &&
        rbac_effective_role(req, (db_pool_t *)user_data, server_id,
                            effective, sizeof(effective)) == 0) {
        return rbac_allowed(effective, req->method, req->path) ? 0 : -1;
    }
    return rbac_allowed(base, req->method, req->path) ? 0 : -1;
}
