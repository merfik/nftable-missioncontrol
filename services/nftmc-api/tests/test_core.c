/* SPDX-License-Identifier: MIT */
/* Unit tests for RBAC, the bounded rate limiter and audit field derivation. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "rbac.h"
#include "ratelimit.h"
#include "audit.h"
#include "metrics.h"
#include "nftmc_http.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static void expect_describe(const char *method, const char *path,
                            const char *action, const char *type, const char *id) {
    char a[48], t[32], i[64];
    audit_describe(method, path, a, sizeof(a), t, sizeof(t), i, sizeof(i));
    checks++;
    if (strcmp(a, action) != 0 || strcmp(t, type) != 0 || strcmp(i, id) != 0) {
        printf("FAIL: audit_describe(%s %s) = (%s,%s,%s), expected (%s,%s,%s)\n",
               method, path, a, t, i, action, type, id);
        failures++;
    }
}

int main(void) {
    /* ---- RBAC ---- */
    check(rbac_allowed("viewer", "GET", "/api/v1/firewall/tables") == 1, "viewer GET allowed");
    check(rbac_allowed("viewer", "GET", "/api/v1/network/interfaces") == 0, "viewer network GET denied");
    check(rbac_allowed("operator", "GET", "/api/v1/network/interfaces") == 1, "operator network GET allowed");
    check(rbac_allowed("viewer", "POST", "/api/v1/firewall/tables") == 0, "viewer POST denied");
    check(rbac_allowed("viewer", "DELETE", "/api/v1/firewall/rules/1") == 0, "viewer DELETE denied");
    check(rbac_allowed("operator", "POST", "/api/v1/firewall/tables") == 1, "operator firewall create allowed");
    check(rbac_allowed("operator", "POST", "/api/v1/firewall/apply") == 1, "operator apply allowed");
    check(rbac_allowed("operator", "POST", "/api/v1/firewall/sets/1/elements") == 1, "operator set element create allowed");
    check(rbac_allowed("viewer", "PUT", "/api/v1/firewall/sets/1") == 0, "viewer set update denied");
    check(rbac_allowed("admin", "GET", "/api/v1/feeds") == 1, "admin reads feeds");
    check(rbac_allowed("operator", "GET", "/api/v1/feeds") == 0, "operator cannot read feeds");
    check(rbac_allowed("viewer", "POST", "/api/v1/feeds/1/fetch") == 0, "viewer cannot fetch feeds");
    check(rbac_allowed("operator", "POST", "/api/v1/auth/logout") == 1, "operator logout allowed");
    check(rbac_allowed("operator", "POST", "/api/v1/users") == 0, "operator user management denied");
    check(rbac_allowed("admin", "POST", "/api/v1/users") == 1, "admin user management allowed");
    check(rbac_allowed("admin", "DELETE", "/api/v1/firewall/rules/9") == 1, "admin delete allowed");
    check(rbac_allowed(NULL, "GET", "/api/v1/firewall/tables") == 0, "missing role denied");
    check(rbac_allowed("viewer", NULL, "/api/v1/firewall/tables") == 0, "missing method denied");
    check(rbac_allowed("viewer", "GET", "/api/v1/users") == 0, "viewer cannot list users");
    check(rbac_allowed("operator", "GET", "/api/v1/audit") == 0, "operator cannot read audit");
    check(rbac_allowed("admin", "GET", "/api/v1/users") == 1, "admin can list users");
    check(rbac_allowed("admin", "POST", "/api/v1/users") == 1, "admin can create users");
    check(rbac_allowed("viewer", "POST", "/api/v1/auth/logout-all") == 1, "viewer can manage own sessions");
    check(rbac_allowed("viewer", "DELETE", "/api/v1/auth/sessions/abc") == 1, "viewer can revoke own session");
    check(rbac_allowed("operator", "GET", "/api/v1/metrics") == 0, "operator cannot read metrics");

    /* Sensitive operational reads and policy/channel management gates */
    check(rbac_allowed("viewer", "GET", "/api/v1/system/logs") == 0, "viewer cannot read journal");
    check(rbac_allowed("operator", "GET", "/api/v1/system/logs") == 1, "operator can read journal");
    check(rbac_allowed("viewer", "GET", "/api/v1/diagnostics/sockets") == 0, "viewer cannot read sockets");
    check(rbac_allowed("admin", "GET", "/api/v1/diagnostics/ping") == 1, "admin can ping");
    check(rbac_allowed("viewer", "GET", "/api/v1/alert-channels") == 0, "viewer cannot list channels");
    check(rbac_allowed("admin", "GET", "/api/v1/alert-channels") == 1, "admin can list channels");
    check(rbac_allowed("viewer", "GET", "/api/v1/approval-policies") == 0, "viewer cannot read approval policies");
    check(rbac_allowed("admin", "POST", "/api/v1/approval-policies") == 1, "admin can create approval policies");
    check(rbac_allowed("viewer", "GET", "/api/v1/approvals") == 1, "any role can list approvals");
    /* Prefix boundaries: sibling paths must not inherit admin-only rules. */
    check(rbac_allowed("viewer", "GET", "/api/v1/usersXYZ") == 1, "usersXYZ is not under /users");
    check(rbac_allowed("viewer", "GET", "/api/v1/audit-log-extra") == 1, "audit-log-extra is not under /audit");
    check(rbac_allowed("viewer", "GET", "/api/v1/metricsXYZ") == 1, "metricsXYZ is not under /metrics");

    /* Scoped role helpers */
    check(rbac_role_rank("admin") > rbac_role_rank("operator") &&
          rbac_role_rank("operator") > rbac_role_rank("viewer") &&
          rbac_role_rank("viewer") > rbac_role_rank("bogus"),
          "role ranking order");
    check(strcmp(rbac_max_role("viewer", "operator"), "operator") == 0,
          "max role picks the stronger role");
    check(strcmp(rbac_max_role("admin", "operator"), "admin") == 0,
          "max role keeps admin");
    check(rbac_path_server_id("/api/v1/cluster/servers/12/proxy/firewall/tables") == 12,
          "server id from proxy path");
    check(rbac_path_server_id("/api/v1/cluster/servers/12") == 12,
          "server id from registry path");
    check(rbac_path_server_id("/api/v1/cluster/servers") == -1,
          "no server id for the registry list");
    check(rbac_path_server_id("/api/v1/cluster/servers/abc/terminal") == -1,
          "reject non-numeric server id");
    check(rbac_path_server_id("/api/v1/cluster/servers/0") == -1,
          "reject zero server id");
    check(rbac_path_server_id("/api/v1/firewall/tables") == -1,
          "no server id for local paths");
    check(rbac_allowed("admin", "GET", "/api/v1/metrics") == 1, "admin can read metrics");

    /* Access hook: public endpoints have no session; roles come from the session. */
    {
        http_request_t req;
        memset(&req, 0, sizeof(req));
        req.method = (char *)"POST";
        req.path = (char *)"/api/v1/auth/login";
        check(rbac_access(&req, NULL) == 0, "access hook allows public login");

        json_value_t *session = json_object();
        json_object_set(session, "role", json_string("viewer"));
        req.path = (char *)"/api/v1/firewall/tables";
        req.session = session;
        check(rbac_access(&req, NULL) != 0, "access hook denies viewer mutation");
        json_free(session);
        req.session = NULL;
    }

    /* ---- Rate limiter (fixed-size, time-injected) ---- */
    rate_limiter_t rl;
    rate_limiter_init(&rl);
    const time_t t0 = 1000000;
    const char *ip = "203.0.113.5";

    check(rate_limiter_check(&rl, ip, t0) == 0, "fresh key allowed");
    for (int i = 0; i < RATE_LIMIT_MAX_ATTEMPTS; i++) rate_limiter_fail(&rl, ip, t0);
    check(rate_limiter_check(&rl, ip, t0) == -1, "locked after max attempts");
    check(rate_limiter_check(&rl, ip, t0 + 1) == -1, "still locked");
    check(rate_limiter_check(&rl, "198.51.100.7", t0) == 0, "other key unaffected");
    check(rate_limiter_check(&rl, ip, t0 + RATE_LIMIT_LOCKOUT_SECONDS) == 0, "unlocked after lockout");

    for (int i = 0; i < RATE_LIMIT_MAX_ATTEMPTS - 1; i++) rate_limiter_fail(&rl, "192.0.2.1", t0);
    rate_limiter_success(&rl, "192.0.2.1");
    rate_limiter_fail(&rl, "192.0.2.1", t0);
    check(rate_limiter_check(&rl, "192.0.2.1", t0) == 0, "success resets the counter");

    for (int i = 0; i < RATE_LIMIT_SLOTS * 3; i++) {
        char key[32];
        snprintf(key, sizeof(key), "10.0.%d.%d", i / 250, i % 250);
        rate_limiter_fail(&rl, key, t0 + i);
    }
    check(rate_limiter_used_slots(&rl) <= RATE_LIMIT_SLOTS, "rate limit table stays bounded");

    /* ---- Audit derivation ---- */
    expect_describe("POST", "/api/v1/firewall/tables", "create", "table", "");
    expect_describe("POST", "/api/v1/firewall/tables/3/chains", "create", "chain", "3");
    expect_describe("PUT", "/api/v1/firewall/rules/5", "update", "rule", "5");
    expect_describe("DELETE", "/api/v1/firewall/chains/2", "delete", "chain", "2");
    expect_describe("POST", "/api/v1/firewall/tables/3/sets", "create", "set", "3");
    expect_describe("PUT", "/api/v1/firewall/sets/4", "update", "set", "4");
    expect_describe("POST", "/api/v1/firewall/sets/4/elements", "create", "set_element", "4");
    expect_describe("DELETE", "/api/v1/firewall/sets/4/elements/9", "delete", "set_element", "9");
    expect_describe("POST", "/api/v1/feeds", "create", "feed", "");
    expect_describe("PUT", "/api/v1/feeds/3", "update", "feed", "3");
    expect_describe("POST", "/api/v1/feeds/3/fetch", "create", "feed", "3");
    expect_describe("GET", "/api/v1/feeds/3/revisions", "GET", "feed_revision", "3");
    expect_describe("POST", "/api/v1/feeds/allowlists", "create", "feed_allowlist", "");
    expect_describe("DELETE", "/api/v1/feeds/allowlists/2", "delete", "feed_allowlist", "2");
    expect_describe("POST", "/api/v1/firewall/apply", "apply", "firewall", "");
    expect_describe("POST", "/api/v1/firewall/backup", "backup", "firewall", "");
    expect_describe("POST", "/api/v1/firewall/import", "import", "firewall", "");
    expect_describe("GET", "/api/v1/firewall/export", "export", "firewall", "");
    expect_describe("POST", "/api/v1/auth/logout", "logout", "auth", "");
    expect_describe("POST", "/api/v1/users", "create", "user", "");
    expect_describe("PUT", "/api/v1/users/7", "update", "user", "7");
    expect_describe("DELETE", "/api/v1/users/7", "delete", "user", "7");
    expect_describe("GET", "/api/v1/audit", "GET", "audit", "");

    check(audit_should_log("POST", "/api/v1/x") == 1, "audit POST");
    check(audit_should_log("PUT", "/api/v1/x") == 1, "audit PUT");
    check(audit_should_log("DELETE", "/api/v1/x") == 1, "audit DELETE");
    check(audit_should_log("GET", "/api/v1/metrics") == 0, "no audit unauthenticated metrics GET");
    check(audit_should_log("GET", "/api/v1/terminal") == 1, "audit terminal GET");
    check(audit_should_log("GET", "/api/v1/tables") == 0, "no audit GET tables");
    check(audit_should_log(NULL, "/api/v1/x") == 0, "no audit NULL method");

    /* ---- Client IP extraction ---- */
    {
        http_request_t req;
        memset(&req, 0, sizeof(req));
        char *headers[] = {(char *)"X-Real-IP: 203.0.113.9"};
        req.headers = headers;
        req.header_count = 1;
        check(strcmp(request_client_ip(&req), "203.0.113.9") == 0, "X-Real-IP parsed");

        req.header_count = 0;
        check(strcmp(request_client_ip(&req), "local") == 0, "no header -> local");

        char *bad[] = {(char *)"X-Real-IP: 1.2.3.4; rm -rf /"};
        req.headers = bad;
        req.header_count = 1;
        check(strcmp(request_client_ip(&req), "local") == 0, "invalid X-Real-IP rejected");

        check(strcmp(request_client_ip(NULL), "local") == 0, "NULL request -> local");
    }

    /* ---- Prometheus metrics formatting ---- */
    {
        nftmc_metrics_t m;
        memset(&m, 0, sizeof(m));
        m.http.requests_total = 10;
        m.http.responses_2xx = 7;
        m.http.responses_4xx = 3;
        m.http.auth_rejected = 2;
        m.http.access_denied = 1;
        m.uptime_seconds = 42;
        m.login_failures = 2;
        m.login_rate_limited = 1;
        m.cert_logins = 5;

        char buf[4096];
        check(metrics_render(&m, buf, sizeof(buf)) == 0, "metrics render");
        check(strstr(buf, "nftmc_http_requests_total 10\n") != NULL, "metrics requests line");
        check(strstr(buf, "nftmc_http_responses_total{class=\"2xx\"} 7\n") != NULL, "metrics 2xx line");
        check(strstr(buf, "nftmc_http_auth_rejected_total 2\n") != NULL, "metrics auth rejected line");
        check(strstr(buf, "nftmc_auth_login_failures_total 2\n") != NULL, "metrics login failures line");
        check(strstr(buf, "nftmc_uptime_seconds 42\n") != NULL, "metrics uptime line");

        char tiny[16];
        check(metrics_render(&m, tiny, sizeof(tiny)) == -1, "metrics overflow detected");
        check(metrics_render(NULL, buf, sizeof(buf)) == -1, "metrics NULL rejected");
    }

    /* ---- Audit hash chain (pure helper) ---- */
    {
        char h1[65], h2[65], h3[65], h4[65];
        audit_row_hash(NULL, 1, 1, 1, "create", "table", "", "1.2.3.4", "{}",
                       "2026-01-01 00:00:00", h1, sizeof(h1));
        check(strlen(h1) == 64, "audit row hash length");
        audit_row_hash(NULL, 1, 1, 1, "create", "table", "", "1.2.3.4", "{}",
                       "2026-01-01 00:00:00", h2, sizeof(h2));
        check(strcmp(h1, h2) == 0, "audit row hash deterministic");
        audit_row_hash(NULL, 1, 1, 1, "update", "table", "", "1.2.3.4", "{}",
                       "2026-01-01 00:00:00", h3, sizeof(h3));
        check(strcmp(h1, h3) != 0, "audit hash covers action");
        audit_row_hash(h1, 2, 1, 1, "create", "table", "", "1.2.3.4", "{}",
                       "2026-01-01 00:00:01", h4, sizeof(h4));
        check(strcmp(h1, h4) != 0 && strlen(h4) == 64, "audit hash chains prev");
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
