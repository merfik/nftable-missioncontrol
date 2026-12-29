/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nftmc_http.h"
#include "nftmc_db.h"
#include "nftmc_config.h"
#include "nftmc_password.h"
#include "nftmc_totp.h"
#include "auth.h"
#include "audit.h"
#include "rbac.h"
#include "metrics.h"
#include "firewall.h"
#include "dpi.h"
#include "dpi_bridge.h"
#include "network.h"
#include "system.h"
#include "admin.h"
#include "terminal.h"
#include "diagnostics.h"
#include "cluster.h"
#include "policy.h"
#include "approval.h"
#include "alerts.h"
#include "replication.h"
#include "feeds_api.h"
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <syslog.h>

static http_server_t *g_server = NULL;
static db_pool_t *g_db_pool = NULL;
static int g_cleanup_done = 0;
static time_t g_start_time = 0;

static void cleanup_handler(void) {
    if (g_cleanup_done) return;
    g_cleanup_done = 1;
    /* Detach the globals first: a signal during cleanup must not touch a
       server that is being freed. */
    http_server_t *server = g_server;
    g_server = NULL;
    db_pool_t *pool = g_db_pool;
    g_db_pool = NULL;

    /* Stop accepting and join request workers before modules/DB go away. */
    if (server) http_server_stop(server);
    firewall_shutdown();
    network_shutdown();
    system_shutdown();
    users_shutdown();
    audit_shutdown();
    terminal_shutdown();
    alerts_shutdown();
    replication_shutdown();
    cluster_shutdown();
    policy_shutdown();
    approval_shutdown();
    diagnostics_shutdown();
    if (server) http_server_destroy(server);
    if (pool) db_pool_destroy(pool);
    closelog();
}

static volatile sig_atomic_t g_signalled = 0;

static void signal_handler(int sig) {
    (void)sig;
    g_signalled = 1;
    /* Async-signal-safe: wake the accept loop; cleanup runs in main(). */
    http_server_request_stop(g_server);
}

int handle_health(http_request_t *req __attribute__((unused)), http_response_t *res, void *user_data __attribute__((unused))) {
    json_value_t *obj = json_object();
    json_object_set(obj, "status", json_string("ok"));
    json_object_set(obj, "service", json_string("nftmc-api"));
    return http_response_json(res, 200, obj);
}

/* Readiness probe: also verifies that MariaDB is reachable. */
static int handle_health_deep(http_request_t *req __attribute__((unused)),
                              http_response_t *res, void *user_data) {
    db_pool_t *pool = user_data;
    int db_ok = 0;
    MYSQL *conn = pool ? db_pool_acquire(pool) : NULL;
    if (conn) {
        db_ok = mysql_ping(conn) == 0;
        db_pool_release(pool, conn);
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "status", json_string(db_ok ? "ok" : "degraded"));
    json_object_set(obj, "service", json_string("nftmc-api"));
    json_object_set(obj, "db", json_string(db_ok ? "ok" : "unavailable"));
    return http_response_json(res, db_ok ? 200 : 503, obj);
}

static int handle_metrics(http_request_t *req __attribute__((unused)),
                          http_response_t *res, void *user_data __attribute__((unused))) {
    nftmc_metrics_t m = {0};
    http_server_get_stats(g_server, &m.http);
    m.uptime_seconds = g_start_time ? (unsigned long)(time(NULL) - g_start_time) : 0;
    m.login_failures = auth_metric_login_failures();
    m.login_rate_limited = auth_metric_login_rate_limited();
    m.cert_logins = auth_metric_cert_logins();
    m.cluster_proxy_requests = cluster_metric_requests();
    m.cluster_proxy_timeouts = cluster_metric_timeouts();
    m.cluster_breaker_open = cluster_metric_breaker_open();
    char body[4096];
    if (metrics_render(&m, body, sizeof(body)) != 0) {
        return http_response_text(res, 500, "metrics rendering failed");
    }
    return http_response_text(res, 200, body);
}

#ifndef NFTMC_VERSION
#define NFTMC_VERSION "unknown"
#endif

int main(int argc, char *argv[]) {
    /* Admin utilities, usable without starting the service. */
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0)) {
        printf("nftmc-api %s\n", NFTMC_VERSION);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--hash-password") == 0) {
        char hash[256];
        if (nftmc_password_hash(argv[2], hash, sizeof(hash)) != 0) return 1;
        printf("%s\n", hash);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--hash-password-stdin") == 0) {
        /* Password on stdin: keeps it out of the process arguments (visible
           to local users via /proc/<pid>/cmdline). */
        char pw[256];
        if (!fgets(pw, sizeof(pw), stdin)) return 1;
        size_t l = strlen(pw);
        while (l && (pw[l - 1] == '\n' || pw[l - 1] == '\r')) pw[--l] = '\0';
        char hash[256];
        if (nftmc_password_hash(pw, hash, sizeof(hash)) != 0) return 1;
        printf("%s\n", hash);
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "--check-password") == 0) {
        return nftmc_password_verify(argv[2], argv[3]) == 0 ? 0 : 1;
    }
    if (argc >= 3 && strcmp(argv[1], "--check-password-stdin") == 0) {
        char pw[256];
        if (!fgets(pw, sizeof(pw), stdin)) return 1;
        size_t l = strlen(pw);
        while (l && (pw[l - 1] == '\n' || pw[l - 1] == '\r')) pw[--l] = '\0';
        return nftmc_password_verify(pw, argv[2]) == 0 ? 0 : 1;
    }
    if (argc >= 3 && strcmp(argv[1], "--totp") == 0) {
        unsigned char secret[64];
        size_t secret_len = 0;
        char code[NFTMC_TOTP_DIGITS + 1];
        if (nftmc_base32_decode(argv[2], secret, sizeof(secret), &secret_len) != 0) {
            fprintf(stderr, "Invalid base32 secret\n");
            return 1;
        }
        if (nftmc_totp_code(secret, secret_len, (uint64_t)time(NULL), code) != 0) return 1;
        printf("%s\n", code);
        return 0;
    }

    if (argc >= 5 && strcmp(argv[1], "--audit-verify") == 0) {
        char err[256] = "";
        if (audit_verify_file(argv[2], argv[3], argv[4], err, sizeof(err)) != 0) {
            fprintf(stderr, "audit verify failed: %s\n", err);
            return 1;
        }
        printf("audit signature OK\n");
        return 0;
    }

    g_start_time = time(NULL);
    atexit(cleanup_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    /* A worker writing to a closed socket must not kill the process. */
    signal(SIGPIPE, SIG_IGN);

    openlog("nftmc-api", LOG_PID | LOG_NDELAY, LOG_DAEMON);

    /* Allow an alternate config for tests/development without touching the
       production configuration at /etc/nftmc/api.conf. */
    const char *config_path = getenv("NFTMC_CONFIG");
    if (!config_path && argc > 1) config_path = argv[1];
    if (!config_path) config_path = "/etc/nftmc/api.conf";

    config_t *cfg = config_load(config_path);
    if (!cfg) syslog(LOG_WARNING, "Config %s not readable; using defaults", config_path);
    const char *socket_path = config_get_string(cfg, "socket", "/run/nftmc/nftmc.sock");
    const char *db_socket = config_get_string(cfg, "db_socket", "/run/mysqld/mysqld.sock");
    const char *db_name = config_get_string(cfg, "db_name", "nftmc");
    int pool_size = config_get_int(cfg, "db_pool", 4);
    auth_set_mtls_enabled(config_get_bool(cfg, "mtls_enabled", 0));
    terminal_configure(config_get_int(cfg, "terminal_max", 8),
                       config_get_int(cfg, "terminal_max_per_user", 2),
                       config_get_int(cfg, "terminal_idle_seconds", 900));
    cluster_configure(config_get_bool(cfg, "cluster_enabled", 1),
                      config_get_int(cfg, "cluster_health_interval", 30),
                      config_get_int(cfg, "cluster_timeout_ms", 3000),
                      config_get_int(cfg, "cluster_max_servers", 64),
                      config_get_string(cfg, "cluster_cert_dir", "/etc/nftmc/cluster"));
    cluster_configure_breaker(config_get_int(cfg, "cluster_breaker_threshold", 3),
                              config_get_int(cfg, "cluster_breaker_cooldown", 30),
                              config_get_int(cfg, "cluster_max_inflight", 2));
    alerts_configure(config_get_bool(cfg, "alerts_enabled", 1),
                     config_get_int(cfg, "alerts_check_interval", 60),
                     config_get_int(cfg, "alerts_cert_interval", 21600),
                     config_get_int(cfg, "alerts_drift_interval", 300));
    dpi_gate_configure(config_get_string(cfg, "dpi_control_socket",
                                         NFTMC_DPI_GATE_DEFAULT_SOCKET),
                       config_get_int(cfg, "dpi_proto_min",
                                      NFTMC_DPI_PROTO_MIN_DEFAULT),
                       config_get_int(cfg, "dpi_probe_timeout_ms",
                                      NFTMC_DPI_PROBE_TIMEOUT_MS));

    g_db_pool = db_pool_create(db_socket, db_name, pool_size);
    if (!g_db_pool) {
        syslog(LOG_ERR, "Failed to create DB pool");
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--audit-backfill") == 0) {
            char err[256] = "";
            if (audit_backfill(g_db_pool, err, sizeof(err)) != 0) {
                fprintf(stderr, "audit_backfill failed: %s\n", err);
                return 1;
            }
            printf("audit_backfill: %s row(s) chained\n", err);
            return 0;
        }
    }

    /* DPI bridge (ROADMAP-2.0 Milestone 2): resident session to the
       nftmc-dpi daemon — heartbeats (liveness) + quarantine events into the
       system-owned sets. Fails soft; the API keeps running without it. */
    dpi_bridge_config_t dpi_bc = {
        .pool = g_db_pool,
        .socket_path = config_get_string(cfg, "dpi_control_socket",
                                         NFTMC_DPI_GATE_DEFAULT_SOCKET),
        .quarantine_table = config_get_string(cfg, "dpi_quarantine_table", ""),
        .quarantine_timeout = config_get_int(cfg, "dpi_quarantine_timeout",
                                             3600),
    };
    if (dpi_bridge_start(&dpi_bc) != 0)
        syslog(LOG_WARNING, "Failed to start the DPI bridge session thread");

    int backlog = config_get_int(cfg, "backlog", 128);
    g_server = http_server_create(socket_path, backlog);
    if (!g_server) {
        syslog(LOG_ERR, "Failed to create HTTP server");
        return 1;
    }
    http_server_set_workers(g_server,
                            config_get_int(cfg, "http_workers", 8),
                            config_get_int(cfg, "http_queue", 128));

    http_server_add_route(g_server, "GET", "/api/v1/health", handle_health, NULL);
    http_server_add_route(g_server, "GET", "/api/v1/health/deep", handle_health_deep, g_db_pool);
    http_server_add_route(g_server, "GET", "/api/v1/test", handle_health, NULL);
    http_server_add_route(g_server, "GET", "/api/v1/metrics", handle_metrics, NULL);
    http_server_add_route(g_server, "POST", "/api/v1/auth/login", handle_auth_login, g_db_pool);
    http_server_add_route(g_server, "POST", "/api/v1/auth/logout", handle_auth_logout, g_db_pool);
    http_server_add_route(g_server, "POST", "/api/v1/auth/logout-all", handle_auth_logout_all, g_db_pool);
    http_server_add_route(g_server, "GET", "/api/v1/auth/me", handle_auth_me, g_db_pool);
    http_server_add_route(g_server, "GET", "/api/v1/auth/sessions", handle_auth_sessions, g_db_pool);
    http_server_add_route(g_server, "DELETE", "/api/v1/auth/sessions/{id}", handle_auth_session_revoke, g_db_pool);
    http_server_add_route(g_server, "GET", "/api/v1/auth/mfa", handle_auth_mfa_status, g_db_pool);
    http_server_add_route(g_server, "POST", "/api/v1/auth/mfa/setup", handle_auth_mfa_setup, g_db_pool);
    http_server_add_route(g_server, "POST", "/api/v1/auth/mfa/activate", handle_auth_mfa_activate, g_db_pool);
    http_server_add_route(g_server, "POST", "/api/v1/auth/mfa/disable", handle_auth_mfa_disable, g_db_pool);

    http_server_set_auth(g_server, auth_guard, g_db_pool);
    http_server_set_access(g_server, rbac_access, g_db_pool);
    http_server_set_audit(g_server, audit_request, g_db_pool);

    firewall_init(g_db_pool);
    network_init(g_db_pool);
    system_init(g_db_pool);
    users_init(g_db_pool);
    audit_init(g_db_pool);
    terminal_init(g_db_pool);
    cluster_init(g_db_pool);
    policy_init(g_db_pool);
    approval_init(g_db_pool);
    alerts_init(g_db_pool);
    replication_init(g_db_pool);
    diagnostics_init(g_db_pool);
    feeds_init(g_db_pool);
    firewall_register_routes(g_server, g_db_pool);
    network_register_routes(g_server, g_db_pool);
    system_register_routes(g_server, g_db_pool);
    users_register_routes(g_server, g_db_pool);
    audit_register_routes(g_server, g_db_pool);
    terminal_register_routes(g_server, g_db_pool);
    cluster_register_routes(g_server, g_db_pool);
    policy_register_routes(g_server, g_db_pool);
    approval_register_routes(g_server, g_db_pool);
    alerts_register_routes(g_server, g_db_pool);
    replication_register_routes(g_server, g_db_pool);
    diagnostics_register_routes(g_server, g_db_pool);
    feeds_register_routes(g_server, g_db_pool);

    syslog(LOG_INFO, "nftmc-api listening on %s", socket_path);
    if (g_signalled) {
        cleanup_handler();
        return 0;
    }
    int rc = http_server_run(g_server);
    cleanup_handler();
    return rc;
}
