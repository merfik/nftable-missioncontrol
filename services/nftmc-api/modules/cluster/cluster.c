/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "cluster.h"
#include "breaker.h"
#include "nftmc_json.h"
#include "nftmc_sha256.h"
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    pthread_mutex_t mutex;
    int enabled;
    int health_interval;
    int timeout_ms;
    int max_servers;
    char cert_dir[CLUSTER_CERT_DIR_MAX + 1];
} cluster_config_t;

static cluster_config_t g_cfg = {
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .enabled = 1,
    .health_interval = 30,
    .timeout_ms = 3000,
    .max_servers = 64,
    .cert_dir = "/etc/nftmc/cluster",
};

static pthread_t g_health_thread;
static atomic_int g_health_started = 0;
static atomic_int g_stop = 0;

/* Per-node circuit breaker: one slow or dead node must not tie up requests. */
static breaker_table_t g_breaker;
static pthread_mutex_t g_breaker_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_breaker_ready = 0;
static atomic_ulong g_metric_requests = 0;
static atomic_ulong g_metric_timeouts = 0;
static atomic_ulong g_metric_breaker_open = 0;

void cluster_configure_breaker(int failure_threshold, int cooldown_seconds,
                               int max_in_flight) {
    pthread_mutex_lock(&g_breaker_mutex);
    breaker_table_init(&g_breaker, failure_threshold, cooldown_seconds, max_in_flight);
    g_breaker_ready = 1;
    pthread_mutex_unlock(&g_breaker_mutex);
}

static void ensure_breaker_locked(void) {
    if (!g_breaker_ready) {
        breaker_table_init(&g_breaker, 3, 30, 2);
        g_breaker_ready = 1;
    }
}

int cluster_request_begin(int server_id) {
    if (server_id <= 0) return 0;
    atomic_fetch_add_explicit(&g_metric_requests, 1, memory_order_relaxed);
    pthread_mutex_lock(&g_breaker_mutex);
    ensure_breaker_locked();
    int rc = breaker_acquire(&g_breaker, server_id, time(NULL));
    pthread_mutex_unlock(&g_breaker_mutex);
    if (rc == BREAKER_OPEN)
        atomic_fetch_add_explicit(&g_metric_breaker_open, 1, memory_order_relaxed);
    return rc;
}

void cluster_request_end(int server_id, int success) {
    if (server_id <= 0) return;
    pthread_mutex_lock(&g_breaker_mutex);
    ensure_breaker_locked();
    breaker_release(&g_breaker, server_id, time(NULL), success);
    pthread_mutex_unlock(&g_breaker_mutex);
}

void cluster_note_timeout(void) {
    atomic_fetch_add_explicit(&g_metric_timeouts, 1, memory_order_relaxed);
}

unsigned long cluster_metric_requests(void) {
    return atomic_load_explicit(&g_metric_requests, memory_order_relaxed);
}

unsigned long cluster_metric_timeouts(void) {
    return atomic_load_explicit(&g_metric_timeouts, memory_order_relaxed);
}

unsigned long cluster_metric_breaker_open(void) {
    return atomic_load_explicit(&g_metric_breaker_open, memory_order_relaxed);
}

void cluster_configure(int enabled, int health_interval, int timeout_ms,
                       int max_servers, const char *cert_dir) {
    pthread_mutex_lock(&g_cfg.mutex);
    g_cfg.enabled = enabled ? 1 : 0;
    if (health_interval > 0) g_cfg.health_interval = health_interval;
    if (timeout_ms > 0) g_cfg.timeout_ms = timeout_ms;
    if (max_servers > 0 && max_servers <= 1024) g_cfg.max_servers = max_servers;
    if (cert_dir && *cert_dir) snprintf(g_cfg.cert_dir, sizeof(g_cfg.cert_dir), "%s", cert_dir);
    pthread_mutex_unlock(&g_cfg.mutex);
}

const char *cluster_cert_dir(void) {
    return g_cfg.cert_dir;
}

int cluster_timeout_ms(void) {
    return g_cfg.timeout_ms;
}

int cluster_max_servers(void) {
    return g_cfg.max_servers;
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void cluster_tls_opts(const cluster_server_t *server, nftmc_http_opts_t *opts) {
    static _Thread_local char cert_path[PATH_MAX];
    static _Thread_local char key_path[PATH_MAX];
    static _Thread_local char ca_path[PATH_MAX];
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->verify = server ? server->tls_verify : 1;
    opts->timeout_ms = cluster_timeout_ms();
    opts->pin_sha256 = (server && server->cert_fingerprint[0]) ? server->cert_fingerprint : NULL;
    /* Fail closed: disabling TLS verification without a certificate pin would
       leave node traffic encrypted but unauthenticated (MITM). */
    if (!opts->verify && !opts->pin_sha256) opts->verify = 1;
    if (!server) return;

    snprintf(cert_path, sizeof(cert_path), "%s/%d.crt", cluster_cert_dir(), server->id);
    snprintf(key_path, sizeof(key_path), "%s/%d.key", cluster_cert_dir(), server->id);
    snprintf(ca_path, sizeof(ca_path), "%s/ca.crt", cluster_cert_dir());
    if (access(cert_path, R_OK) == 0 && access(key_path, R_OK) == 0) {
        opts->client_cert = cert_path;
        opts->client_key = key_path;
    }
    if (access(ca_path, R_OK) == 0) opts->ca_file = ca_path;
}

int cluster_node_request(db_pool_t *pool, int tenant_id, int server_id,
                         const char *method, const char *suffix,
                         const char *query, const char *extra_headers,
                         const void *body, size_t body_len,
                         nftmc_http_response_t *out, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!pool || !out || !method || !suffix) return -1;
    memset(out, 0, sizeof(*out));

    cluster_server_t s;
    if (cluster_get_server(pool, tenant_id, server_id, &s) != 0) {
        if (err && errcap) snprintf(err, errcap, "server not found");
        return -1;
    }
    if (!cluster_proxy_suffix_valid(suffix)) {
        if (err && errcap) snprintf(err, errcap, "path not allowed");
        return -1;
    }
    char target[2048];
    if (cluster_proxy_target(s.endpoint, suffix, query, target, sizeof(target)) != 0) {
        if (err && errcap) snprintf(err, errcap, "invalid proxy target");
        return -1;
    }

    int begin = cluster_request_begin(s.id);
    if (begin != 0) {
        if (err && errcap) snprintf(err, errcap, "node circuit open");
        return -1;
    }
    nftmc_http_opts_t opts;
    cluster_tls_opts(&s, &opts);
    long long t0 = now_ms();
    int rc = nftmc_http_request(target, method, extra_headers, body, body_len,
                                &opts, out, err, errcap);
    long long elapsed = now_ms() - t0;
    cluster_request_end(s.id, rc == 0);
    if (rc != 0 && elapsed >= cluster_timeout_ms()) cluster_note_timeout();
    return rc;
}

int cluster_node_checksum(db_pool_t *pool, int tenant_id, int server_id,
                          char *out, size_t cap) {
    if (!out || cap < 65) return -1;
    nftmc_http_response_t r;
    char err[160];
    if (cluster_node_request(pool, tenant_id, server_id, "GET", "firewall/export",
                             NULL, NULL, NULL, 0, &r, err, sizeof(err)) != 0) {
        return -1;
    }
    if (r.status < 200 || r.status >= 300) {
        nftmc_http_response_free(&r);
        return -1;
    }
    int rc = nftmc_sha256_hex(r.body ? r.body : "", r.body_len, out, cap);
    nftmc_http_response_free(&r);
    return rc;
}

static void copy_json_str(char *dst, size_t cap, json_value_t *obj, const char *key) {
    const char *v = json_get_string(obj, key, "");
    while (v && *v == ' ') v++;
    snprintf(dst, cap, "%s", v ? v : "");
}

int cluster_get_server(db_pool_t *pool, int tenant_id, int id, cluster_server_t *out) {
    if (!pool || !out || id <= 0) return -1;
    memset(out, 0, sizeof(*out));
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,endpoint,cert_fingerprint,role,priority,tls_verify,enabled "
        "FROM servers WHERE id=? AND tenant_id=? AND enabled=1");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        return -1;
    }
    out->id = (int)json_get_number(row, "id", 0);
    out->tenant_id = (int)json_get_number(row, "tenant_id", 0);
    copy_json_str(out->name, sizeof(out->name), row, "name");
    copy_json_str(out->endpoint, sizeof(out->endpoint), row, "endpoint");
    copy_json_str(out->cert_fingerprint, sizeof(out->cert_fingerprint), row, "cert_fingerprint");
    copy_json_str(out->role, sizeof(out->role), row, "role");
    out->priority = (int)json_get_number(row, "priority", 100);
    out->tls_verify = atoi(json_get_string(row, "tls_verify", "1")) != 0;
    out->enabled = atoi(json_get_string(row, "enabled", "1")) != 0;
    json_free(row);
    return out->id > 0 ? 0 : -1;
}

int cluster_probe(const cluster_server_t *server, int *status, int *latency_ms,
                  char *err, size_t errcap) {
    if (status) *status = 0;
    if (latency_ms) *latency_ms = -1;
    if (err && errcap) err[0] = '\0';
    if (!server || !server->endpoint[0]) return -1;

    int begin = cluster_request_begin(server->id);
    if (begin != 0) {
        if (err && errcap) snprintf(err, errcap, "node circuit open");
        return -1;
    }

    char url[512];
    snprintf(url, sizeof(url), "%s/api/v1/health", server->endpoint);

    nftmc_http_opts_t opts;
    cluster_tls_opts(server, &opts);
    nftmc_http_response_t res;
    char local_err[160];
    long long t0 = now_ms();
    int rc = nftmc_http_request(url, "GET", NULL, NULL, 0, &opts, &res,
                                local_err, sizeof(local_err));
    long long elapsed = now_ms() - t0;
    if (latency_ms) *latency_ms = (int)(elapsed > INT_MAX ? INT_MAX : elapsed);
    if (rc != 0 && elapsed >= cluster_timeout_ms()) cluster_note_timeout();
    cluster_request_end(server->id, rc == 0);
    if (rc != 0) {
        if (status) *status = 0;
        if (err && errcap) snprintf(err, errcap, "%s", local_err);
        nftmc_http_response_free(&res);
        return -1;
    }
    if (status) *status = res.status;
    if (res.status < 200 || res.status >= 300) {
        if (err && errcap) snprintf(err, errcap, "node health returned HTTP %d", res.status);
        nftmc_http_response_free(&res);
        return -1;
    }
    nftmc_http_response_free(&res);
    return 0;
}

typedef struct {
    int id;
    int status;
    int latency;
    char err[160];
} probe_result_t;

static void health_update(db_pool_t *pool, probe_result_t *r, int count) {
    if (count <= 0) return;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE servers SET status=?, last_seen=IF(?='online',NOW(),last_seen), "
        "last_error=?, latency_ms=? WHERE id=?");
    if (!stmt) { db_pool_release(pool, conn); return; }
    for (int i = 0; i < count; i++) {
        if (r[i].id <= 0) continue;
        char status[16];
        snprintf(status, sizeof(status), "%s",
                 r[i].status == 200 ? "online" : (r[i].status > 0 ? "degraded" : "offline"));
        char *sp = status;
        char *ep = r[i].err;
        int lat = r[i].latency;
        int id = r[i].id;
        db_stmt_exec(stmt, 2, &sp, 2, &sp, 2, &ep, 1, &lat, 1, &id);
    }
    db_stmt_close(stmt);
    db_pool_release(pool, conn);
}

typedef struct {
    json_value_t *rows;
    probe_result_t *results;
    size_t count;
    _Atomic size_t next;
} probe_ctx_t;

static void probe_one(json_value_t *row, probe_result_t *out) {
    if (!row || row->type != JSON_OBJECT) return;
    cluster_server_t s;
    memset(&s, 0, sizeof(s));
    s.id = (int)json_get_number(row, "id", 0);
    s.tenant_id = (int)json_get_number(row, "tenant_id", 0);
    copy_json_str(s.name, sizeof(s.name), row, "name");
    copy_json_str(s.endpoint, sizeof(s.endpoint), row, "endpoint");
    copy_json_str(s.cert_fingerprint, sizeof(s.cert_fingerprint), row, "cert_fingerprint");
    s.tls_verify = atoi(json_get_string(row, "tls_verify", "1")) != 0;
    if (s.id <= 0) return;
    int http_status = 0;
    int latency = -1;
    char err[160] = "";
    (void)cluster_probe(&s, &http_status, &latency, err, sizeof(err));
    out->id = s.id;
    out->status = http_status;
    out->latency = latency;
    snprintf(out->err, sizeof(out->err), "%s", err);
}

static void *probe_worker(void *arg) {
    probe_ctx_t *ctx = arg;
    for (;;) {
        if (atomic_load(&g_stop)) break;
        size_t i = atomic_fetch_add_explicit(&ctx->next, 1, memory_order_relaxed);
        if (i >= ctx->count) break;
        probe_one(ctx->rows->data.array.items[i], &ctx->results[i]);
    }
    return NULL;
}

#define PROBE_THREADS 4

static void health_run_once(db_pool_t *pool) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    json_value_t *rows = NULL;
    int rc = db_query(conn,
        "SELECT id,tenant_id,name,endpoint,cert_fingerprint,tls_verify "
        "FROM servers WHERE enabled=1", &rows);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) { json_free(rows); return; }

    size_t count = rows->data.array.count;
    probe_result_t *results = calloc(count ? count : 1, sizeof(*results));
    if (!results) { json_free(rows); return; }

    probe_ctx_t ctx = { .rows = rows, .results = results, .count = count };
    atomic_init(&ctx.next, 0);
    pthread_t tids[PROBE_THREADS];
    size_t started = 0;
    size_t want = count < PROBE_THREADS ? count : PROBE_THREADS;
    for (size_t i = 0; i < want; i++) {
        if (pthread_create(&tids[started], NULL, probe_worker, &ctx) != 0) break;
        started++;
    }
    if (started == 0) probe_worker(&ctx);
    for (size_t i = 0; i < started; i++) pthread_join(tids[i], NULL);

    health_update(pool, results, (int)count);
    free(results);
    json_free(rows);
}

static void *health_thread(void *arg) {
    db_pool_t *pool = arg;
    /* Shutdown signals belong to the main thread; joining ourselves would
       deadlock if the handler ran here. */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    while (!atomic_load(&g_stop)) {
        int interval;
        pthread_mutex_lock(&g_cfg.mutex);
        interval = g_cfg.health_interval;
        int enabled = g_cfg.enabled;
        pthread_mutex_unlock(&g_cfg.mutex);
        if (!enabled) break;

        for (int slept = 0; slept < interval && !atomic_load(&g_stop); slept++) {
            sleep(1);
        }
        if (atomic_load(&g_stop)) break;
        health_run_once(pool);
    }
    return NULL;
}

int cluster_init(db_pool_t *pool) {
    pthread_mutex_lock(&g_cfg.mutex);
    int enabled = g_cfg.enabled;
    pthread_mutex_unlock(&g_cfg.mutex);
    if (!enabled || !pool) return 0;
    atomic_store(&g_stop, 0);
    if (pthread_create(&g_health_thread, NULL, health_thread, pool) != 0) return -1;
    atomic_store(&g_health_started, 1);
    return 0;
}

void cluster_shutdown(void) {
    atomic_store(&g_stop, 1);
    if (atomic_exchange(&g_health_started, 0)) {
        pthread_join(g_health_thread, NULL);
    }
}
