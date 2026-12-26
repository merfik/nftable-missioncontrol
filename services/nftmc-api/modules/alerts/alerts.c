/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "alerts.h"
#include "cluster.h"
#include "nftmc_json.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define ALERT_QUEUE_DEPTH 128
#define ALERT_TENANT_DEFAULT 1

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    long long ids[ALERT_QUEUE_DEPTH];
    size_t head;
    size_t tail;
    size_t count;
    int shutdown;
} delivery_queue_t;

#define ALERT_MAX_FANOUT 8   /* delivery attempts per event */

static struct {
    db_pool_t *pool;
    pthread_t monitor;
    pthread_t delivery;
    atomic_int stop;
    atomic_int started;
    atomic_long dropped;
    delivery_queue_t queue;
    int enabled;
    int check_interval;
    int cert_interval;
    int drift_interval;
} g_alerts = {
    .stop = 0,
    .started = 0,
    .enabled = 1,
    .check_interval = 60,
    .cert_interval = 21600,
    .drift_interval = 300,
};

void alerts_configure(int enabled, int check_interval, int cert_interval,
                      int drift_interval) {
    g_alerts.enabled = enabled ? 1 : 0;
    if (check_interval > 0) g_alerts.check_interval = check_interval;
    if (cert_interval > 0) g_alerts.cert_interval = cert_interval;
    if (drift_interval > 0) g_alerts.drift_interval = drift_interval;
}

static void block_shutdown_signals(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
}

/* ---------- event queue ---------- */

static void enqueue_event(long long id) {
    /*
     * Non-blocking: a full queue must never stall the monitor thread (node,
     * certificate and drift checks keep running). Events are re-detected on
     * the next check pass, so dropping is safe; the loss is counted and
     * logged instead of blocking.
     */
    pthread_mutex_lock(&g_alerts.queue.mutex);
    if (g_alerts.queue.shutdown) {
        pthread_mutex_unlock(&g_alerts.queue.mutex);
        return;
    }
    if (g_alerts.queue.count == ALERT_QUEUE_DEPTH) {
        pthread_mutex_unlock(&g_alerts.queue.mutex);
        atomic_fetch_add(&g_alerts.dropped, 1);
        syslog(LOG_WARNING, "alert delivery queue full; event %lld dropped", id);
        return;
    }
    g_alerts.queue.ids[g_alerts.queue.tail] = id;
    g_alerts.queue.tail = (g_alerts.queue.tail + 1) % ALERT_QUEUE_DEPTH;
    g_alerts.queue.count++;
    pthread_cond_signal(&g_alerts.queue.not_empty);
    pthread_mutex_unlock(&g_alerts.queue.mutex);
}

/* ---------- event storage ---------- */

static int emit_event(db_pool_t *pool, int tenant_id, const char *event_type,
                      const char *severity, int server_id, const char *dedupe_key,
                      const char *message, json_value_t *details) {
    if (!pool || !event_type || !dedupe_key) return -1;
    char *details_str = details ? json_stringify(details, 0) : NULL;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { free(details_str); return -1; }
    MYSQL_STMT *find = db_prepare(conn,
        "SELECT id,state FROM alert_events WHERE tenant_id=? AND dedupe_key=?");
    char *ep = (char *)event_type, *kp = (char *)dedupe_key;
    json_value_t *row = NULL;
    long long id = 0;
    int was_resolved = 0;
    int should_notify = 0;
    if (find && db_stmt_query_single(find, &row, 1, &tenant_id, 2, &kp) == 0 &&
        row && row->type == JSON_OBJECT) {
        id = atoll(json_get_string(row, "id", "0"));
        was_resolved = strcmp(json_get_string(row, "state", ""), "resolved") == 0;
    }
    json_free(row);
    if (find) db_stmt_close(find);

    char *sp = (char *)severity;
    char *mp = (char *)message;
    if (id > 0) {
        MYSQL_STMT *upd = was_resolved
            ? db_prepare(conn,
                "UPDATE alert_events SET severity=?,message=?,details=?,last_seen=NOW(),"
                "state='open',resolved_at=NULL WHERE id=?")
            : db_prepare(conn,
                "UPDATE alert_events SET severity=?,message=?,details=?,last_seen=NOW() "
                "WHERE id=?");
        if (upd) {
            db_stmt_exec(upd, 2, &sp, 2, &mp, 2, &details_str, 3, &id);
            db_stmt_close(upd);
        }
        if (was_resolved) should_notify = 1;
    } else {
        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO alert_events (tenant_id,event_type,severity,server_id,"
            "dedupe_key,message,details,state) VALUES (?,?,?,?,?,?,?,'open')");
        if (ins) {
            if (server_id <= 0)
                db_stmt_exec(ins, 1, &tenant_id, 2, &ep, 2, &sp, 0,
                             2, &kp, 2, &mp, 2, &details_str);
            else
                db_stmt_exec(ins, 1, &tenant_id, 2, &ep, 2, &sp, 1, &server_id,
                             2, &kp, 2, &mp, 2, &details_str);
            id = (long long)mysql_stmt_insert_id(ins);
            db_stmt_close(ins);
            should_notify = 1;
        }
    }
    db_pool_release(pool, conn);
    free(details_str);
    if (id > 0 && should_notify) enqueue_event(id);
    return 0;
}

static void resolve_event(db_pool_t *pool, int tenant_id, const char *dedupe_key) {
    if (!pool || !dedupe_key) return;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE alert_events SET state='resolved',resolved_at=NOW() "
        "WHERE tenant_id=? AND dedupe_key=? AND state<>'resolved'");
    char *kp = (char *)dedupe_key;
    if (stmt) {
        db_stmt_exec(stmt, 1, &tenant_id, 2, &kp);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

/* ---------- delivery ---------- */

static int deliver_webhook(const char *target, json_value_t *body,
                           int test_mode, char *err, size_t errcap) {
    char *payload = json_stringify(body, 0);
    if (!payload) { snprintf(err, errcap, "cannot serialize webhook body"); return -1; }

    /* SSRF protection: webhooks must be https:// and the host must resolve
       to publicly routable addresses only. The first validated address is
       pinned for the connect so a rebinding answer cannot redirect the
       request elsewhere (TLS/SNI still verify the original hostname). */
    char host[256], path[2048];
    int port = 0, tls = 0;
    if (nftmc_url_parse(target, host, sizeof(host), &port, &tls,
                        path, sizeof(path), err, errcap) != 0) {
        free(payload);
        return -1;
    }
    if (!tls) {
        snprintf(err, errcap, "webhook target must use https://");
        free(payload);
        return -1;
    }
    char pinned_ip[INET6_ADDRSTRLEN];
    if (nftmc_resolve_public_host(host, pinned_ip, sizeof(pinned_ip),
                                  err, errcap) != 0) {
        free(payload);
        return -1;
    }

    nftmc_http_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.verify = 1;
    /* Bounded budget: test probes get a single short attempt so an HTTP
       worker can never be held for the full retry cycle; real deliveries
       get two attempts with a short backoff. */
    opts.timeout_ms = test_mode ? 2000 : 3000;
    opts.connect_ip = pinned_ip;
    int attempts = test_mode ? 1 : 2;
    int rc = -1;
    for (int attempt = 0; attempt < attempts; attempt++) {
        nftmc_http_response_t resp;
        memset(&resp, 0, sizeof(resp));
        char local_err[160] = "";
        rc = nftmc_http_request(target, "POST",
                                "Content-Type: application/json\r\n",
                                payload, strlen(payload), &opts, &resp,
                                local_err, sizeof(local_err));
        if (rc == 0 && resp.status >= 200 && resp.status < 300) {
            nftmc_http_response_free(&resp);
            rc = 0;
            break;
        }
        snprintf(err, errcap, "%s%sHTTP %d",
                 local_err[0] ? local_err : "",
                 local_err[0] ? " / " : "", resp.status);
        nftmc_http_response_free(&resp);
        rc = -1;
        if (atomic_load(&g_alerts.stop)) break;
        if (attempt + 1 < attempts) usleep(500000);
    }
    free(payload);
    return rc;
}

static int deliver_email(const char *target, const char *subject,
                         const char *message, char *err, size_t errcap) {
    if (!target || !*target) { snprintf(err, errcap, "no email target"); return -1; }
    for (const char *p = target; *p; p++) {
        if (!(isalnum((unsigned char)*p) || *p == '@' || *p == '.' ||
              *p == '_' || *p == '+' || *p == '-')) {
            snprintf(err, errcap, "invalid email target");
            return -1;
        }
    }
    if (access("/usr/sbin/sendmail", X_OK) != 0) {
        snprintf(err, errcap, "sendmail not available");
        return -1;
    }
    FILE *pipe = popen("/usr/sbin/sendmail -t", "w");
    if (!pipe) { snprintf(err, errcap, "cannot start sendmail"); return -1; }
    fprintf(pipe, "To: %s\nSubject: %s\nContent-Type: text/plain; charset=utf-8\n\n%s\n",
            target, subject, message);
    int status = pclose(pipe);
    if (status != 0) { snprintf(err, errcap, "sendmail exited with %d", status); return -1; }
    return 0;
}

static int deliver_channel(const char *kind, const char *target,
                           const char *event_type, const char *severity,
                           int server_id, const char *message,
                           const char *details_str, int test_mode,
                           char *err, size_t errcap) {
    if (!kind) return -1;
    if (strcmp(kind, "journal") == 0) {
        syslog(LOG_WARNING, "alert %s severity=%s server=%d: %s",
               event_type, severity, server_id, message);
        return 0;
    }
    if (strcmp(kind, "webhook") == 0) {
        json_value_t *body = json_object();
        json_object_set(body, "event", json_string(event_type));
        json_object_set(body, "severity", json_string(severity));
        json_object_set(body, "server_id", json_number(server_id));
        json_object_set(body, "message", json_string(message));
        /* Parse our own copy: json_object_set() transfers ownership and
           json_free(body) below frees it. Never reuse the caller's node. */
        json_value_t *details = NULL;
        if (details_str && *details_str) {
            char *perr = NULL;
            details = json_parse(details_str, strlen(details_str), &perr);
            free(perr);
        }
        json_object_set(body, "details", details ? details : json_null());
        int rc = deliver_webhook(target, body, test_mode, err, errcap);
        json_free(body);
        return rc;
    }
    if (strcmp(kind, "email") == 0) {
        char subject[128];
        snprintf(subject, sizeof(subject), "[nftmc] %s: %s", severity, event_type);
        return deliver_email(target, subject, message, err, errcap);
    }
    snprintf(err, errcap, "unsupported channel kind");
    return -1;
}

static int alert_severity_rank(const char *s) {
    if (!s) return 1;
    if (strcmp(s, "critical") == 0) return 3;
    if (strcmp(s, "warning") == 0) return 2;
    return 1; /* info (or unknown): lowest */
}

static void deliver_event(long long id) {
    db_pool_t *pool = g_alerts.pool;
    if (!pool) return;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT tenant_id,event_type,severity,server_id,message,details,"
        "UNIX_TIMESTAMP(notified_at) AS notified_epoch "
        "FROM alert_events WHERE id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 3, &id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) { json_free(row); return; }

    int tenant_id = atoi(json_get_string(row, "tenant_id", "1"));
    char event_type[64];
    snprintf(event_type, sizeof(event_type), "%s", json_get_string(row, "event_type", ""));
    char severity[16];
    snprintf(severity, sizeof(severity), "%s", json_get_string(row, "severity", "warning"));
    int server_id = atoi(json_get_string(row, "server_id", "0"));
    char message[256];
    snprintf(message, sizeof(message), "%s", json_get_string(row, "message", ""));
    long long notified_epoch = atoll(json_get_string(row, "notified_epoch", "0"));
    /* Copy before freeing `row`: each matching rule may reuse this text. */
    const char *details_src = json_get_string(row, "details", "");
    char *details_str = (*details_src) ? strdup(details_src) : NULL;
    json_free(row);

    conn = db_pool_acquire(pool);
    if (!conn) { free(details_str); return; }
    MYSQL_STMT *rules = db_prepare(conn,
        "SELECT r.min_interval_seconds,r.severity,c.id AS channel_id,c.kind,c.target "
        "FROM alert_rules r JOIN alert_channels c ON c.id=r.channel_id AND c.enabled=1 "
        "AND c.tenant_id=r.tenant_id "
        "WHERE r.tenant_id=? AND r.event_type=? AND r.enabled=1");
    char *ep = event_type;
    json_value_t *rows = NULL;
    rc = rules ? db_stmt_query(rules, &rows, 1, &tenant_id, 2, &ep) : -1;
    if (rules) db_stmt_close(rules);
    db_pool_release(pool, conn);

    char last_err[255] = "";
    int attempts = 0;
    if (rc == 0 && rows && rows->type == JSON_ARRAY) {
        for (size_t i = 0; i < rows->data.array.count; i++) {
            json_value_t *r = rows->data.array.items[i];
            int min_interval = atoi(json_get_string(r, "min_interval_seconds", "0"));
            if (notified_epoch > 0 && time(NULL) - notified_epoch < min_interval) continue;
            /* A rule delivers events at or above its configured severity
               (info < warning < critical). */
            if (alert_severity_rank(severity) <
                alert_severity_rank(json_get_string(r, "severity", "warning")))
                continue;
            /* Bound the per-event fan-out: a few slow/unreachable webhooks
               must not monopolise the single delivery thread. */
            if (attempts >= ALERT_MAX_FANOUT) {
                syslog(LOG_WARNING,
                       "alert event %lld: fan-out cap (%d) reached; remaining rules skipped",
                       id, ALERT_MAX_FANOUT);
                break;
            }
            const char *kind = json_get_string(r, "kind", NULL);
            const char *target = json_get_string(r, "target", "");
            char err[200] = "";
            attempts++;
            if (deliver_channel(kind, target, event_type, severity, server_id,
                                message, details_str, 0, err, sizeof(err)) != 0) {
                snprintf(last_err, sizeof(last_err), "%s", err);
            }
        }
    }
    json_free(rows);
    free(details_str);

    conn = db_pool_acquire(pool);
    if (conn) {
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE alert_events SET notified_at=NOW(),notify_error=? WHERE id=?");
        char *lp = last_err[0] ? last_err : NULL;
        if (upd) {
            db_stmt_exec(upd, 2, &lp, 3, &id);
            db_stmt_close(upd);
        }
        db_pool_release(pool, conn);
    }
}

static void *delivery_thread(void *arg) {
    (void)arg;
    block_shutdown_signals();
    for (;;) {
        pthread_mutex_lock(&g_alerts.queue.mutex);
        while (g_alerts.queue.count == 0 && !g_alerts.queue.shutdown) {
            pthread_cond_wait(&g_alerts.queue.not_empty, &g_alerts.queue.mutex);
        }
        if (g_alerts.queue.count == 0 && g_alerts.queue.shutdown) {
            pthread_mutex_unlock(&g_alerts.queue.mutex);
            break;
        }
        long long id = g_alerts.queue.ids[g_alerts.queue.head];
        g_alerts.queue.head = (g_alerts.queue.head + 1) % ALERT_QUEUE_DEPTH;
        g_alerts.queue.count--;
        pthread_cond_signal(&g_alerts.queue.not_full);
        pthread_mutex_unlock(&g_alerts.queue.mutex);
        deliver_event(id);
    }
    return NULL;
}

/* ---------- monitors ---------- */

static void check_nodes(db_pool_t *pool) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,status FROM servers WHERE enabled=1");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) { json_free(rows); return; }

    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *r = rows->data.array.items[i];
        int id = atoi(json_get_string(r, "id", "0"));
        int tid = atoi(json_get_string(r, "tenant_id", "1"));
        const char *name = json_get_string(r, "name", "");
        const char *status = json_get_string(r, "status", "offline");
        if (id <= 0) continue;
        char key_off[64], key_deg[64];
        snprintf(key_off, sizeof(key_off), "node_offline:%d", id);
        snprintf(key_deg, sizeof(key_deg), "node_degraded:%d", id);
        if (strcmp(status, "offline") == 0) {
            json_value_t *d = json_object();
            json_object_set(d, "server_id", json_number(id));
            char msg[200];
            snprintf(msg, sizeof(msg), "Node %s is offline", name);
            emit_event(pool, tid, "node_offline", "critical", id, key_off, msg, d);
            json_free(d);
        } else if (strcmp(status, "degraded") == 0) {
            json_value_t *d = json_object();
            json_object_set(d, "server_id", json_number(id));
            char msg[200];
            snprintf(msg, sizeof(msg), "Node %s is degraded", name);
            emit_event(pool, tid, "node_degraded", "warning", id, key_deg, msg, d);
            json_free(d);
        } else {
            resolve_event(pool, tid, key_off);
            resolve_event(pool, tid, key_deg);
        }
    }
    json_free(rows);
}

static void check_audit_failures(db_pool_t *pool) {
    static long long cursor = 0;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    if (cursor == 0) {
        MYSQL_STMT *max = db_prepare(conn, "SELECT COALESCE(MAX(id),0) AS n FROM audit_log");
        json_value_t *row = NULL;
        if (max && db_stmt_query_single(max, &row) == 0)
            cursor = atoll(json_get_string(row, "n", "0"));
        json_free(row);
        if (max) db_stmt_close(max);
        db_pool_release(pool, conn);
        return;
    }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,target_type,target_id,diff FROM audit_log "
        "WHERE id>? AND target_type='firewall' AND action IN ('apply','restore') "
        "ORDER BY id LIMIT 100");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 3, &cursor) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) { json_free(rows); return; }

    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *r = rows->data.array.items[i];
        long long aid = atoll(json_get_string(r, "id", "0"));
        if (aid > cursor) cursor = aid;
        int tid = atoi(json_get_string(r, "tenant_id", "1"));
        const char *diff_str = json_get_string(r, "diff", "");
        if (!*diff_str) continue;
        char *perr = NULL;
        json_value_t *diff = json_parse(diff_str, strlen(diff_str), &perr);
        free(perr);
        int status = diff ? (int)json_get_number(diff, "status", 0) : 0;
        if (status >= 400) {
            char key[64];
            snprintf(key, sizeof(key), "apply_failed:%lld", aid);
            char msg[220];
            snprintf(msg, sizeof(msg), "Firewall apply failed (HTTP %d) on %s",
                     status, json_get_string(diff, "path", ""));
            json_value_t *d = json_object();
            json_object_set(d, "audit_id", json_number((double)aid));
            json_object_set(d, "status", json_number(status));
            json_object_set(d, "path", json_string(json_get_string(diff, "path", "")));
            json_object_set(d, "error", json_string(json_get_string(diff, "error", "")));
            emit_event(g_alerts.pool, tid, "apply_failed", "critical", 0, key, msg, d);
            json_free(d);
        }
        json_free(diff);
    }
    json_free(rows);
}

static void check_cert_file(db_pool_t *pool, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    X509 *cert = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    if (!cert) return;
    const ASN1_TIME *not_after = X509_get0_notAfter(cert);
    struct tm tm;
    long days = -1;
    if (not_after && ASN1_TIME_to_tm(not_after, &tm) == 1) {
        time_t expires = timegm(&tm);
        days = (long)((expires - time(NULL)) / 86400);
    }
    X509_free(cert);
    if (days < 0) return;

    char key[128];
    snprintf(key, sizeof(key), "cert_expiry:%.100s", path);
    if (days < 30) {
        char msg[255];
        snprintf(msg, sizeof(msg), "Certificate %.200s expires in %ld days", path, days);
        json_value_t *d = json_object();
        json_object_set(d, "path", json_string(path));
        json_object_set(d, "days_left", json_number((double)days));
        emit_event(pool, ALERT_TENANT_DEFAULT, "cert_expiring",
                   days < 7 ? "critical" : "warning", 0, key, msg, d);
        json_free(d);
    } else {
        resolve_event(pool, ALERT_TENANT_DEFAULT, key);
    }
}

static void scan_cert_dir(db_pool_t *pool, const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        const char *dot = strrchr(ent->d_name, '.');
        if (!dot || strcmp(dot, ".crt") != 0) continue;
        char path[512];
        snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        check_cert_file(pool, path);
    }
    closedir(d);
}

static void check_certs(db_pool_t *pool) {
    scan_cert_dir(pool, "/etc/nftmc/cluster");
    scan_cert_dir(pool, "/etc/nftmc/mtls");
}

static void check_drift(db_pool_t *pool) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,name,config_checksum FROM servers "
        "WHERE enabled=1 AND config_checksum IS NOT NULL AND config_checksum<>''");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) { json_free(rows); return; }

    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *r = rows->data.array.items[i];
        int id = atoi(json_get_string(r, "id", "0"));
        int tid = atoi(json_get_string(r, "tenant_id", "1"));
        const char *name = json_get_string(r, "name", "");
        const char *expected = json_get_string(r, "config_checksum", "");
        if (id <= 0 || !*expected) continue;
        char actual[65];
        if (cluster_node_checksum(pool, tid, id, actual, sizeof(actual)) != 0) continue;
        char key[64];
        snprintf(key, sizeof(key), "drift:%d", id);
        if (strcmp(actual, expected) != 0) {
            char msg[220];
            snprintf(msg, sizeof(msg), "Configuration drift detected on %s", name);
            json_value_t *d = json_object();
            json_object_set(d, "server_id", json_number(id));
            json_object_set(d, "expected", json_string(expected));
            json_object_set(d, "actual", json_string(actual));
            emit_event(pool, tid, "drift", "warning", id, key, msg, d);
            json_free(d);
        } else {
            resolve_event(pool, tid, key);
        }
    }
    json_free(rows);
}

static void check_replication(db_pool_t *pool) {
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    json_value_t *rows = NULL;
    int rc = db_query(conn, "SHOW REPLICA STATUS", &rows);
    db_pool_release(pool, conn);
    const char *key = "replication_lag:local";
    if (rc != 0 || !rows || rows->type != JSON_ARRAY || rows->data.array.count == 0) {
        json_free(rows);
        resolve_event(pool, ALERT_TENANT_DEFAULT, key);
        return;
    }
    json_value_t *row = rows->data.array.items[0];
    const char *io = json_get_string(row, "Replica_IO_Running",
                                     json_get_string(row, "Slave_IO_Running", "No"));
    const char *sql = json_get_string(row, "Replica_SQL_Running",
                                      json_get_string(row, "Slave_SQL_Running", "No"));
    const char *lag = json_get_string(row, "Seconds_Behind_Master",
                                      json_get_string(row, "Seconds_Behind_Source", "0"));
    long behind = lag ? atol(lag) : 0;
    int bad = !io || strcmp(io, "Yes") != 0 || !sql || strcmp(sql, "Yes") != 0 || behind > 60;
    if (bad) {
        char msg[200];
        snprintf(msg, sizeof(msg), "Replication unhealthy (IO %s, SQL %s, lag %lds)",
                 io ? io : "?", sql ? sql : "?", behind);
        json_value_t *d = json_object();
        json_object_set(d, "io_running", json_string(io ? io : ""));
        json_object_set(d, "sql_running", json_string(sql ? sql : ""));
        json_object_set(d, "lag_seconds", json_number((double)behind));
        emit_event(pool, ALERT_TENANT_DEFAULT, "replication_lag",
                   behind > 300 ? "critical" : "warning", 0, key, msg, d);
        json_free(d);
    } else {
        resolve_event(pool, ALERT_TENANT_DEFAULT, key);
    }
    json_free(rows);
}

static void *monitor_thread(void *arg) {
    (void)arg;
    block_shutdown_signals();
    time_t last_cert = time(NULL) - g_alerts.cert_interval;
    time_t last_drift = time(NULL) - g_alerts.drift_interval;
    while (!atomic_load(&g_alerts.stop)) {
        for (int i = 0; i < g_alerts.check_interval && !atomic_load(&g_alerts.stop); i++)
            sleep(1);
        if (atomic_load(&g_alerts.stop)) break;
        check_nodes(g_alerts.pool);
        check_audit_failures(g_alerts.pool);
        check_replication(g_alerts.pool);
        time_t now = time(NULL);
        if (now - last_cert >= g_alerts.cert_interval) {
            check_certs(g_alerts.pool);
            last_cert = now;
        }
        if (now - last_drift >= g_alerts.drift_interval) {
            check_drift(g_alerts.pool);
            last_drift = now;
        }
    }
    return NULL;
}

/* ---------- lifecycle ---------- */

int alerts_init(db_pool_t *pool) {
    g_alerts.pool = pool;
    pthread_mutex_init(&g_alerts.queue.mutex, NULL);
    pthread_cond_init(&g_alerts.queue.not_empty, NULL);
    pthread_cond_init(&g_alerts.queue.not_full, NULL);
    if (!g_alerts.enabled || !pool) return 0;
    atomic_store(&g_alerts.stop, 0);
    if (pthread_create(&g_alerts.delivery, NULL, delivery_thread, NULL) != 0)
        return -1;
    if (pthread_create(&g_alerts.monitor, NULL, monitor_thread, NULL) != 0) {
        pthread_mutex_lock(&g_alerts.queue.mutex);
        g_alerts.queue.shutdown = 1;
        pthread_cond_broadcast(&g_alerts.queue.not_empty);
        pthread_mutex_unlock(&g_alerts.queue.mutex);
        pthread_join(g_alerts.delivery, NULL);
        return -1;
    }
    atomic_store(&g_alerts.started, 1);
    return 0;
}

void alerts_shutdown(void) {
    if (!atomic_exchange(&g_alerts.started, 0)) return;
    atomic_store(&g_alerts.stop, 1);
    pthread_mutex_lock(&g_alerts.queue.mutex);
    g_alerts.queue.shutdown = 1;
    pthread_cond_broadcast(&g_alerts.queue.not_empty);
    pthread_cond_broadcast(&g_alerts.queue.not_full);
    pthread_mutex_unlock(&g_alerts.queue.mutex);
    pthread_join(g_alerts.monitor, NULL);
    pthread_join(g_alerts.delivery, NULL);
}

int alerts_send_test(db_pool_t *pool, int tenant_id, int channel_id,
                     char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!pool) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { snprintf(err, errcap, "DB unavailable"); return -1; }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT kind,target FROM alert_channels WHERE id=? AND tenant_id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &channel_id, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        snprintf(err, errcap, "Channel not found");
        return -1;
    }
    char kind[16], target[512];
    snprintf(kind, sizeof(kind), "%s", json_get_string(row, "kind", ""));
    snprintf(target, sizeof(target), "%s", json_get_string(row, "target", ""));
    json_free(row);
    /* test_mode=1: single short attempt so an HTTP worker is never held for
       the full retry cycle against a blackhole webhook. */
    return deliver_channel(kind, target, "test", "info", 0,
                           "nftable-missioncontrol test alert", NULL, 1, err, errcap);
}
