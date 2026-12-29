/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "dpi_bridge.h"
#include "audit.h"
#include "nftmc_json.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

/*
 * Control-plane side of the nftmc-dpi channel — see dpi_bridge.h.
 */

static struct {
    db_pool_t *pool;
    char socket_path[108];
    char quarantine_table[64];
    long quarantine_timeout;
} g_bridge;

static pthread_t g_tid;
static atomic_int g_running;
static atomic_llong g_last_heartbeat_ms; /* CLOCK_MONOTONIC; -1 = never */

#define BRIDGE_RECONNECT_MS 2000
#define BRIDGE_IO_TIMEOUT_MS 1000

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---------- small socket helpers ---------- */

static int connect_daemon(char *err, size_t errcap) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (err && errcap) snprintf(err, errcap, "socket(): %s", strerror(errno));
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t plen = strlen(g_bridge.socket_path);
    if (plen >= sizeof(addr.sun_path)) {
        if (err && errcap) snprintf(err, errcap, "socket path too long");
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, g_bridge.socket_path, plen + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (err && errcap)
            snprintf(err, errcap, "connect %s: %s", g_bridge.socket_path,
                     strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/*
 * Read one \n-terminated line (bounded by BRIDGE_IO_TIMEOUT_MS via
 * SO_RCVTIMEO). Returns a strdup'd line without the newline, or NULL on
 * timeout/EOF/error. Per-call buffer (no shared static state) so the
 * session thread and a concurrent policy push may read at the same time.
 */
static char *read_line(int fd, size_t *line_out) {
    size_t cap = 65536;
    char *buf = (char *)malloc(cap);
    if (!buf) return NULL;
    size_t len = 0;
    for (;;) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return NULL;
        }
        if (n == 0) { free(buf); return NULL; } /* EOF */
        if (c == '\n') {
            buf[len] = '\0';
            if (line_out) *line_out = len;
            char *out = strdup(buf);
            free(buf);
            return out;
        }
        if (len + 1 < cap) buf[len++] = c;
        /* overlong line: keep draining until newline but cap the stored prefix */
    }
}

static void set_io_timeout(int fd, int ms) {
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000000L };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* ---------- quarantine handling ---------- */

/* Ensure the system-owned set exists in the configured table; returns its id. */
static long ensure_system_set(int v6, char *err, size_t errcap) {
    const char *set_name = v6 ? "dpi_quarantine6" : "dpi_quarantine4";
    const char *type = v6 ? "ipv6_addr" : "ipv4_addr";

    MYSQL *conn = db_pool_acquire(g_bridge.pool);
    if (!conn) {
        if (err && errcap) snprintf(err, errcap, "DB unavailable");
        return -1;
    }
    long set_id = -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT t.id FROM nft_tables t WHERE t.tenant_id=1 AND t.name=?");
    json_value_t *row = NULL;
    int table_id = -1;
    if (stmt) {
        if (db_stmt_query_single(stmt, &row, 2, &g_bridge.quarantine_table) == 0 &&
            row && row->type == JSON_OBJECT) {
            table_id = atoi(json_get_string(row, "id", "-1"));
        }
        json_free(row);
        db_stmt_close(stmt);
    }
    if (table_id <= 0) {
        if (err && errcap)
            snprintf(err, errcap, "quarantine table '%s' not found",
                     g_bridge.quarantine_table);
        db_pool_release(g_bridge.pool, conn);
        return -1;
    }
    /* existing set? */
    row = NULL;
    stmt = db_prepare(conn,
        "SELECT id,system_owned FROM nft_sets WHERE table_id=? AND name=?");
    if (stmt) {
        if (db_stmt_query_single(stmt, &row, 1, &table_id, 2, &set_name) == 0 &&
            row && row->type == JSON_OBJECT) {
            set_id = atoi(json_get_string(row, "id", "-1"));
            const char *so = json_get_string(row, "system_owned", "");
            if (set_id > 0 && (!so || !*so)) {
                if (err && errcap)
                    snprintf(err, errcap,
                             "set '%s' exists but is tenant-owned (conflict)",
                             set_name);
                set_id = -1;
            }
        }
        json_free(row);
        db_stmt_close(stmt);
    }
    if (set_id <= 0) {
        stmt = db_prepare(conn,
            "INSERT INTO nft_sets (table_id,name,type,flags,timeout_secs,"
            "system_owned,revision) VALUES (?,?,?,'timeout',?,'nftmc-dpi',1)");
        if (stmt) {
            long to = g_bridge.quarantine_timeout;
            if (db_stmt_exec(stmt, 1, &table_id, 2, &set_name, 2, &type,
                             1, &to) == 0)
                set_id = (long)mysql_stmt_insert_id(stmt);
            db_stmt_close(stmt);
        }
        if (set_id <= 0 && err && errcap)
            snprintf(err, errcap, "cannot create system set '%s'", set_name);
    }
    db_pool_release(g_bridge.pool, conn);
    return set_id;
}

static int insert_element(long set_id, const char *ip, long timeout) {
    MYSQL *conn = db_pool_acquire(g_bridge.pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO nft_set_elements (set_id,elem_value,timeout_secs) "
        "VALUES (?,?,?) ON DUPLICATE KEY UPDATE timeout_secs=VALUES(timeout_secs)");
    int rc = -1;
    if (stmt) {
        rc = db_stmt_exec(stmt, 1, &set_id, 2, &ip, 1, &timeout);
        db_stmt_close(stmt);
    }
    db_pool_release(g_bridge.pool, conn);
    return rc;
}

static void handle_quarantine(json_value_t *ev) {
    const char *family = json_get_string(ev, "family", "ipv4");
    const char *ip = json_get_string(ev, "ip", NULL);
    long timeout = (long)json_get_number(ev, "timeout",
                                         g_bridge.quarantine_timeout);
    const char *mark = json_get_string(ev, "mark", "");
    long long rule_id = (long long)json_get_number(ev, "rule_id", 0);
    int v6 = strcmp(family, "ipv6") == 0;

    if (!ip) {
        syslog(LOG_WARNING, "nftmc-api: quarantine event without an ip; ignored");
        return;
    }
    char addr_buf[46];
    if (v6 ? inet_pton(AF_INET6, ip, addr_buf) != 1
           : inet_pton(AF_INET, ip, addr_buf) != 1) {
        syslog(LOG_WARNING,
               "nftmc-api: quarantine event with invalid %s address '%.60s'; ignored",
               family, ip);
        return;
    }

    /* Audit every event (hash-chained, system origin). */
    json_value_t *diff = json_object();
    if (diff) {
        json_object_set(diff, "family", json_string(family));
        json_object_set(diff, "ip", json_string(ip));
        json_object_set(diff, "timeout", json_number((double)timeout));
        json_object_set(diff, "mark", json_string(mark));
        json_object_set(diff, "rule_id", json_number((double)rule_id));
        json_object_set(diff, "table", json_string(g_bridge.quarantine_table));
        json_object_set(diff, "source", json_string("nftmc-dpi"));
    }
    audit_system_event(g_bridge.pool, "dpi.quarantine", "set",
                       v6 ? "dpi_quarantine6" : "dpi_quarantine4", ip, diff);
    json_free(diff);

    if (!g_bridge.quarantine_table[0] || !g_bridge.pool) return; /* audit-only */

    char err[160];
    long set_id = ensure_system_set(v6, err, sizeof(err));
    if (set_id <= 0) {
        syslog(LOG_WARNING, "nftmc-api: quarantine %.45s not inserted: %s",
               ip, err);
        return;
    }
    if (insert_element(set_id, ip, timeout) != 0) {
        syslog(LOG_WARNING, "nftmc-api: quarantine element insert failed for %.45s",
               ip);
        return;
    }
    syslog(LOG_INFO, "nftmc-api: quarantined %.45s in %s/%s (%ld s)",
           ip, g_bridge.quarantine_table,
           v6 ? "dpi_quarantine6" : "dpi_quarantine4", timeout);
}

/* ---------- session thread ---------- */

static void sleep_interruptible(long ms) {
    long slept = 0;
    while (slept < ms && atomic_load_explicit(&g_running, memory_order_relaxed)) {
        struct timespec ts = { 0, 100 * 1000000L };
        nanosleep(&ts, NULL);
        slept += 100;
    }
}

static void *session_thread(void *arg) {
    (void)arg;
    while (atomic_load_explicit(&g_running, memory_order_relaxed)) {
        char cerr[160] = "";
        int fd = connect_daemon(cerr, sizeof(cerr));
        if (fd < 0) {
            sleep_interruptible(BRIDGE_RECONNECT_MS);
            continue;
        }
        set_io_timeout(fd, BRIDGE_IO_TIMEOUT_MS);

        /* Register (hello) — log the daemon identity + protocol. */
        static const char hello[] = "{\"hello\":1}\n";
        if (write_all(fd, hello, strlen(hello)) == 0) {
            char *line = read_line(fd, NULL);
            if (line) {
                char *perr = NULL;
                json_value_t *info = json_parse(line, strlen(line), &perr);
                free(perr);
                if (info && info->type == JSON_OBJECT) {
                    syslog(LOG_INFO,
                           "nftmc-api: nftmc-dpi session up (%.40s proto %.0f)",
                           json_get_string(info, "name", "?"),
                           json_get_number(info, "proto", -1));
                }
                json_free(info);
                free(line);
            }
        }

        while (atomic_load_explicit(&g_running, memory_order_relaxed)) {
            char *line = read_line(fd, NULL);
            if (!line) break; /* timeout, EOF or error: reconnect */
            char *perr = NULL;
            json_value_t *msg = json_parse(line, strlen(line), &perr);
            free(perr);
            free(line);
            if (!msg || msg->type != JSON_OBJECT) {
                json_free(msg);
                continue;
            }
            json_value_t *hb = json_object_get(msg, "heartbeat");
            json_value_t *qa = json_object_get(msg, "quarantine");
            if (hb && hb->type == JSON_OBJECT) {
                atomic_store_explicit(&g_last_heartbeat_ms, now_ms(),
                                      memory_order_relaxed);
            } else if (qa && qa->type == JSON_OBJECT) {
                handle_quarantine(qa);
            }
            json_free(msg);
        }
        close(fd);
        if (atomic_load_explicit(&g_running, memory_order_relaxed))
            sleep_interruptible(BRIDGE_RECONNECT_MS);
    }
    return NULL;
}

/* ---------- push ---------- */

int dpi_bridge_push_policy(const char *doc_json, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!doc_json || !*doc_json) {
        if (err && errcap) snprintf(err, errcap, "empty policy document");
        return -1;
    }
    char cerr[160] = "";
    int fd = connect_daemon(cerr, sizeof(cerr));
    if (fd < 0) {
        if (err && errcap) snprintf(err, errcap, "%s", cerr);
        return -1;
    }
    set_io_timeout(fd, 2000);

    size_t dlen = strlen(doc_json);
    char *msg = malloc(dlen + 32);
    if (!msg) {
        close(fd);
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return -1;
    }
    int n = snprintf(msg, dlen + 32, "{\"policy\":%s}\n", doc_json);
    if (n <= 0 || (size_t)n >= dlen + 32) {
        free(msg);
        close(fd);
        if (err && errcap) snprintf(err, errcap, "policy message too large");
        return -1;
    }
    int rc = -1;
    if (write_all(fd, msg, (size_t)n) == 0) {
        char *line = read_line(fd, NULL);
        if (line) {
            char *perr = NULL;
            json_value_t *resp = json_parse(line, strlen(line), &perr);
            free(perr);
            if (resp && resp->type == JSON_OBJECT) {
                if (json_get_bool(resp, "policy_applied", 0)) {
                    rc = 0;
                } else {
                    const char *rej =
                        json_get_string(resp, "policy_rejected", NULL);
                    if (err && errcap)
                        snprintf(err, errcap, "daemon rejected the policy: %.140s",
                                 rej ? rej : "unknown reason");
                }
            } else if (err && errcap) {
                snprintf(err, errcap, "malformed daemon response");
            }
            json_free(resp);
            free(line);
        } else if (err && errcap) {
            snprintf(err, errcap, "no daemon response to the policy push");
        }
    } else if (err && errcap) {
        snprintf(err, errcap, "policy push write failed");
    }
    free(msg);
    close(fd);
    return rc;
}

/* ---------- lifecycle ---------- */

int dpi_bridge_start(const dpi_bridge_config_t *cfg) {
    if (!cfg || !cfg->socket_path || !*cfg->socket_path) return 0;
    if (atomic_load_explicit(&g_running, memory_order_relaxed)) return 0;
    g_bridge.pool = cfg->pool;
    snprintf(g_bridge.socket_path, sizeof(g_bridge.socket_path), "%s",
             cfg->socket_path);
    snprintf(g_bridge.quarantine_table, sizeof(g_bridge.quarantine_table), "%s",
             cfg->quarantine_table ? cfg->quarantine_table : "");
    g_bridge.quarantine_timeout =
        cfg->quarantine_timeout > 0 ? cfg->quarantine_timeout : 3600;
    atomic_store_explicit(&g_last_heartbeat_ms, -1, memory_order_relaxed);
    atomic_store_explicit(&g_running, 1, memory_order_relaxed);
    if (pthread_create(&g_tid, NULL, session_thread, NULL) != 0) {
        atomic_store_explicit(&g_running, 0, memory_order_relaxed);
        return -1;
    }
    syslog(LOG_INFO, "nftmc-api: DPI bridge session started (%s, quarantine table '%s')",
           g_bridge.socket_path, g_bridge.quarantine_table);
    return 0;
}

void dpi_bridge_stop(void) {
    if (!atomic_load_explicit(&g_running, memory_order_relaxed)) return;
    atomic_store_explicit(&g_running, 0, memory_order_relaxed);
    pthread_join(g_tid, NULL);
    syslog(LOG_INFO, "nftmc-api: DPI bridge session stopped");
}

long dpi_bridge_last_heartbeat_ms(void) {
    long long v = atomic_load_explicit(&g_last_heartbeat_ms,
                                       memory_order_relaxed);
    if (v < 0) return -1;
    long long age = now_ms() - v;
    return age < 0 ? 0 : (long)age;
}
