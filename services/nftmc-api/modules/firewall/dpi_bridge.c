/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "dpi_bridge.h"
#include "ast.h"
#include "audit.h"
#include "nftmc_json.h"
#include "sets.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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

/* Shared with nft.c (runs `sudo -n nft -f`); overridable in unit tests. */
extern int nft_apply_file(const char *filepath);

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
#define BRIDGE_HELLO_TIMEOUT_MS 2000
/* Poll tick for the resident session: idle ticks never tear down the
 * connection (heartbeats may be seconds apart), they only let the loop
 * observe `g_running`. */
#define BRIDGE_SESSION_TICK_MS 500
#define SESSION_READ_BUF 65536

/* Minimum interval between kernel `nft -f` pushes for the same source IP.
 * Collapses bursts of matching packets before the drop rule engages; the DB
 * upsert and audit still run per event. */
#define QUAR_KERNEL_COOLDOWN_MS 3000

#define QUAR_RECENT_CAP 1024
static struct {
    char ip[48];
    long long pushed_ms;
} g_quar_recent[QUAR_RECENT_CAP];
static size_t g_quar_recent_pos = 0;
static pthread_mutex_t g_quar_recent_lock = PTHREAD_MUTEX_INITIALIZER;

static int (*g_nft_apply_hook)(const char *filepath) = NULL;

void dpi_bridge_set_nft_apply_hook(int (*fn)(const char *filepath)) {
    g_nft_apply_hook = fn;
}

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
        /* MSG_NOSIGNAL: a daemon closing mid-write must return EPIPE, not
           kill the control plane with SIGPIPE. */
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Session-scoped buffered line reader: partial lines survive idle poll
 * ticks, and idle timeouts NEVER close/reconnect the socket. Only used by
 * the session thread (policy pushes keep their own short-lived socket +
 * SO_RCVTIMEO). */
typedef struct {
    int fd;
    char buf[SESSION_READ_BUF];
    size_t start, len;
} session_reader_t;

/* Returns 1 with *line_out malloc'd (newline stripped), 0 on tick timeout
 * with no complete line yet, -1 on EOF/error/stop. */
static int session_next_line(session_reader_t *r, char **line_out,
                             long timeout_ms) {
    if (line_out) *line_out = NULL;
    if (!r || !line_out) return -1;
    for (;;) {
        if (!atomic_load_explicit(&g_running, memory_order_relaxed)) return -1;
        if (r->len > 0) {
            void *nl = memchr(r->buf + r->start, '\n', r->len);
            if (nl) {
                size_t n = (size_t)((char *)nl - (r->buf + r->start));
                char *s = (char *)malloc(n + 1);
                if (!s) return -1;
                memcpy(s, r->buf + r->start, n);
                s[n] = '\0';
                r->start += n + 1;
                r->len -= n + 1;
                *line_out = s;
                return 1;
            }
            /* No newline yet: compact unread bytes to the buffer front. */
            if (r->start > 0) {
                memmove(r->buf, r->buf + r->start, r->len);
                r->start = 0;
            }
            if (r->len == sizeof(r->buf)) {
                /* Overlong line (> 64 KiB) with no newline: discard so far. */
                r->start = r->len = 0;
                continue;
            }
        } else {
            r->start = 0;
        }

        struct pollfd pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = r->fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, (int)timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) return 0; /* tick timeout: no complete line yet */
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        if (pfd.revents & (POLLIN | POLLHUP)) {
            ssize_t n = recv(r->fd, r->buf + r->start + r->len,
                             sizeof(r->buf) - r->len, 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                    continue;
                return -1;
            }
            if (n == 0) return -1; /* peer closed (EOF) */
            r->len += (size_t)n;
        }
    }
}

static void set_io_timeout(int fd, int ms) {
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000000L };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* ---------- quarantine handling ---------- */

/* Ensure the system-owned set exists in the configured table; returns its id.
 * Also returns the table's nft family (validated: ip/ip6/inet) in family_out. */
static long ensure_system_set(int v6, char *family_out, size_t fam_cap,
                              char *err, size_t errcap) {
    const char *set_name = v6 ? NFTMC_DPI_QUARANTINE_SET6
                              : NFTMC_DPI_QUARANTINE_SET4;
    const char *type = v6 ? "ipv6_addr" : "ipv4_addr";
    if (family_out && fam_cap) family_out[0] = '\0';

    MYSQL *conn = db_pool_acquire(g_bridge.pool);
    if (!conn) {
        if (err && errcap) snprintf(err, errcap, "DB unavailable");
        return -1;
    }
    long set_id = -1;
    json_value_t *row = NULL;
    int table_id = -1;
    char family[8] = "";
    /* Look up the quarantine table with a plain query (db_query_single uses
       mysql_query, not prepared statements). The prepared-statement result
       path in db_stmt_query_va crashes on this server's MariaDB client
       library; quarantine_table is internally controlled so plain SQL is safe. */
    if (db_query_single(conn,
            "SELECT t.id, t.family FROM nft_tables t "
            "WHERE t.tenant_id=1 AND t.name='%s' AND t.family IN ('ip','ip6','inet') "
            "ORDER BY IF(t.family='inet',0,1), t.id ASC LIMIT 1",
            &row, g_bridge.quarantine_table) == 0 &&
        row && row->type == JSON_OBJECT) {
        table_id = atoi(json_get_string(row, "id", "-1"));
        snprintf(family, sizeof(family), "%s",
                 json_get_string(row, "family", ""));
    }
    json_free(row);
    if (table_id <= 0 ||
        (strcmp(family, "ip") != 0 && strcmp(family, "ip6") != 0 &&
         strcmp(family, "inet") != 0)) {
        if (err && errcap)
            snprintf(err, errcap, "quarantine table '%s' (ip/ip6/inet) not found",
                     g_bridge.quarantine_table);
        db_pool_release(g_bridge.pool, conn);
        return -1;
    }
    if (family_out && fam_cap)
        snprintf(family_out, fam_cap, "%s", family);
    /* existing set? */
    row = NULL;
    if (db_query_single(conn,
            "SELECT id,system_owned FROM nft_sets WHERE table_id=%d AND name='%s'",
            &row, table_id, set_name) == 0 &&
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
    if (set_id <= 0) {
        if (db_exec(conn,
            "INSERT INTO nft_sets (table_id,name,type,flags,timeout_secs,"
            "system_owned,revision) VALUES (%d,'%s','%s','timeout',%ld,'nftmc-dpi',1)",
            table_id, set_name, type, g_bridge.quarantine_timeout) == 0) {
            /* Fetch the insert id via a follow-up query. */
            json_value_t *idrow = NULL;
            if (db_query_single(conn, "SELECT LAST_INSERT_ID() AS id", &idrow) == 0 &&
                idrow && idrow->type == JSON_OBJECT) {
                set_id = atoi(json_get_string(idrow, "id", "-1"));
            }
            json_free(idrow);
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
        "VALUES (?,?,?) ON DUPLICATE KEY UPDATE "
        "timeout_secs=VALUES(timeout_secs), created_at=CURRENT_TIMESTAMP");
    int rc = -1;
    if (stmt) {
        rc = db_stmt_exec(stmt, 1, &set_id, 2, ip, 1, &timeout);
        db_stmt_close(stmt);
    }
    db_pool_release(g_bridge.pool, conn);
    return rc;
}

int dpi_bridge_render_quarantine_nft(const char *family, const char *table,
                                     int v6, const char *ip, long timeout,
                                     long default_timeout,
                                     char *out, size_t cap) {
    if (!family || !table || !ip || !out || cap == 0) return -1;
    out[0] = '\0';
    if (strcmp(family, "ip") != 0 && strcmp(family, "ip6") != 0 &&
        strcmp(family, "inet") != 0)
        return -1;
    if (!nft_name_is_valid(table)) return -1;

    /* Validate + canonicalize the address (hex/dot/colon only — no text from
       the event can ever reach the nft script). */
    char canon[INET6_ADDRSTRLEN];
    if (v6) {
        struct in6_addr a6;
        if (inet_pton(AF_INET6, ip, &a6) != 1) return -1;
        if (!inet_ntop(AF_INET6, &a6, canon, sizeof(canon))) return -1;
    } else {
        struct in_addr a4;
        if (inet_pton(AF_INET, ip, &a4) != 1) return -1;
        if (!inet_ntop(AF_INET, &a4, canon, sizeof(canon))) return -1;
    }

    if (default_timeout <= 0) default_timeout = 3600;
    if (default_timeout > NFT_SET_MAX_TIMEOUT) default_timeout = NFT_SET_MAX_TIMEOUT;
    if (timeout <= 0) timeout = default_timeout;
    if (timeout > NFT_SET_MAX_TIMEOUT) timeout = NFT_SET_MAX_TIMEOUT;

    const char *set_name = v6 ? NFTMC_DPI_QUARANTINE_SET6
                              : NFTMC_DPI_QUARANTINE_SET4;
    const char *set_type = v6 ? "ipv6_addr" : "ipv4_addr";
    int n = snprintf(out, cap,
                     "add table %s %s\n"
                     "add set %s %s %s { type %s; flags timeout; timeout %lds; }\n"
                     "add element %s %s %s { %s timeout %lds }\n",
                     family, table,
                     family, table, set_name, set_type, default_timeout,
                     family, table, set_name, canon, timeout);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

int dpi_bridge_push_quarantine_kernel(const char *family, const char *table,
                                      int v6, const char *ip, long timeout,
                                      long default_timeout,
                                      char *err, size_t errcap) {
    char script[1024];
    if (dpi_bridge_render_quarantine_nft(family, table, v6, ip, timeout,
                                         default_timeout, script,
                                         sizeof(script)) != 0) {
        if (err && errcap) snprintf(err, errcap, "could not render nft batch");
        return -1;
    }

    /* Dedup kernel pushes per IP (audit + DB upsert already ran). */
    long long now = now_ms();
    pthread_mutex_lock(&g_quar_recent_lock);
    for (size_t i = 0; i < QUAR_RECENT_CAP; i++) {
        if (g_quar_recent[i].ip[0] &&
            strcmp(g_quar_recent[i].ip, ip) == 0) {
            if (now - g_quar_recent[i].pushed_ms < QUAR_KERNEL_COOLDOWN_MS) {
                pthread_mutex_unlock(&g_quar_recent_lock);
                return 1; /* suppressed: recently pushed (not an error) */
            }
            g_quar_recent[i].pushed_ms = now;
            pthread_mutex_unlock(&g_quar_recent_lock);
            goto do_push;
        }
    }
    {
        size_t slot = g_quar_recent_pos++ % QUAR_RECENT_CAP;
        snprintf(g_quar_recent[slot].ip, sizeof(g_quar_recent[slot].ip),
                 "%s", ip);
        g_quar_recent[slot].pushed_ms = now;
    }
    pthread_mutex_unlock(&g_quar_recent_lock);

do_push:;
    char tmp[] = "/tmp/nftmc_qXXXXXX";
    int fd = mkstemp(tmp);
    if (fd < 0) {
        if (err && errcap)
            snprintf(err, errcap, "mkstemp failed: %s", strerror(errno));
        return -1;
    }
    size_t slen = strlen(script), off = 0;
    int wok = 1;
    while (off < slen) {
        ssize_t w = write(fd, script + off, slen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            wok = 0;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    int rc = -1;
    if (wok) {
        rc = g_nft_apply_hook ? g_nft_apply_hook(tmp) : nft_apply_file(tmp);
    }
    unlink(tmp);
    if (rc != 0 && err && errcap)
        snprintf(err, errcap, "nft apply failed (rc=%d)", rc);
    return rc == 0 ? 0 : -1;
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

    char err[160] = "";
    char tfamily[8] = "";
    long set_id = ensure_system_set(v6, tfamily, sizeof(tfamily),
                                    err, sizeof(err));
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

    /* Push to the kernel immediately (idempotent add table/set/element batch
       via `sudo -n nft -f`) so quarantine does not wait for a full apply.
       Future applies re-render the same set + elements from the DB. */
    int krc = dpi_bridge_push_quarantine_kernel(
        tfamily, g_bridge.quarantine_table, v6, ip, timeout,
        g_bridge.quarantine_timeout, err, sizeof(err));
    if (krc < 0) {
        syslog(LOG_WARNING,
               "nftmc-api: kernel quarantine push failed for %s (in DB, apply will sync): %s",
               ip, err);
    } else {
        syslog(LOG_INFO, "nftmc-api: quarantined %s in %s/%s (%ld s)%s",
               ip, g_bridge.quarantine_table,
               v6 ? NFTMC_DPI_QUARANTINE_SET6 : NFTMC_DPI_QUARANTINE_SET4,
               timeout, krc == 1 ? " (dedup: kernel refreshed recently)" : "");
    }
}

/* ---------- flow verdict handling ---------- */

static void handle_flow_verdict(json_value_t *ev) {
    const char *app_proto = json_get_string(ev, "app_proto", "unknown");
    int confidence = (int)json_get_number(ev, "confidence", 0);
    const char *src_ip = json_get_string(ev, "src_ip", NULL);
    const char *dst_ip = json_get_string(ev, "dst_ip", NULL);
    uint16_t src_port = (uint16_t)json_get_number(ev, "src_port", 0);
    uint16_t dst_port = (uint16_t)json_get_number(ev, "dst_port", 0);
    uint8_t ip_proto = (uint8_t)json_get_number(ev, "ip_proto", 0);
    const char *ja3 = json_get_string(ev, "ja3", NULL);
    const char *sni = json_get_string(ev, "sni", NULL);
    const char *http_host = json_get_string(ev, "http_host", NULL);
    const char *dns_query = json_get_string(ev, "dns_query", NULL);
    const char *mark = json_get_string(ev, "mark", NULL);

    if (!src_ip || !dst_ip) return;

    /* Audit every flow verdict (hash-chained, system origin). */
    json_value_t *diff = json_object();
    if (diff) {
        json_object_set(diff, "app_proto", json_string(app_proto));
        json_object_set(diff, "confidence", json_number((double)confidence));
        json_object_set(diff, "src_ip", json_string(src_ip));
        json_object_set(diff, "dst_ip", json_string(dst_ip));
        json_object_set(diff, "src_port", json_number((double)src_port));
        json_object_set(diff, "dst_port", json_number((double)dst_port));
        json_object_set(diff, "ip_proto", json_number((double)ip_proto));
        json_object_set(diff, "mark", json_string(mark ? mark : ""));
        if (ja3) json_object_set(diff, "ja3", json_string(ja3));
        if (sni) json_object_set(diff, "sni", json_string(sni));
        if (http_host) json_object_set(diff, "http_host", json_string(http_host));
        if (dns_query) json_object_set(diff, "dns_query", json_string(dns_query));
    }
    audit_system_event(g_bridge.pool, "dpi.flow_verdict", "flow",
                       src_ip, src_ip, diff);
    json_free(diff);

    if (!g_bridge.pool) return;

    /* Upsert into dpi_flow_verdicts. Use INSERT ... ON DUPLICATE KEY UPDATE
       keyed by (src_ip, dst_ip, src_port, dst_port, ip_proto, app_proto)
       so repeated packets of the same flow refresh last_seen + packet_count
       instead of creating endless rows. */
    /* Canonicalize IP addresses before use (no raw event strings reach SQL).
       Use separate source/destination buffers for inet_ntop to avoid
       restrict-qualified parameter aliasing. */
    char src_raw[INET6_ADDRSTRLEN] = "", src_canon[INET6_ADDRSTRLEN] = "";
    char src_out[INET6_ADDRSTRLEN] = "";
    char dst_raw[INET6_ADDRSTRLEN] = "", dst_canon[INET6_ADDRSTRLEN] = "";
    char dst_out[INET6_ADDRSTRLEN] = "";
    snprintf(src_raw, sizeof(src_raw), "%s", src_ip);
    snprintf(dst_raw, sizeof(dst_raw), "%s", dst_ip);
    if (inet_pton(AF_INET6, src_raw, src_canon) == 1) {
        inet_ntop(AF_INET6, src_canon, src_out, sizeof(src_out));
        snprintf(src_canon, sizeof(src_canon), "%s", src_out);
    } else if (inet_pton(AF_INET, src_raw, src_canon) != 1) {
        syslog(LOG_WARNING, "nftmc-api: flow_verdict invalid src_ip '%.60s'; ignored",
               src_raw);
        return;
    }
    if (inet_pton(AF_INET6, dst_raw, dst_canon) == 1) {
        inet_ntop(AF_INET6, dst_canon, dst_out, sizeof(dst_out));
        snprintf(dst_canon, sizeof(dst_canon), "%s", dst_out);
    } else if (inet_pton(AF_INET, dst_raw, dst_canon) != 1) {
        syslog(LOG_WARNING, "nftmc-api: flow_verdict invalid dst_ip '%.60s'; ignored",
               dst_raw);
        return;
    }

    MYSQL *conn = db_pool_acquire(g_bridge.pool);
    if (!conn) {
        syslog(LOG_WARNING, "nftmc-api: flow_verdict DB unavailable");
        return;
    }

    /* Insert or update: unique key on (src_ip,dst_ip,src_port,dst_port,ip_proto,app_proto). */
    if (db_exec(conn,
        "INSERT INTO dpi_flow_verdicts "
        "(tenant_id,mark,src_ip,dst_ip,src_port,dst_port,ip_proto,app_proto,"
        " confidence,ja3,sni,http_host,dns_query,first_seen,last_seen,packet_count) "
        "VALUES (1,'%s',INET6_ATON('%s'),INET6_ATON('%s'),%d,%d,%d,'%s',"
        " %d,'%s','%s','%s','%s',NOW(),NOW(),1) "
        "ON DUPLICATE KEY UPDATE "
        " last_seen=NOW(), packet_count=packet_count+1, "
        " confidence=VALUES(confidence), mark=VALUES(mark)",
        mark ? mark : "",
        src_canon, dst_canon,
        src_port, dst_port, ip_proto, app_proto,
        confidence,
        ja3 ? ja3 : "", sni ? sni : "",
        http_host ? http_host : "", dns_query ? dns_query : "") != 0) {
        syslog(LOG_WARNING, "nftmc-api: flow_verdict insert failed");
    }
    db_pool_release(g_bridge.pool, conn);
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
        session_reader_t sr;
        memset(&sr, 0, sizeof(sr));
        sr.fd = fd;

        /* Register (hello) — log the daemon identity + protocol. */
        static const char hello[] = "{\"hello\":1}\n";
        if (write_all(fd, hello, strlen(hello)) == 0) {
            char *line = NULL;
            long long deadline = now_ms() + BRIDGE_HELLO_TIMEOUT_MS;
            while (atomic_load_explicit(&g_running, memory_order_relaxed)) {
                long long rem = deadline - now_ms();
                if (rem <= 0) break;
                int rr = session_next_line(&sr, &line, rem);
                if (rr < 0) break;
                if (rr == 0) continue; /* tick timeout: keep waiting for hello */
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
                break;
            }
        }

        /* Resident loop: idle tick timeouts just loop (session stays up
           regardless of daemon heartbeat_interval_ms); only EOF/error or
           bridge stop breaks and reconnects. */
        while (atomic_load_explicit(&g_running, memory_order_relaxed)) {
            char *line = NULL;
            int rr = session_next_line(&sr, &line, BRIDGE_SESSION_TICK_MS);
            if (rr < 0) break;
            if (rr == 0) continue;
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
            json_value_t *fv = json_object_get(msg, "flow_verdict");
            if (hb && hb->type == JSON_OBJECT) {
                atomic_store_explicit(&g_last_heartbeat_ms, now_ms(),
                                      memory_order_relaxed);
            } else if (qa && qa->type == JSON_OBJECT) {
                handle_quarantine(qa);
            } else if (fv && fv->type == JSON_OBJECT) {
                handle_flow_verdict(fv);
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
    set_io_timeout(fd, BRIDGE_HELLO_TIMEOUT_MS);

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
        /* Policy push response (short-lived socket with SO_RCVTIMEO): read
           up to the first newline or EOF/timeout. */
        char rbuf[8192];
        size_t rlen = 0;
        char *line = NULL;
        while (rlen + 1 < sizeof(rbuf)) {
            char c;
            ssize_t n = read(fd, &c, 1);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (c == '\n') break;
            rbuf[rlen++] = c;
        }
        if (rlen > 0) {
            rbuf[rlen] = '\0';
            line = strdup(rbuf);
        }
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
    pthread_mutex_lock(&g_quar_recent_lock);
    memset(g_quar_recent, 0, sizeof(g_quar_recent));
    g_quar_recent_pos = 0;
    pthread_mutex_unlock(&g_quar_recent_lock);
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
