/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "control.h"
#include "nftmc_dpi_policy.h"

#include <errno.h>
#include <grp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

/* Policy documents can carry many rules; bound a single request line at 1 MiB. */
#define CONTROL_MAX_LINE (1u << 20)
#define CONTROL_READ_CHUNK 8192

typedef struct conn {
    int fd;
    pthread_t tid;
    atomic_int dead;   /* thread exited; the thread closed the fd itself */
    struct conn *next;
} conn_t;

struct control_server {
    int lfd;
    char socket_path[512];
    int proto_version;
    const char *daemon_version;
    policy_store_t *store;
    watchdog_t *watchdog;
    long heartbeat_interval_ms;

    pthread_mutex_t lock;   /* guards conns */
    atomic_int stopping;
    conn_t *conns;

    pthread_t accept_tid;
    int accept_running;
    pthread_t hb_tid;
    int hb_running;
    long long start_ms;
};

/* ---------- connection registry ---------- */

static int conn_write(int fd, const char *s) {
    size_t len = strlen(s), off = 0;
    while (off < len) {
        ssize_t n = send(fd, s + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int conn_write_json(int fd, const json_value_t *obj) {
    char *s = json_stringify(obj, 0);
    if (!s) return -1;
    int rc = conn_write(fd, s);
    if (rc == 0) rc = conn_write(fd, "\n");
    free(s);
    return rc;
}

/*
 * Reap connections whose thread has exited: join and free them. Called from
 * the accept loop (keeps the registry bounded when peers disconnect) and from
 * control_stop (joins everything still alive). conn threads own their fd and
 * close it themselves, so nothing here touches fds — no close-during-recv.
 */
static void reap_conns(control_server_t *cs) {
    pthread_mutex_lock(&cs->lock);
    conn_t **pp = &cs->conns;
    while (*pp) {
        conn_t *c = *pp;
        if (atomic_load_explicit(&c->dead, memory_order_acquire)) {
            *pp = c->next;
            pthread_mutex_unlock(&cs->lock);
            pthread_join(c->tid, NULL);
            pthread_mutex_lock(&cs->lock);
            free(c);
        } else {
            pp = &c->next;
        }
    }
    pthread_mutex_unlock(&cs->lock);
}

void control_set_socket_owner(const char *path, const char *group_name) {
    if (!path) return;
    /* chmod is unconditional: without it a non-root umask (e.g. 0002) would
       leave the socket 0775 when group "nftmc" is absent. chown before chmod
       so 0660 is authoritative (chown clears setgid bits). Must chown the
       filesystem path created by bind(2), NOT fchown(lfd): fchown on an
       AF_UNIX socket descriptor only touches the anonymous sockfs inode,
       leaving the on-disk socket owned by the daemon's primary group
       (nftmc-dpi), which makes the API's connect() fail with EACCES. */
    if (group_name) {
        struct group *g = getgrnam(group_name);
        if (g && chown(path, -1, g->gr_gid) != 0) {
            syslog(LOG_WARNING, "nftmc-dpi: chown %s group %s failed: %s",
                   path, group_name, strerror(errno));
        }
    }
    if (chmod(path, 0660) != 0) {
        syslog(LOG_WARNING, "nftmc-dpi: chmod %s 0660 failed: %s",
               path, strerror(errno));
    }
}

/* ---------- request handling ---------- */

static void reply_hello(control_server_t *cs, int fd) {
    json_value_t *snap = NULL;
    char ck[65] = "";
    unsigned long long gen = 0;
    policy_store_snapshot(cs->store, &snap, ck, &gen);

    json_value_t *r = json_object();
    json_object_set(r, "name", json_string(NFTMC_DPI_NAME));
    json_object_set(r, "proto", json_number(cs->proto_version));
    json_object_set(r, "version", json_string(cs->daemon_version ? cs->daemon_version : "0"));
    json_object_set(r, "policy_checksum", json_string(ck));
    json_object_set(r, "generation", json_number((double)gen));
    json_object_set(r, "pid", json_number((double)getpid()));
    conn_write_json(fd, r);
    json_free(r);
    json_free(snap);
}

static void reply_error(int fd, const char *msg) {
    json_value_t *r = json_object();
    json_object_set(r, "error", json_string(msg));
    conn_write_json(fd, r);
    json_free(r);
}

static void handle_policy(control_server_t *cs, int fd, json_value_t *req,
                          json_value_t *policy) {
    /* Tolerate a message-level checksum for a document that lacks one
       (missing or empty checksum field). */
    json_value_t *doc = policy;
    json_value_t *owned = NULL;
    const char *msg_ck = json_get_string(req, "checksum", NULL);
    const char *doc_ck = json_get_string(policy, "checksum", NULL);
    if (msg_ck && *msg_ck && (!doc_ck || !*doc_ck)) {
        owned = json_clone(policy);
        json_object_set(owned, "checksum", json_string(msg_ck));
        doc = owned;
    }

    char err[256];
    if (policy_store_apply_doc(cs->store, doc, err, sizeof(err)) != 0) {
        json_value_t *r = json_object();
        json_object_set(r, "policy_rejected", json_string(err[0] ? err : "invalid policy"));
        conn_write_json(fd, r);
        json_free(r);
        syslog(LOG_WARNING, "nftmc-dpi: policy rejected: %s",
               err[0] ? err : "invalid policy");
    } else {
        char ck[65] = "";
        unsigned long long gen = 0;
        policy_store_snapshot(cs->store, NULL, ck, &gen);
        json_value_t *r = json_object();
        json_object_set(r, "policy_applied", json_bool(1));
        json_object_set(r, "checksum", json_string(ck));
        json_object_set(r, "generation", json_number((double)gen));
        conn_write_json(fd, r);
        json_free(r);
        syslog(LOG_INFO, "nftmc-dpi: policy applied (generation %llu, checksum %.16s)",
               gen, ck);
    }
    json_free(owned);
}

static void handle_line(control_server_t *cs, int fd, const char *line, size_t len) {
    if (cs->watchdog) watchdog_beep(cs->watchdog);

    char *perr = NULL;
    json_value_t *req = json_parse(line, len, &perr);
    free(perr);
    if (!req || req->type != JSON_OBJECT) {
        json_free(req);
        reply_error(fd, "malformed request");
        return;
    }

    json_value_t *v;
    if ((v = json_object_get(req, "hello")) != NULL && v->type == JSON_NUMBER) {
        reply_hello(cs, fd);
    } else if ((v = json_object_get(req, "ping")) != NULL && v->type == JSON_NUMBER) {
        json_value_t *r = json_object();
        json_object_set(r, "pong", json_number(1));
        conn_write_json(fd, r);
        json_free(r);
    } else if ((v = json_object_get(req, "policy")) != NULL &&
               v->type == JSON_OBJECT) {
        handle_policy(cs, fd, req, v);
    } else {
        reply_error(fd, "unknown request");
    }
    json_free(req);
}

/* ---------- connection thread ---------- */

typedef struct {
    control_server_t *cs;
    int fd;
    conn_t *conn;
} conn_arg_t;

static void *conn_thread(void *arg) {
    conn_arg_t *ca = (conn_arg_t *)arg;
    control_server_t *cs = ca->cs;
    int fd = ca->fd;
    conn_t *conn = ca->conn;
    free(ca);

    /* Bounded recv so the stopping flag is observed within ~200 ms. */
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char buf[CONTROL_READ_CHUNK];
    char *line = malloc(CONTROL_MAX_LINE);
    size_t line_len = 0;
    if (!line) goto done;
    while (!atomic_load_explicit(&cs->stopping, memory_order_relaxed)) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break; /* error: peer gone */
        }
        if (n == 0) break; /* EOF: peer gone */
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') {
                /* json_parse requires the input NUL-terminated within len+1
                   bytes; the accumulation buffer is reused across lines. */
                line[line_len] = '\0';
                handle_line(cs, fd, line, line_len);
                line_len = 0;
            } else {
                if (line_len + 1 >= CONTROL_MAX_LINE) {
                    reply_error(fd, "request line too long");
                    line_len = 0;
                    goto done;
                }
                line[line_len++] = buf[i];
            }
        }
    }
done:
    free(line);
    /* The connection thread owns its fd. Close it under the registry lock so
       it can never interleave with a broadcast send() on the same fd, then
       mark the entry dead for the reaper (runtime) or control_stop (join). */
    pthread_mutex_lock(&cs->lock);
    close(fd);
    atomic_store_explicit(&conn->dead, 1, memory_order_release);
    pthread_mutex_unlock(&cs->lock);
    return NULL;
}

/* ---------- accept loop ---------- */

static void *accept_thread(void *arg) {
    control_server_t *cs = (control_server_t *)arg;
    while (!atomic_load_explicit(&cs->stopping, memory_order_relaxed)) {
        struct pollfd pfd = { .fd = cs->lfd, .events = POLLIN, .revents = 0 };
        poll(&pfd, 1, 200);
        /* Keep the registry bounded: join + free connections whose peer
           disconnected (their threads closed the fd and marked dead). */
        reap_conns(cs);
        if (atomic_load_explicit(&cs->stopping, memory_order_relaxed)) break;
        if (pfd.revents == 0) continue;
        int cfd = accept(cs->lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break; /* listener closed (stopping) */
        }
        conn_t *c = calloc(1, sizeof(*c));
        if (!c) { close(cfd); continue; }
        c->fd = cfd;
        conn_arg_t *ca = calloc(1, sizeof(*ca));
        if (!ca) { close(cfd); free(c); continue; }
        ca->cs = cs;
        ca->fd = cfd;
        ca->conn = c;
        pthread_mutex_lock(&cs->lock);
        c->next = cs->conns;
        cs->conns = c;
        pthread_mutex_unlock(&cs->lock);
        if (pthread_create(&c->tid, NULL, conn_thread, ca) != 0) {
            pthread_mutex_lock(&cs->lock);
            conn_t **pp = &cs->conns;
            while (*pp && *pp != c) pp = &(*pp)->next;
            if (*pp == c) *pp = c->next;
            pthread_mutex_unlock(&cs->lock);
            close(cfd);
            free(c);
            free(ca);
            continue;
        }
    }
    return NULL;
}

/* ---------- heartbeat emitter ---------- */

static void *hb_thread(void *arg) {
    control_server_t *cs = (control_server_t *)arg;
    long interval = cs->heartbeat_interval_ms;
    /* Beep the control liveness epoch at least every timeout_ms/3 even when
       the heartbeat interval is configured longer (or 0): the control
       thread's liveness must not depend on clients sending requests. */
    long step = interval;
    if (cs->watchdog && cs->watchdog->timeout_ms > 0) {
        long max_step = cs->watchdog->timeout_ms / 3;
        if (max_step < 50) max_step = 50;
        if (step <= 0 || step > max_step) step = max_step;
    }
    long long last_beep = watchdog_monotonic_ms();
    long long last_emit = last_beep;
    while (!atomic_load_explicit(&cs->stopping, memory_order_relaxed)) {
        /* Sleep in short slices so control_stop() joins within ~100 ms even
           when `step` or `interval` is many seconds. */
        struct timespec ts = { 0, 100 * 1000000L };
        nanosleep(&ts, NULL);
        if (atomic_load_explicit(&cs->stopping, memory_order_relaxed)) break;
        long long now = watchdog_monotonic_ms();
        if (cs->watchdog && now - last_beep >= step) {
            last_beep = now;
            watchdog_beep(cs->watchdog);
        }
        if (interval > 0 && now - last_emit >= interval) {
            last_emit = now;
            control_heartbeat_tick(cs);
        }
    }
    return NULL;
}

void control_heartbeat_tick(control_server_t *cs) {
    if (!cs) return;
    if (cs->watchdog) watchdog_beep(cs->watchdog);
    char ck[65] = "";
    unsigned long long gen = 0;
    policy_store_snapshot(cs->store, NULL, ck, &gen);

    json_value_t *hb = json_object();
    json_object_set(hb, "uptime_ms",
                    json_number((double)(watchdog_monotonic_ms() - cs->start_ms)));
    json_object_set(hb, "policy_checksum", json_string(ck));
    json_object_set(hb, "generation", json_number((double)gen));
    json_value_t *msg = json_object();
    json_object_set(msg, "heartbeat", hb);
    control_broadcast(cs, msg);
    json_free(msg);
}

/* ---------- broadcast ---------- */

size_t control_broadcast(control_server_t *cs, const json_value_t *msg) {
    if (!cs || !msg) return 0;
    char *s = json_stringify(msg, 0);
    if (!s) return 0;
    size_t ok = 0;

    pthread_mutex_lock(&cs->lock);
    conn_t **pp = &cs->conns;
    while (*pp) {
        conn_t *c = *pp;
        if (atomic_load_explicit(&c->dead, memory_order_acquire)) {
            /* Thread exited (fd closed under this lock); the reaper joins
               and frees it — just skip it here. */
            pp = &c->next;
            continue;
        }
        int rc = conn_write(c->fd, s);
        if (rc == 0) rc = conn_write(c->fd, "\n");
        if (rc == 0) {
            ok++;
            pp = &c->next;
        } else {
            /* Peer gone: the conn thread observes the broken pipe and runs
               its own exit path (close + dead) — drop nothing here. */
            pp = &c->next;
        }
    }
    pthread_mutex_unlock(&cs->lock);
    free(s);
    return ok;
}

size_t control_emit_quarantine(control_server_t *cs, const char *family,
                               const char *ip, long timeout_secs,
                               const char *mark, long long rule_id) {
    if (!cs) return 0;
    json_value_t *ev = json_object();
    json_object_set(ev, "family", json_string(family ? family : "ipv4"));
    json_object_set(ev, "ip", json_string(ip ? ip : ""));
    json_object_set(ev, "timeout", json_number((double)timeout_secs));
    json_object_set(ev, "mark", json_string(mark ? mark : ""));
    json_object_set(ev, "rule_id", json_number((double)rule_id));
    json_value_t *msg = json_object();
    json_object_set(msg, "quarantine", ev);
    size_t n = control_broadcast(cs, msg);
    json_free(msg);
    return n;
}

size_t control_emit_flow_verdict(control_server_t *cs,
                                 const char *app_proto, int confidence,
                                 const char *src_ip, const char *dst_ip,
                                 uint16_t src_port, uint16_t dst_port,
                                 uint8_t ip_proto,
                                 const char *ja3, const char *sni,
                                 const char *http_host,
                                 const char *dns_query,
                                 unsigned long long mark) {
    if (!cs) return 0;
    json_value_t *ev = json_object();
    json_object_set(ev, "app_proto", json_string(app_proto ? app_proto : "unknown"));
    json_object_set(ev, "confidence", json_number((double)confidence));
    json_object_set(ev, "src_ip", json_string(src_ip ? src_ip : ""));
    json_object_set(ev, "dst_ip", json_string(dst_ip ? dst_ip : ""));
    json_object_set(ev, "src_port", json_number((double)src_port));
    json_object_set(ev, "dst_port", json_number((double)dst_port));
    json_object_set(ev, "ip_proto", json_number((double)ip_proto));
    json_object_set(ev, "ja3", json_string(ja3 ? ja3 : ""));
    json_object_set(ev, "sni", json_string(sni ? sni : ""));
    json_object_set(ev, "http_host", json_string(http_host ? http_host : ""));
    json_object_set(ev, "dns_query", json_string(dns_query ? dns_query : ""));
    char markhex[16];
    snprintf(markhex, sizeof(markhex), "0x%08llX", (unsigned long long)mark);
    json_object_set(ev, "mark", json_string(markhex));
    json_value_t *msg = json_object();
    json_object_set(msg, "flow_verdict", ev);
    size_t n = control_broadcast(cs, msg);
    json_free(msg);
    return n;
}

size_t control_connection_count(control_server_t *cs) {
    if (!cs) return 0;
    pthread_mutex_lock(&cs->lock);
    size_t n = 0;
    for (conn_t *c = cs->conns; c; c = c->next) n++;
    pthread_mutex_unlock(&cs->lock);
    return n;
}

/* ---------- lifecycle ---------- */

control_server_t *control_start(const control_config_t *cfg, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!cfg || !cfg->socket_path || !*cfg->socket_path || !cfg->store) {
        if (err && errcap) snprintf(err, errcap, "invalid control config");
        return NULL;
    }
    control_server_t *cs = calloc(1, sizeof(*cs));
    if (!cs) {
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return NULL;
    }
    snprintf(cs->socket_path, sizeof(cs->socket_path), "%s", cfg->socket_path);
    cs->proto_version = cfg->proto_version > 0 ? cfg->proto_version : 1;
    cs->daemon_version = cfg->daemon_version;
    cs->store = cfg->store;
    cs->watchdog = cfg->watchdog;
    cs->heartbeat_interval_ms = cfg->heartbeat_interval_ms;
    cs->start_ms = watchdog_monotonic_ms();
    pthread_mutex_init(&cs->lock, NULL);

    /* Best-effort parent directory (systemd RuntimeDirectory covers services). */
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", cs->socket_path);
    char *slash = strrchr(dir, '/');
    if (slash && slash != dir) {
        *slash = '\0';
        mkdir(dir, 0755); /* EEXIST fine */
    }

    cs->lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cs->lfd < 0) {
        if (err && errcap) snprintf(err, errcap, "socket(): %s", strerror(errno));
        free(cs);
        return NULL;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t splen = strlen(cs->socket_path);
    if (splen >= sizeof(addr.sun_path)) {
        if (err && errcap) snprintf(err, errcap, "socket path too long");
        close(cs->lfd);
        free(cs);
        return NULL;
    }
    memcpy(addr.sun_path, cs->socket_path, splen + 1);
    unlink(cs->socket_path);
    if (bind(cs->lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(cs->lfd, 16) != 0) {
        if (err && errcap)
            snprintf(err, errcap, "bind/listen %s: %s", cs->socket_path, strerror(errno));
        close(cs->lfd);
        free(cs);
        return NULL;
    }
    /* 0660 + group nftmc: the co-located API (user nftmc) connects; best
       effort when the group/user layout differs (dev machines). */
    control_set_socket_owner(cs->socket_path, "nftmc");

    if (pthread_create(&cs->accept_tid, NULL, accept_thread, cs) != 0) {
        if (err && errcap) snprintf(err, errcap, "accept thread: %s", strerror(errno));
        close(cs->lfd);
        unlink(cs->socket_path);
        free(cs);
        return NULL;
    }
    cs->accept_running = 1;
    /* Run the periodic tick thread even when heartbeat emission is disabled
       (interval 0) as long as a watchdog is wired: it is what beeps the
       control liveness epoch on an otherwise idle daemon. */
    if ((cs->heartbeat_interval_ms > 0 || cs->watchdog != NULL) &&
        pthread_create(&cs->hb_tid, NULL, hb_thread, cs) == 0) {
        cs->hb_running = 1;
    }
    return cs;
}

void control_stop(control_server_t *cs) {
    if (!cs) return;
    atomic_store_explicit(&cs->stopping, 1, memory_order_relaxed);

    shutdown(cs->lfd, SHUT_RDWR);
    close(cs->lfd);
    if (cs->accept_running) pthread_join(cs->accept_tid, NULL);

    /* Take the registry and join every connection thread: each observes
       `stopping` within ~200 ms (SO_RCVTIMEO), closes its own fd under the
       registry lock and exits. control_stop never closes a fd another thread
       may still be using. */
    pthread_mutex_lock(&cs->lock);
    conn_t *list = cs->conns;
    cs->conns = NULL;
    pthread_mutex_unlock(&cs->lock);
    while (list) {
        conn_t *next = list->next;
        pthread_join(list->tid, NULL);
        free(list); /* fd: closed by the thread itself */
        list = next;
    }

    if (cs->hb_running) pthread_join(cs->hb_tid, NULL);

    pthread_mutex_destroy(&cs->lock);
    unlink(cs->socket_path);
    free(cs);
}
