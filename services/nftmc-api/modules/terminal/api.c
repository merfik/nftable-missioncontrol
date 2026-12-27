/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "terminal.h"
#include "nftmc_json.h"
#include "nftmc_ws.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define TERMINAL_DEFAULT_MAX 8
#define TERMINAL_DEFAULT_PER_USER 2
#define TERMINAL_DEFAULT_IDLE 900
#define TERMINAL_USER_SLOTS 128
#define TERMINAL_MAX_TRACK 128

typedef struct {
    int user_id;
    int count;
} user_slot_t;

typedef struct {
    int in_use;
    int client_fd;
    int master_fd;
    pid_t child;
} local_session_t;

typedef struct {
    int in_use;
    int client_fd;
    int node_fd;
} remote_session_t;

static struct {
    pthread_mutex_t mutex;
    pthread_cond_t drain_cond;
    int max_total;
    int max_per_user;
    int idle_seconds;
    int active_total;
    int shutting_down;
    user_slot_t users[TERMINAL_USER_SLOTS];
    local_session_t local[TERMINAL_MAX_TRACK];
    remote_session_t remote[TERMINAL_MAX_TRACK];
} g_term = {
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .drain_cond = PTHREAD_COND_INITIALIZER,
    .max_total = TERMINAL_DEFAULT_MAX,
    .max_per_user = TERMINAL_DEFAULT_PER_USER,
    .idle_seconds = TERMINAL_DEFAULT_IDLE,
};

void terminal_configure(int max_total, int max_per_user, int idle_seconds) {
    pthread_mutex_lock(&g_term.mutex);
    /* The tracking arrays are fixed size: cap configured limits so a
       misconfiguration cannot exceed the slot tables. */
    if (max_total > 0)
        g_term.max_total = max_total > TERMINAL_MAX_TRACK ? TERMINAL_MAX_TRACK : max_total;
    if (max_per_user > 0)
        g_term.max_per_user = max_per_user > TERMINAL_USER_SLOTS ? TERMINAL_USER_SLOTS : max_per_user;
    if (idle_seconds >= 0) g_term.idle_seconds = idle_seconds;
    pthread_mutex_unlock(&g_term.mutex);
}

int terminal_idle_seconds(void) {
    pthread_mutex_lock(&g_term.mutex);
    int v = g_term.idle_seconds;
    pthread_mutex_unlock(&g_term.mutex);
    return v;
}

int terminal_try_acquire(int user_id) {
    if (user_id <= 0) user_id = 0;
    int ok = 0;
    pthread_mutex_lock(&g_term.mutex);
    if (!g_term.shutting_down && g_term.active_total < g_term.max_total) {
        int slot = -1;
        for (int i = 0; i < TERMINAL_USER_SLOTS; i++) {
            if (g_term.users[i].count > 0 && g_term.users[i].user_id == user_id) {
                slot = i;
                break;
            }
        }
        if (slot < 0 && g_term.max_per_user > 0) {
            for (int i = 0; i < TERMINAL_USER_SLOTS; i++) {
                if (g_term.users[i].count == 0) { slot = i; break; }
            }
        }
        if (slot >= 0 && (g_term.max_per_user <= 0 || g_term.users[slot].count < g_term.max_per_user)) {
            g_term.users[slot].user_id = user_id;
            g_term.users[slot].count++;
            g_term.active_total++;
            ok = 1;
        }
    }
    pthread_mutex_unlock(&g_term.mutex);
    return ok;
}

void terminal_release(int user_id) {
    if (user_id <= 0) user_id = 0;
    pthread_mutex_lock(&g_term.mutex);
    for (int i = 0; i < TERMINAL_USER_SLOTS; i++) {
        if (g_term.users[i].count > 0 && g_term.users[i].user_id == user_id) {
            g_term.users[i].count--;
            if (g_term.users[i].count == 0) g_term.users[i].user_id = 0;
            break;
        }
    }
    if (g_term.active_total > 0) g_term.active_total--;
    if (g_term.active_total == 0) pthread_cond_broadcast(&g_term.drain_cond);
    pthread_mutex_unlock(&g_term.mutex);
}

static void terminal_wake_fd(int fd) {
    if (fd < 0) return;
    /* Sockets unblock poll/read/write; PTY masters may return ENOTSOCK. */
    if (shutdown(fd, SHUT_RDWR) != 0 && errno == ENOTSOCK) {
        /* Best effort: waking a PTY master cross-thread is unsafe to close here;
           local sessions are also woken by SIGHUP to the child process group. */
    }
}

int terminal_session_register_local(int client_fd, int master_fd, pid_t child) {
    int slot = -1;
    pthread_mutex_lock(&g_term.mutex);
    for (int i = 0; i < TERMINAL_MAX_TRACK; i++) {
        if (!g_term.local[i].in_use) {
            g_term.local[i].in_use = 1;
            g_term.local[i].client_fd = client_fd;
            g_term.local[i].master_fd = master_fd;
            g_term.local[i].child = child;
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_term.mutex);
    return slot;
}

void terminal_session_unregister_local(int slot) {
    if (slot < 0 || slot >= TERMINAL_MAX_TRACK) return;
    pthread_mutex_lock(&g_term.mutex);
    g_term.local[slot].in_use = 0;
    g_term.local[slot].client_fd = -1;
    g_term.local[slot].master_fd = -1;
    g_term.local[slot].child = 0;
    pthread_mutex_unlock(&g_term.mutex);
}

int terminal_session_register_remote(int client_fd, int node_fd) {
    int slot = -1;
    pthread_mutex_lock(&g_term.mutex);
    for (int i = 0; i < TERMINAL_MAX_TRACK; i++) {
        if (!g_term.remote[i].in_use) {
            g_term.remote[i].in_use = 1;
            g_term.remote[i].client_fd = client_fd;
            g_term.remote[i].node_fd = node_fd;
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_term.mutex);
    return slot;
}

void terminal_session_update_remote_node(int slot, int node_fd) {
    if (slot < 0 || slot >= TERMINAL_MAX_TRACK) return;
    pthread_mutex_lock(&g_term.mutex);
    if (g_term.remote[slot].in_use) g_term.remote[slot].node_fd = node_fd;
    pthread_mutex_unlock(&g_term.mutex);
}

void terminal_session_unregister_remote(int slot) {
    if (slot < 0 || slot >= TERMINAL_MAX_TRACK) return;
    pthread_mutex_lock(&g_term.mutex);
    g_term.remote[slot].in_use = 0;
    g_term.remote[slot].client_fd = -1;
    g_term.remote[slot].node_fd = -1;
    pthread_mutex_unlock(&g_term.mutex);
}

static int request_user_id(http_request_t *req) {
    if (!req || !req->session) return 0;
    return atoi(json_get_string(req->session, "user_id", "0"));
}

static int request_tenant_id(http_request_t *req) {
    if (!req || !req->session) return 1;
    return atoi(json_get_string(req->session, "tenant_id", "1"));
}

static void request_client_ip(http_request_t *req, char *out, size_t cap) {
    const char *ip = req ? http_get_header(req, "X-Real-IP") : NULL;
    if (!ip || !*ip || strlen(ip) > 45) {
        snprintf(out, cap, "local");
        return;
    }
    snprintf(out, cap, "%s", ip);
}

long long terminal_session_open(db_pool_t *pool, http_request_t *req, int server_id) {
    if (!pool || !req) return 0;
    int tenant_id = request_tenant_id(req);
    int user_id = request_user_id(req);
    char *username = (char *)(req->session ? json_get_string(req->session, "username", "") : "");
    char ip[46];
    request_client_ip(req, ip, sizeof(ip));
    char *ip_ptr = ip;

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return 0;
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO terminal_sessions (tenant_id,user_id,server_id,username,client_ip,status) "
        "VALUES (?,?,?,?,?,'open')");
    long long id = 0;
    if (stmt) {
        int rc;
        if (server_id > 0 && user_id > 0) {
            rc = db_stmt_exec(stmt, 1, &tenant_id, 1, &user_id, 1, &server_id,
                              2, &username, 2, &ip_ptr);
        } else if (server_id > 0) {
            rc = db_stmt_exec(stmt, 1, &tenant_id, 0, 1, &server_id,
                              2, &username, 2, &ip_ptr);
        } else if (user_id > 0) {
            rc = db_stmt_exec(stmt, 1, &tenant_id, 1, &user_id, 0,
                              2, &username, 2, &ip_ptr);
        } else {
            rc = db_stmt_exec(stmt, 1, &tenant_id, 0, 0,
                              2, &username, 2, &ip_ptr);
        }
        if (rc == 0) id = (long long)mysql_stmt_insert_id(stmt);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
    return id;
}

void terminal_session_close(db_pool_t *pool, long long session_id,
                            unsigned long long bytes_in, unsigned long long bytes_out,
                            const char *status, const char *reason) {
    if (!pool || session_id <= 0) return;
    char *status_copy = (char *)(status ? status : "closed");
    char *reason_copy = (char *)(reason && *reason ? reason : NULL);
    long long bi = (long long)bytes_in;
    long long bo = (long long)bytes_out;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn,
        "UPDATE terminal_sessions SET ended_at=NOW(), bytes_in=?, bytes_out=?, "
        "status=?, close_reason=? WHERE id=?");
    if (stmt) {
        if (reason_copy) {
            db_stmt_exec(stmt, 3, &bi, 3, &bo, 2, &status_copy, 2, &reason_copy,
                         3, &session_id);
        } else {
            db_stmt_exec(stmt, 3, &bi, 3, &bo, 2, &status_copy, 0, 3, &session_id);
        }
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

static int set_nonblocking(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int clamp_int(int v, int lo, int hi, int def) {
    return (v < lo || v > hi) ? def : v;
}

static void close_terminal(int fd, int master, pid_t child, int child_alive) {
    if (master >= 0) close(master);
    if (child_alive && child > 0) {
        kill(-child, SIGHUP);
        kill(child, SIGHUP);
        waitpid(child, NULL, 0);
        /* Clean up grandchildren that ignored SIGHUP but are still in the
           child's process group (ESRCH once the group is gone). */
        kill(-child, SIGKILL);
    }
    if (fd >= 0) close(fd);
}

/* Child environment: built in the parent BEFORE fork. clearenv()/setenv()
   are not async-signal-safe in a multithreaded process (they take internal
   malloc/env locks that a fork can leave held by another thread). */
static const char *const child_env[] = {
    "TERM=xterm-256color",
    "SHELL=/bin/bash",
    "HOME=/var/lib/nftmc",
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "USER=nftmc",
    "LOGNAME=nftmc",
    NULL
};

/* Conservative resource limits for an interactive shell: it must not be able
   to exhaust the control host (CPU time, file size, process count, cores). */
static void child_limits(void) {
    struct rlimit rl;
    rl.rlim_cur = 3600; rl.rlim_max = 7200;               /* RLIMIT_CPU 1h/2h */
    setrlimit(RLIMIT_CPU, &rl);
    rl.rlim_cur = 256; rl.rlim_max = 512; rl.rlim_cur *= 1024 * 1024; rl.rlim_max *= 1024 * 1024;
    setrlimit(RLIMIT_FSIZE, &rl);                          /* 256/512 MiB files */
    rl.rlim_cur = 512; rl.rlim_max = 512;                  /* RLIMIT_NPROC */
    setrlimit(RLIMIT_NPROC, &rl);
    rl.rlim_cur = 0; rl.rlim_max = 0;                      /* no core dumps */
    setrlimit(RLIMIT_CORE, &rl);
}

/* Bounded client-input backlog: pasted data is queued and drained to the PTY
   as it becomes writable, so a multi-MB paste cannot block the relay loop or
   be silently dropped on EAGAIN. */
#define TERMINAL_MAX_PENDING (4 * 1024 * 1024)

static int pending_append(char **buf, size_t *cap, size_t *len,
                          const char *data, size_t n) {
    if (!data || n == 0) return 0;
    size_t need = *len + n;
    if (need > TERMINAL_MAX_PENDING) return -1;
    if (need > *cap) {
        size_t ncap = *cap ? *cap : 4096;
        while (ncap < need) {
            if (ncap > TERMINAL_MAX_PENDING / 2) { ncap = TERMINAL_MAX_PENDING; break; }
            ncap *= 2;
        }
        char *nbuf = realloc(*buf, ncap);
        if (!nbuf) return -1;
        *buf = nbuf;
        *cap = ncap;
    }
    memcpy(*buf + *len, data, n);
    *len = need;
    return 0;
}

static int terminal_close_code(const char *reason) {
    if (strcmp(reason, "poll error") == 0 ||
        strcmp(reason, "pty read error") == 0 ||
        strcmp(reason, "pty write error") == 0)
        return 1011;
    if (strcmp(reason, "client protocol error") == 0) return 1002;
    if (strcmp(reason, "input backlog too large") == 0) return 1011;
    return 1000;
}

static void handle_terminal_ws(int fd, http_request_t *req, void *ud) {
    db_pool_t *pool = ud;
    int user_id = request_user_id(req);
    if (!terminal_try_acquire(user_id)) {
        ws_send(fd, WS_OPCODE_TEXT, "terminal limit reached\n", 23);
        ws_send_close(fd, 1011, NULL, 0);
        close(fd);
        return;
    }

    int cols = 80, rows = 24;
    const char *c = http_get_query_param(req->query, "cols");
    const char *r = http_get_query_param(req->query, "rows");
    if (c) cols = clamp_int(atoi(c), 10, 500, 80);
    if (r) rows = clamp_int(atoi(r), 5, 300, 24);

    struct winsize ws = { .ws_row = (unsigned short)rows, .ws_col = (unsigned short)cols };
    int master = -1;
    pid_t child = forkpty(&master, NULL, NULL, &ws);
    if (child == 0) {
        for (int i = 3; i < 1024; i++) close(i);
        child_limits();
        char *const child_argv[] = { "bash", "-l", NULL };
        execve("/bin/bash", child_argv, (char *const *)child_env);
        _exit(127);
    }
    if (child < 0) {
        ws_send(fd, WS_OPCODE_TEXT, "failed to start shell\n", 22);
        ws_send_close(fd, 1011, NULL, 0);
        close(fd);
        terminal_release(user_id);
        return;
    }

    int track_slot = terminal_session_register_local(fd, master, child);
    long long session_id = terminal_session_open(pool, req, 0);
    set_nonblocking(master);
    char io[16384];
    int child_alive = 1;
    int idle = terminal_idle_seconds();
    time_t last_activity = time(NULL);
    unsigned long long bytes_in = 0, bytes_out = 0;
    const char *close_reason = "client closed";
    char *pending = NULL;
    size_t pending_cap = 0, pending_len = 0, pending_off = 0;

    for (;;) {
        int wait_ms = 60000;
        if (idle > 0) {
            time_t now = time(NULL);
            long remaining = (long)idle - (long)(now - last_activity);
            if (remaining <= 0) { close_reason = "idle timeout"; break; }
            long ms = remaining * 1000;
            if (ms < wait_ms) wait_ms = ms > 0 ? (int)ms : 1;
        }
        struct pollfd pfds[2] = {
            { .fd = master,
              .events = POLLIN | (pending_len > pending_off ? POLLOUT : 0) },
            { .fd = fd, .events = POLLIN },
        };
        int pr = poll(pfds, 2, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            /* Shutdown wakes sockets via shutdown(); treat as normal close. */
            if (errno == EINVAL || errno == EBADF) { close_reason = "client closed"; break; }
            close_reason = "poll error";
            break;
        }
        if (pr == 0) {
            if (ws_send(fd, WS_OPCODE_PING, NULL, 0) != 0) { close_reason = "client closed"; break; }
            continue;
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(master, io, sizeof(io));
            if (n > 0) {
                bytes_out += (unsigned long long)n;
                last_activity = time(NULL);
                if (ws_send_message(fd, WS_OPCODE_BINARY, io, (size_t)n) != 0) {
                    close_reason = "client closed";
                    break;
                }
            } else if (n == 0) {
                close_reason = "shell exited";
                break;
            } else if (errno == EIO) {
                /* Linux reports EIO on the master once the slave is gone. */
                close_reason = "shell exited";
                break;
            } else if (errno != EAGAIN && errno != EINTR) {
                close_reason = "pty read error";
                break;
            }
        }

        if ((pfds[0].revents & POLLOUT) && pending_len > pending_off) {
            size_t n = pending_len - pending_off;
            ssize_t w = write(master, pending + pending_off, n);
            if (w > 0) {
                bytes_in += (unsigned long long)w;
                pending_off += (size_t)w;
                if (pending_off == pending_len) { pending_off = pending_len = 0; }
            } else if (w < 0 && errno != EAGAIN && errno != EINTR) {
                close_reason = "pty write error";
                break;
            }
        }

        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            int op = 0;
            char *msg = NULL;
            size_t mlen = 0;
            int rrc = ws_recv_message(fd, &op, &msg, &mlen);
            if (rrc != 0) {
                close_reason = (rrc == -2) ? "client protocol error" : "client closed";
                break;
            }
            int stop = 0;
            if (op == WS_OPCODE_CLOSE) {
                int code = 1000;
                ws_parse_close_code(msg, mlen, &code);
                ws_send_close(fd, code, NULL, 0);
                stop = 1;
            } else if (op == WS_OPCODE_PING) {
                if (ws_send(fd, WS_OPCODE_PONG, msg, mlen) != 0) stop = 1;
            } else if (op == WS_OPCODE_TEXT || op == WS_OPCODE_BINARY) {
                char *err = NULL;
                json_value_t *j = json_parse(msg, mlen, &err);
                free(err);
                if (j) {
                    last_activity = time(NULL);
                    const char *type = json_get_string(j, "type", "");
                    if (strcmp(type, "input") == 0) {
                        const char *data = json_get_string(j, "data", "");
                        if (pending_append(&pending, &pending_cap, &pending_len,
                                           data, strlen(data)) != 0) {
                            close_reason = "input backlog too large";
                            stop = 1;
                        }
                    } else if (strcmp(type, "resize") == 0) {
                        int nc = clamp_int((int)json_get_number(j, "cols", 80), 10, 500, 80);
                        int nr = clamp_int((int)json_get_number(j, "rows", 24), 5, 300, 24);
                        struct winsize nws = { .ws_row = (unsigned short)nr,
                                               .ws_col = (unsigned short)nc };
                        if (ioctl(master, TIOCSWINSZ, &nws) == 0) kill(child, SIGWINCH);
                    }
                    json_free(j);
                }
            }
            free(msg);
            if (stop) break;
        }

        int status;
        if (waitpid(child, &status, WNOHANG) == child) { child_alive = 0; close_reason = "shell exited"; break; }
    }

    free(pending);
    /* Tell the browser why the session ended before closing the socket; a
       client hangup already received our CLOSE echo in the loop above. */
    if (strcmp(close_reason, "client closed") != 0)
        ws_send_close(fd, terminal_close_code(close_reason), NULL, 0);
    terminal_session_unregister_local(track_slot);
    close_terminal(fd, master, child, child_alive);
    int status_error = strcmp(close_reason, "poll error") == 0 ||
                       strcmp(close_reason, "pty read error") == 0 ||
                       strcmp(close_reason, "pty write error") == 0;
    terminal_session_close(pool, session_id, bytes_in, bytes_out,
                           status_error ? "error" : "closed",
                           close_reason);
    terminal_release(user_id);
}

int terminal_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_stream_route(srv, "GET", "/api/v1/terminal", handle_terminal_ws, pool);
    return 0;
}

int terminal_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void terminal_shutdown(void) {
    local_session_t local[TERMINAL_MAX_TRACK];
    remote_session_t remote[TERMINAL_MAX_TRACK];
    int local_n = 0;
    int remote_n = 0;

    pthread_mutex_lock(&g_term.mutex);
    g_term.shutting_down = 1;
    for (int i = 0; i < TERMINAL_MAX_TRACK; i++) {
        if (g_term.local[i].in_use) local[local_n++] = g_term.local[i];
        if (g_term.remote[i].in_use) remote[remote_n++] = g_term.remote[i];
    }
    pthread_mutex_unlock(&g_term.mutex);

    /* Wake handlers without closing fds they own. */
    for (int i = 0; i < local_n; i++) {
        if (local[i].child > 0) {
            kill(-local[i].child, SIGHUP);
            kill(local[i].child, SIGHUP);
        }
        terminal_wake_fd(local[i].client_fd);
        terminal_wake_fd(local[i].master_fd);
    }
    for (int i = 0; i < remote_n; i++) {
        terminal_wake_fd(remote[i].client_fd);
        terminal_wake_fd(remote[i].node_fd);
    }

    /* Bounded drain: handlers release counters and close their own resources. */
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 2;
    pthread_mutex_lock(&g_term.mutex);
    while (g_term.active_total > 0) {
        int rc = pthread_cond_timedwait(&g_term.drain_cond, &g_term.mutex, &deadline);
        if (rc == ETIMEDOUT) break;
    }
    pthread_mutex_unlock(&g_term.mutex);
}
