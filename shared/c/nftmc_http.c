/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "nftmc_http.h"
#include <ctype.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <strings.h>
#include "nftmc_ws.h"

#define MAX_HEADERS 64
#define MAX_HEADER_LEN 4096
/* 16 MiB: enough for a maximum-size named set document (65536 elements). */
#define MAX_BODY_LEN (16 * 1024 * 1024)

static int write_all(int fd, const char *buf, size_t len);

struct http_server {
    int listen_fd;
    char *socket_path;
    struct {
        char *method;
        char *path;
        http_handler_t handler;
        http_stream_handler_t stream_handler;
        void *user_data;
    } *routes;
    size_t route_count;
    size_t route_capacity;
    http_auth_fn auth_fn;
    void *auth_data;
    http_access_fn access_fn;
    void *access_data;
    http_audit_fn audit_fn;
    void *audit_data;
    http_stats_t stats;
    pthread_mutex_t stats_mutex;
    /* Serialises local mutating handlers (module state was written for a
       single-threaded server); node proxy and terminal traffic bypass it. */
    pthread_mutex_t mutation_mutex;

    /* Bounded worker pool: the accept loop only enqueues client fds. */
    pthread_t *workers;
    int worker_count;
    int worker_target;
    int queue_target;
    int workers_started;
    int *queue;
    size_t queue_capacity;
    size_t queue_head;
    size_t queue_tail;
    size_t queue_count;
    int queue_shutdown;
    pthread_mutex_t queue_mutex;
    pthread_cond_t queue_not_empty;
    pthread_cond_t queue_not_full;
    /* Self-pipe: the signal handler only writes a byte to wake poll(). */
    int wake_pipe[2];
    volatile sig_atomic_t stop_requested;
};

static void record_status(http_stats_t *st, int status) {
    if (status >= 200 && status < 300) st->responses_2xx++;
    else if (status >= 300 && status < 400) st->responses_3xx++;
    else if (status >= 400 && status < 500) st->responses_4xx++;
    else if (status >= 500) st->responses_5xx++;
}

/* Workers update the shared counters concurrently. */
static void stats_request(http_server_t *srv) {
    pthread_mutex_lock(&srv->stats_mutex);
    srv->stats.requests_total++;
    pthread_mutex_unlock(&srv->stats_mutex);
}

static void stats_auth_rejected(http_server_t *srv) {
    pthread_mutex_lock(&srv->stats_mutex);
    srv->stats.auth_rejected++;
    pthread_mutex_unlock(&srv->stats_mutex);
}

static void stats_access_denied(http_server_t *srv) {
    pthread_mutex_lock(&srv->stats_mutex);
    srv->stats.access_denied++;
    pthread_mutex_unlock(&srv->stats_mutex);
}

static void stats_status(http_server_t *srv, int status) {
    pthread_mutex_lock(&srv->stats_mutex);
    record_status(&srv->stats, status);
    pthread_mutex_unlock(&srv->stats_mutex);
}

/* Client sockets get a bounded lifetime so one slow peer cannot stall the
   single-threaded server forever. */
#define CLIENT_RECV_TIMEOUT_SEC 10
#define CLIENT_SEND_TIMEOUT_SEC 10

typedef struct {
    int fd;
    http_stream_handler_t handler;
    void *user_data;
    http_request_t *req;
} stream_job_t;

static void *stream_thread(void *arg) {
    stream_job_t *job = arg;
    job->handler(job->fd, job->req, job->user_data);
    http_request_free(job->req);
    free(job->req);
    free(job);
    return NULL;
}

/* 101 handshake for a WebSocket upgrade. Returns 0 on success. */
static int ws_handshake(int fd, http_request_t *req) {
    const char *upgrade = http_get_header(req, "Upgrade");
    const char *key = http_get_header(req, "Sec-WebSocket-Key");
    const char *version = http_get_header(req, "Sec-WebSocket-Version");
    if (!upgrade || strcasecmp(upgrade, "websocket") != 0 || !key) return -1;
    if (version && strcmp(version, "13") != 0) return -2;

    char accept[64];
    if (ws_accept_key(key, accept, sizeof(accept)) != 0) return -1;

    char proto[256] = "";
    const char *requested = http_get_header(req, "Sec-WebSocket-Protocol");
    if (requested) {
        size_t n = strcspn(requested, ", ");
        if (n > 0 && n < sizeof(proto)) {
            int ok = 1;
            for (size_t i = 0; i < n; i++) {
                unsigned char c = (unsigned char)requested[i];
                if (!isalnum(c) && !strchr("._-!$&'*+^`|~", c)) { ok = 0; break; }
            }
            if (ok) {
                memcpy(proto, requested, n);
                proto[n] = '\0';
            }
        }
    }

    char response[1024];
    int len = snprintf(response, sizeof(response),
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n", accept);
    if (proto[0]) {
        len += snprintf(response + len, sizeof(response) - (size_t)len,
                        "Sec-WebSocket-Protocol: %s\r\n", proto);
    }
    len += snprintf(response + len, sizeof(response) - (size_t)len, "\r\n");
    if (len < 0 || (size_t)len >= sizeof(response)) return -1;
    return write_all(fd, response, (size_t)len) == 0 ? 0 : -1;
}

static void set_client_timeouts(int fd) {
    struct timeval tv;
    tv.tv_sec = CLIENT_RECV_TIMEOUT_SEC;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = CLIENT_SEND_TIMEOUT_SEC;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

http_server_t *http_server_create(const char *socket_path, int backlog) {
    http_server_t *srv = calloc(1, sizeof(http_server_t));
    if (!srv) return NULL;
    if (backlog < 1) backlog = 1;
    if (backlog > SOMAXCONN) backlog = SOMAXCONN;
    srv->socket_path = strdup(socket_path);
    
    srv->listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) { free(srv->socket_path); free(srv); return NULL; }
    (void)fcntl(srv->listen_fd, F_SETFD, FD_CLOEXEC);
    
    unlink(socket_path);
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);
    
    if (bind(srv->listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(srv->listen_fd); free(srv->socket_path); free(srv); return NULL;
    }
    if (listen(srv->listen_fd, backlog) < 0) {
        close(srv->listen_fd); free(srv->socket_path); free(srv); return NULL;
    }
    (void)chmod(socket_path, 0660);
    set_nonblocking(srv->listen_fd);
    srv->wake_pipe[0] = srv->wake_pipe[1] = -1;
    if (pipe(srv->wake_pipe) == 0) {
        set_nonblocking(srv->wake_pipe[0]);
        set_nonblocking(srv->wake_pipe[1]);
        (void)fcntl(srv->wake_pipe[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(srv->wake_pipe[1], F_SETFD, FD_CLOEXEC);
    }
    pthread_mutex_init(&srv->stats_mutex, NULL);
    pthread_mutex_init(&srv->mutation_mutex, NULL);
    pthread_mutex_init(&srv->queue_mutex, NULL);
    pthread_cond_init(&srv->queue_not_empty, NULL);
    pthread_cond_init(&srv->queue_not_full, NULL);
    srv->worker_target = 4;
    srv->queue_target = 128;
    return srv;
}

void http_server_set_workers(http_server_t *srv, int workers, int queue_depth) {
    if (!srv) return;
    if (workers > 0) srv->worker_target = workers;
    if (queue_depth > 0) srv->queue_target = queue_depth;
}

void http_server_destroy(http_server_t *srv) {
    if (!srv) return;
    http_server_stop(srv);
    close(srv->listen_fd);
    unlink(srv->socket_path);
    for (size_t i = 0; i < srv->route_count; i++) {
        free(srv->routes[i].method);
        free(srv->routes[i].path);
    }
    free(srv->routes);
    free(srv->queue);
    free(srv->workers);
    free(srv->socket_path);
    if (srv->wake_pipe[0] >= 0) close(srv->wake_pipe[0]);
    if (srv->wake_pipe[1] >= 0) close(srv->wake_pipe[1]);
    pthread_mutex_destroy(&srv->stats_mutex);
    pthread_mutex_destroy(&srv->mutation_mutex);
    pthread_mutex_destroy(&srv->queue_mutex);
    pthread_cond_destroy(&srv->queue_not_empty);
    pthread_cond_destroy(&srv->queue_not_full);
    free(srv);
}

void http_server_set_auth(http_server_t *srv, http_auth_fn fn, void *user_data) {
    if (!srv) return;
    srv->auth_fn = fn;
    srv->auth_data = user_data;
}

void http_server_get_stats(http_server_t *srv, http_stats_t *out) {
    if (!srv || !out) return;
    pthread_mutex_lock(&srv->stats_mutex);
    *out = srv->stats;
    pthread_mutex_unlock(&srv->stats_mutex);
}

void http_server_set_access(http_server_t *srv, http_access_fn fn, void *user_data) {
    if (!srv) return;
    srv->access_fn = fn;
    srv->access_data = user_data;
}

void http_server_set_audit(http_server_t *srv, http_audit_fn fn, void *user_data) {
    if (!srv) return;
    srv->audit_fn = fn;
    srv->audit_data = user_data;
}

int http_server_add_route(http_server_t *srv, const char *method, const char *path, http_handler_t handler, void *user_data) {
    if (srv->route_count == srv->route_capacity) {
        size_t cap = srv->route_capacity ? srv->route_capacity * 2 : 16;
        srv->routes = realloc(srv->routes, cap * sizeof(*srv->routes));
        srv->route_capacity = cap;
    }
    srv->routes[srv->route_count].method = strdup(method);
    srv->routes[srv->route_count].path = strdup(path);
    srv->routes[srv->route_count].handler = handler;
    srv->routes[srv->route_count].stream_handler = NULL;
    srv->routes[srv->route_count].user_data = user_data;
    srv->route_count++;
    return 0;
}

int http_server_add_stream_route(http_server_t *srv, const char *method, const char *path,
                                 http_stream_handler_t handler, void *user_data) {
    if (!srv || !handler) return -1;
    if (http_server_add_route(srv, method, path, NULL, user_data) != 0) return -1;
    srv->routes[srv->route_count - 1].stream_handler = handler;
    return 0;
}

static int parse_request(int client_fd, http_request_t *req) {
    char buf[MAX_HEADER_LEN];
    size_t buf_len = 0;
    int first_line = 1;
    int complete = 0;
    size_t body_start = 0;

    buf[0] = '\0';

    while (!complete) {
        char *line_start = buf;
        char *line_end;

        /* Read more data first (blocking until at least 1 byte). */
        if (buf_len == 0 || strstr(buf, "\r\n\r\n") == NULL) {
            if (buf_len >= sizeof(buf) - 1) return -1;
            ssize_t n = read(client_fd, buf + buf_len, sizeof(buf) - buf_len - 1);
            if (n <= 0) return -1;
            buf_len += n;
            buf[buf_len] = '\0';
        }

        /* Process every complete line currently buffered. */
        while ((line_end = strstr(line_start, "\r\n")) != NULL) {
            *line_end = '\0';
            if (first_line) {
                /* strtok_r: worker threads parse requests concurrently and
                   strtok()'s static state would mix clients' request lines. */
                char *saveptr = NULL;
                char *method = strtok_r(line_start, " ", &saveptr);
                char *path = strtok_r(NULL, " ", &saveptr);
                char *version = strtok_r(NULL, " ", &saveptr);
                if (!method || !path || !version) return -1;
                req->method = strdup(method);
                req->path = strdup(path);
                req->version = strdup(version);
                /* Split the query string so route matching only sees the path. */
                if (req->path) {
                    char *q = strchr(req->path, '?');
                    if (q) {
                        req->query = strdup(q + 1);
                        *q = '\0';
                    }
                }
                first_line = 0;
            } else if (*line_start == '\0') {
                complete = 1;
                body_start = (size_t)(line_end + 2 - buf);
                break;
            } else {
                /* Reject rather than silently drop: dropped headers (possibly
                   Authorization/Content-Length) would desync auth decisions. */
                if (req->header_count >= MAX_HEADERS) return -1;
                char **nh = realloc(req->headers, (req->header_count + 1) * sizeof(char*));
                if (!nh) return -1;
                req->headers = nh;
                char *hdr = strdup(line_start);
                if (!hdr) return -1;
                req->headers[req->header_count++] = hdr;
            }
            line_start = line_end + 2;
        }

        if (complete) break;

        /* Shift any partial trailing line to the front for the next read. */
        {
            size_t remaining = buf_len - (size_t)(line_start - buf);
            if (remaining > 0 && line_start != buf) {
                memmove(buf, line_start, remaining);
            }
            buf_len = remaining;
            buf[buf_len] = '\0';
        }
    }

    const char *cl = http_get_header(req, "Content-Length");
    if (cl) {
        /* Strict Content-Length: exactly one header, digits only, bounded. */
        static const char CL_KEY[] = "Content-Length";
        size_t klen = sizeof(CL_KEY) - 1;
        size_t cl_count = 0;
        for (size_t i = 0; i < req->header_count; i++) {
            if (strncasecmp(req->headers[i], CL_KEY, klen) == 0 && req->headers[i][klen] == ':')
                cl_count++;
        }
        char *end = NULL;
        unsigned long long v = strtoull(cl, &end, 10);
        while (*end == ' ' || *end == '\t') end++;
        /* Reject empty or non-digit values (end == cl: nothing consumed),
           but an explicit "0" is valid: the in-repo HTTP client sends
           Content-Length: 0 on every bodyless request (GET/HEAD/DELETE),
           so rejecting v == 0 made all panel->node calls fail with 400.
           One-request-per-connection (no keep-alive) plus the client's
           extra-header injection checks keep CL:0 smuggling-safe. */
        if (cl_count != 1 || *end != '\0' || end == cl || v > (unsigned long long)MAX_BODY_LEN)
            return -1;
        size_t len = (size_t)v;
        req->body = malloc(len + 1);
        if (!req->body) return -1;
        size_t read_len = 0;
        /* First consume any body bytes already buffered after the headers. */
        size_t buffered = buf_len - body_start;
        if (buffered > len) buffered = len;
        if (buffered > 0) {
            memcpy(req->body, buf + body_start, buffered);
            read_len = buffered;
        }
        while (read_len < len) {
            ssize_t n = read(client_fd, req->body + read_len, len - read_len);
            if (n <= 0) { free(req->body); req->body = NULL; return -1; }
            read_len += n;
        }
        req->body[len] = '\0';
        req->body_len = len;
        char *err = NULL;
        req->json = json_parse(req->body, len, &err);
        if (err) free(err);
    }
    return 0;
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void send_response(int client_fd, http_response_t *res) {
    char status_text[64];
    switch (res->status) {
        case 200: strcpy(status_text, "OK"); break;
        case 201: strcpy(status_text, "Created"); break;
        case 204: strcpy(status_text, "No Content"); break;
        case 400: strcpy(status_text, "Bad Request"); break;
        case 401: strcpy(status_text, "Unauthorized"); break;
        case 403: strcpy(status_text, "Forbidden"); break;
        case 404: strcpy(status_text, "Not Found"); break;
        case 405: strcpy(status_text, "Method Not Allowed"); break;
        case 409: strcpy(status_text, "Conflict"); break;
        case 500: strcpy(status_text, "Internal Server Error"); break;
        default: snprintf(status_text, sizeof(status_text), "%d", res->status); break;
    }
    
    char header_buf[8192];
    size_t hlen = (size_t)snprintf(header_buf, sizeof(header_buf),
        "HTTP/1.1 %d %s\r\n"
        "Connection: close\r\n",
        res->status, status_text);
    
    for (size_t i = 0; i < res->header_count && hlen < sizeof(header_buf); i++) {
        int n = snprintf(header_buf + hlen, sizeof(header_buf) - hlen, "%s\r\n", res->headers[i]);
        if (n < 0) break;
        hlen += (size_t)n;
    }
    if (hlen < sizeof(header_buf)) {
        int n = snprintf(header_buf + hlen, sizeof(header_buf) - hlen,
                         "Content-Length: %zu\r\n\r\n", res->body_len);
        if (n > 0) hlen += (size_t)n;
    }
    if (hlen > sizeof(header_buf)) hlen = sizeof(header_buf);
    
    if (write_all(client_fd, header_buf, hlen) != 0) return;
    if (res->body && res->body_len > 0) {
        (void)write_all(client_fd, res->body, res->body_len);
    }
}

static int match_route_pattern(const char *pattern, const char *path, char **params, int *param_count) {
    const char *p = pattern;
    const char *q = path;
    *param_count = 0;
    
    while (*p && *q) {
        /* Trailing wildcard: capture the rest of the path (including '/'). */
        if (*p == '*' && *(p + 1) == '\0') {
            if (*param_count < 16) {
                params[*param_count] = strdup(q);
                (*param_count)++;
            }
            return 1;
        }
        if (*p == '{') {
            const char *end = strchr(p, '}');
            if (!end) return 0;
            const char *next = end + 1;
            const char *val_start = q;
            while (*q && *q != '/' && *q != *next) q++;
            size_t len = q - val_start;
            if (*param_count < 16) {
                params[*param_count] = strndup(val_start, len);
                (*param_count)++;
            }
            p = next;
        } else if (*p == *q) {
            p++; q++;
        } else {
            for (int i = 0; i < *param_count; i++) free(params[i]);
            *param_count = 0;
            return 0;
        }
    }
    if (*p == '*' && *(p + 1) == '\0') {
        if (*param_count < 16) {
            params[*param_count] = strdup(q);
            (*param_count)++;
        }
        return 1;
    }
    if (*p == '\0' && *q == '\0') return 1;
    if (*p == '\0' && *q == '/' && *(q+1) == '\0') return 1;
    for (int i = 0; i < *param_count; i++) free(params[i]);
    *param_count = 0;
    return 0;
}

size_t http_server_route_count(http_server_t *srv) { return srv ? srv->route_count : 0; }

static void block_shutdown_signals(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
}

static void handle_client(http_server_t *srv, int client_fd) {
    http_request_t req = {0};
    http_response_t res = {0};
    http_response_init(&res);
    int streamed = 0;

    /* Defense in depth: only the trusted nginx worker (same group as this
       service), this service itself, or root may talk to the API socket -
       even if socket permissions were ever loosened. */
    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0) {
        int trusted = (cred.uid == 0) || (cred.uid == geteuid()) || (cred.gid == getegid());
        if (!trusted) {
            close(client_fd);
            return;
        }
    }

    stats_request(srv);

    if (parse_request(client_fd, &req) == 0) {
        if (srv->auth_fn && srv->auth_fn(&req, srv->auth_data) != 0) {
            stats_auth_rejected(srv);
            http_response_set_header(&res, "WWW-Authenticate", "Bearer");
            http_response_text(&res, 401, "Unauthorized");
        } else if (srv->access_fn && srv->access_fn(&req, srv->access_data) != 0) {
            stats_access_denied(srv);
            http_response_text(&res, 403, "Forbidden");
            if (srv->audit_fn) srv->audit_fn(&req, res.status, res.body, srv->audit_data);
        } else {
            int handled = 0;
            for (size_t i = 0; i < srv->route_count; i++) {
                if (strcmp(srv->routes[i].method, "*") != 0 &&
                    strcasecmp(srv->routes[i].method, req.method) != 0) continue;
                char *params[16] = {0};
                int param_count = 0;
                if (match_route_pattern(srv->routes[i].path, req.path, params, &param_count)) {
                    req.route_param_count = param_count;
                    for (int j = 0; j < param_count; j++) req.route_params[j] = params[j];
                    req.user_data = srv->routes[i].user_data;
                    if (srv->routes[i].stream_handler) {
                        int hs = ws_handshake(client_fd, &req);
                        if (hs == 0) {
                            /* Audit the WebSocket upgrade (terminal opens are
                               security-relevant reads). */
                            if (srv->audit_fn)
                                srv->audit_fn(&req, 101, NULL, srv->audit_data);
                            stream_job_t *job = calloc(1, sizeof(*job));
                            http_request_t *treq = malloc(sizeof(*treq));
                            if (job && treq) {
                                *treq = req;              /* move ownership */
                                memset(&req, 0, sizeof(req));
                                job->fd = client_fd;
                                job->handler = srv->routes[i].stream_handler;
                                job->user_data = srv->routes[i].user_data;
                                job->req = treq;
                                pthread_t th;
                                if (pthread_create(&th, NULL, stream_thread, job) == 0) {
                                    pthread_detach(th);
                                    streamed = 1;
                                } else {
                                    http_request_free(treq);
                                    free(treq);
                                    free(job);
                                    http_response_text(&res, 500, "Cannot start stream");
                                }
                            } else {
                                free(job);
                                free(treq);
                                http_response_text(&res, 500, "Out of memory");
                            }
                        } else if (hs == -2) {
                            http_response_set_header(&res, "Sec-WebSocket-Version", "13");
                            http_response_text(&res, 426, "Upgrade Required");
                        } else {
                            http_response_text(&res, 400, "Invalid WebSocket handshake");
                        }
                    } else {
                        /* Local mutations still see the old single-threaded
                           world; slow node calls must not take this lock. */
                        int serialize =
                            strcmp(req.method, "GET") != 0 &&
                            strcmp(req.method, "HEAD") != 0 &&
                            !strstr(req.path, "/proxy/") &&
                            !strstr(req.path, "/terminal") &&
                            !(strlen(req.path) >= 5 &&
                              strcmp(req.path + strlen(req.path) - 5, "/test") == 0);
                        if (serialize) pthread_mutex_lock(&srv->mutation_mutex);
                        srv->routes[i].handler(&req, &res, srv->routes[i].user_data);
                        if (serialize) pthread_mutex_unlock(&srv->mutation_mutex);
                    }
                    handled = 1;
                    break;
                }
                for (int j = 0; j < param_count; j++) free(params[j]);
            }
            if (!handled) {
                http_response_text(&res, 404, "Not Found");
            }
            if (srv->audit_fn && !streamed) srv->audit_fn(&req, res.status, res.body, srv->audit_data);
        }
    } else {
        http_response_text(&res, 400, "Bad Request");
    }

    if (!streamed) {
        stats_status(srv, res.status);
        send_response(client_fd, &res);
        http_request_free(&req);
        http_response_free(&res);
        close(client_fd);
    } else {
        /* The stream thread owns the socket and the request. */
        http_request_free(&req);
        http_response_free(&res);
    }
}

static void *worker_thread(void *arg) {
    http_server_t *srv = arg;
    /* Shutdown signals are handled by the main thread. */
    block_shutdown_signals();
    for (;;) {
        pthread_mutex_lock(&srv->queue_mutex);
        while (srv->queue_count == 0 && !srv->queue_shutdown)
            pthread_cond_wait(&srv->queue_not_empty, &srv->queue_mutex);
        if (srv->queue_count == 0 && srv->queue_shutdown) {
            pthread_mutex_unlock(&srv->queue_mutex);
            break;
        }
        int fd = srv->queue[srv->queue_head];
        srv->queue_head = (srv->queue_head + 1) % srv->queue_capacity;
        srv->queue_count--;
        pthread_cond_signal(&srv->queue_not_full);
        pthread_mutex_unlock(&srv->queue_mutex);
        handle_client(srv, fd);
    }
    return NULL;
}

static int start_workers(http_server_t *srv) {
    if (srv->workers_started) return 0;
    int n = srv->worker_target > 0 ? srv->worker_target : 4;
    if (n > 256) n = 256;
    int q = srv->queue_target > 0 ? srv->queue_target : 128;
    if (q < n) q = n;

    srv->queue = calloc((size_t)q, sizeof(int));
    srv->workers = calloc((size_t)n, sizeof(pthread_t));
    if (!srv->queue || !srv->workers) {
        free(srv->queue);
        free(srv->workers);
        srv->queue = NULL;
        srv->workers = NULL;
        return -1;
    }
    srv->queue_capacity = (size_t)q;
    srv->queue_head = srv->queue_tail = srv->queue_count = 0;
    srv->queue_shutdown = 0;

    for (int i = 0; i < n; i++) {
        if (pthread_create(&srv->workers[i], NULL, worker_thread, srv) != 0) {
            pthread_mutex_lock(&srv->queue_mutex);
            srv->queue_shutdown = 1;
            pthread_cond_broadcast(&srv->queue_not_empty);
            pthread_mutex_unlock(&srv->queue_mutex);
            for (int j = 0; j < i; j++) pthread_join(srv->workers[j], NULL);
            return -1;
        }
    }
    srv->worker_count = n;
    srv->workers_started = 1;
    return 0;
}

void http_server_request_stop(http_server_t *srv) {
    if (!srv) return;
    srv->stop_requested = 1;
    if (srv->wake_pipe[1] >= 0) {
        /* write() is async-signal-safe; the pipe is non-blocking. */
        ssize_t n = write(srv->wake_pipe[1], "x", 1);
        (void)n;
    }
}

void http_server_stop(http_server_t *srv) {
    if (!srv) return;
    srv->stop_requested = 1;
    if (srv->wake_pipe[1] >= 0) {
        ssize_t n = write(srv->wake_pipe[1], "x", 1);
        (void)n;
    }
    /* Wake poll() in the accept loop even if this is called from another
       thread. The socket is closed later by http_server_destroy(). */
    (void)shutdown(srv->listen_fd, SHUT_RDWR);

    pthread_mutex_lock(&srv->queue_mutex);
    if (!srv->queue_shutdown) {
        srv->queue_shutdown = 1;
        for (size_t i = 0; i < srv->queue_count; i++) {
            close(srv->queue[(srv->queue_head + i) % srv->queue_capacity]);
        }
        srv->queue_count = 0;
        srv->queue_head = srv->queue_tail = 0;
        pthread_cond_broadcast(&srv->queue_not_empty);
        pthread_cond_broadcast(&srv->queue_not_full);
    }
    pthread_mutex_unlock(&srv->queue_mutex);

    if (srv->workers_started) {
        for (int i = 0; i < srv->worker_count; i++) pthread_join(srv->workers[i], NULL);
        srv->workers_started = 0;
    }
}

int http_server_run(http_server_t *srv) {
    if (!srv) return -1;
    if (start_workers(srv) != 0) return -1;

    struct pollfd fds[2] = {
        { .fd = srv->listen_fd, .events = POLLIN },
        { .fd = srv->wake_pipe[0], .events = POLLIN },
    };
    nfds_t nfds = srv->wake_pipe[0] >= 0 ? 2 : 1;
    while (1) {
        int ret = poll(fds, nfds, -1);
        if (ret < 0) {
            if (errno == EINTR) {
                if (srv->stop_requested) break;
                continue;
            }
            break;
        }
        if (nfds > 1 && (fds[1].revents & POLLIN)) break;
        if (!(fds[0].revents & POLLIN)) {
            if (fds[0].revents & (POLLHUP | POLLERR)) break;
            continue;
        }

        int client_fd = accept(srv->listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EMFILE || errno == ENFILE) {
                /* Out of descriptors: back off instead of spinning. */
                usleep(10000);
                continue;
            }
            break;
        }
        set_client_timeouts(client_fd);
        (void)fcntl(client_fd, F_SETFD, FD_CLOEXEC);

        pthread_mutex_lock(&srv->queue_mutex);
        while (srv->queue_count == srv->queue_capacity &&
               !srv->queue_shutdown && !srv->stop_requested)
            pthread_cond_wait(&srv->queue_not_full, &srv->queue_mutex);
        if (srv->queue_shutdown || srv->stop_requested) {
            pthread_mutex_unlock(&srv->queue_mutex);
            close(client_fd);
            break;
        }
        srv->queue[srv->queue_tail] = client_fd;
        srv->queue_tail = (srv->queue_tail + 1) % srv->queue_capacity;
        srv->queue_count++;
        pthread_cond_signal(&srv->queue_not_empty);
        pthread_mutex_unlock(&srv->queue_mutex);
    }

    http_server_stop(srv);
    return 0;
}

void http_request_free(http_request_t *req) {
    free(req->method);
    free(req->path);
    free(req->query);
    free(req->version);
    for (size_t i = 0; i < req->header_count; i++) free(req->headers[i]);
    free(req->headers);
    free(req->body);
    json_free(req->json);
    json_free(req->session);
    for (int i = 0; i < req->route_param_count; i++) free(req->route_params[i]);
}

void http_response_init(http_response_t *res) {
    res->status = 200;
    res->headers = NULL;
    res->header_count = 0;
    res->body = NULL;
    res->body_len = 0;
}

void http_response_free(http_response_t *res) {
    for (size_t i = 0; i < res->header_count; i++) free(res->headers[i]);
    free(res->headers);
    free(res->body);
}

int http_response_set_header(http_response_t *res, const char *key, const char *value) {
    res->headers = realloc(res->headers, (res->header_count + 1) * sizeof(char*));
    char *hdr = malloc(strlen(key) + strlen(value) + 3);
    sprintf(hdr, "%s: %s", key, value);
    res->headers[res->header_count++] = hdr;
    return 0;
}

/* Takes ownership of json: it is freed after serialization. */
int http_response_json(http_response_t *res, int status, json_value_t *json) {
    if (!json) {
        return http_response_text(res, 500, "Internal error");
    }
    res->status = status;
    http_response_set_header(res, "Content-Type", "application/json");
    res->body = json_stringify(json, 0);
    json_free(json);
    res->body_len = res->body ? strlen(res->body) : 0;
    return 0;
}

int http_response_text(http_response_t *res, int status, const char *text) {
    res->status = status;
    http_response_set_header(res, "Content-Type", "text/plain");
    res->body = strdup(text ? text : "");
    res->body_len = res->body ? strlen(res->body) : 0;
    return 0;
}

int http_response_empty(http_response_t *res, int status) {
    res->status = status;
    res->body = NULL;
    res->body_len = 0;
    return 0;
}

const char *http_get_header(http_request_t *req, const char *key) {
    size_t klen = strlen(key);
    for (size_t i = 0; i < req->header_count; i++) {
        if (strncasecmp(req->headers[i], key, klen) == 0 && req->headers[i][klen] == ':') {
            const char *val = req->headers[i] + klen + 1;
            while (*val == ' ' || *val == '\t') val++;
            return val;
        }
    }
    return NULL;
}

int http_match_route(const char *pattern, const char *path, char **params, int *param_count) {
    return match_route_pattern(pattern, path, params, param_count);
}

/*
 * Extract a query parameter value. Accepts a bare query string or a path that
 * contains '?'. Returns a pointer to a static buffer (the server is
 * single-threaded) or NULL when absent. Values are capped at 255 bytes.
 */
const char *http_get_query_param(const char *path, const char *key) {
    static _Thread_local char value[256];
    if (!path || !key || !*key) return NULL;
    const char *q = strchr(path, '?');
    if (q) path = q + 1;
    size_t klen = strlen(key);
    const char *p = path;
    while (p && *p) {
        const char *amp = strchr(p, '&');
        const char *end = amp ? amp : p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(end - p));
        if (eq && (size_t)(eq - p) == klen && strncmp(p, key, klen) == 0) {
            size_t vlen = (size_t)(end - eq - 1);
            if (vlen >= sizeof(value)) vlen = sizeof(value) - 1;
            memcpy(value, eq + 1, vlen);
            value[vlen] = '\0';
            /* In-place percent-decoding (%XX). */
            char *src = value, *dst = value;
            while (*src) {
                if (src[0] == '%' && isxdigit((unsigned char)src[1]) && isxdigit((unsigned char)src[2])) {
                    char hex[3] = {src[1], src[2], 0};
                    *dst++ = (char)strtol(hex, NULL, 16);
                    src += 3;
                } else {
                    *dst++ = *src++;
                }
            }
            *dst = '\0';
            return value;
        }
        p = amp ? amp + 1 : NULL;
    }
    return NULL;
}

/*
 * Parse list-endpoint query options: limit, offset, q.
 * limit: max rows (default 100, clamped to [1,1000]); offset: rows to skip
 * (default 0, clamped to >= 0); q: optional case-insensitive search token
 * copied into opts->q (has_q set). Invalid values fall back to defaults.
 */
int nftmc_list_opts_parse(const char *query, nftmc_list_opts_t *opts) {
    if (!opts) return -1;
    opts->limit = 100;
    opts->offset = 0;
    opts->has_q = 0;
    opts->q[0] = '\0';
    if (!query || !*query) return 0;
    const char *lim = http_get_query_param(query, "limit");
    if (lim && *lim) {
        char *end = NULL;
        long v = strtol(lim, &end, 10);
        if (end == lim || *end != '\0') v = 100;
        if (v < 1) v = 1;
        if (v > 1000) v = 1000;
        opts->limit = (int)v;
    }
    const char *off = http_get_query_param(query, "offset");
    if (off && *off) {
        char *end = NULL;
        long v = strtol(off, &end, 10);
        if (end == off || *end != '\0') v = 0;
        if (v < 0) v = 0;
        if (v > 1000000) v = 1000000;
        opts->offset = (int)v;
    }
    const char *q = http_get_query_param(query, "q");
    if (q && *q) {
        size_t len = strlen(q);
        if (len > sizeof(opts->q) - 1) len = sizeof(opts->q) - 1;
        memcpy(opts->q, q, len);
        opts->q[len] = '\0';
        opts->has_q = 1;
    }
    return 0;
}

static int str_contains_ci(const char *haystack, const char *needle) {
    if (!needle || !*needle) return 1;
    size_t hlen = strlen(haystack);
    size_t nlen = strlen(needle);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (strncasecmp(haystack + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

/*
 * Apply list-endpoint search (q) and pagination (offset/limit) to a JSON
 * array result in place: (when opts->has_q) keeps only items whose JSON
 * serialization contains q (case-insensitive substring), then drops matching
 * rows before offset and keeps at most limit matching rows. Items removed by
 * the filtering are freed; the surviving items are owned by arr afterwards.
 */
int nftmc_list_result_apply(json_value_t *arr, const nftmc_list_opts_t *opts) {
    if (!arr || arr->type != JSON_ARRAY) return 0;
    const nftmc_list_opts_t *o = opts ? opts : NULL;
    size_t start = (o && o->offset > 0) ? (size_t)o->offset : 0;
    size_t limit = (o && o->limit > 0) ? (size_t)o->limit : 0;
    json_value_t *out = json_array();
    if (!out) return -1;
    size_t matched = 0;
    for (size_t i = 0; i < arr->data.array.count; i++) {
        json_value_t *item = arr->data.array.items[i];
        int match = 1;
        if (o && o->has_q) {
            char *txt = json_stringify(item, 0);
            if (!txt) {
                match = 0;
            } else {
                match = str_contains_ci(txt, o->q);
                free(txt);
            }
        }
        int keep = 0;
        if (match) {
            if (matched >= start && (limit == 0 || matched - start < limit))
                keep = 1;
            matched++;
        }
        if (!keep) {
            /* NULL the slot so a later json_free(arr) cannot double-free. */
            arr->data.array.items[i] = NULL;
            json_free(item);
            continue;
        }
        if (json_array_push(out, item) != 0) {
            /* arr still owns all surviving items; release only out's index. */
            free(out->data.array.items);
            free(out);
            return -1;
        }
    }
    free(arr->data.array.items);
    arr->data.array.items = out->data.array.items;
    arr->data.array.count = out->data.array.count;
    arr->data.array.capacity = out->data.array.capacity;
    free(out);
    return 0;
}
