/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "diagnostics.h"
#include "nftmc_json.h"
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_CAPTURE 65536
#define MAX_TIMEOUT 5

int diagnostics_host_is_valid(const char *host) {
    if (!host || !*host) return 0;
    size_t n = strlen(host);
    if (n > 253 || host[0] == '-') return 0;
    for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
        if (!isalnum(*p) && *p != '.' && *p != ':' && *p != '-') return 0;
    }
    return 1;
}

static double monotonic_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/*
 * Run argv without a shell, capturing stdout+stderr (bounded), with a hard
 * timeout. Returns 0 on success, *exit_code is the child status (-1 if killed).
 */
static int run_capture(char *const argv[], int timeout_sec, char **output, int *exit_code) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        if (pipefd[1] > STDERR_FILENO) close(pipefd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);

    double deadline = monotonic_now() + timeout_sec;
    char *data = NULL;
    size_t len = 0, cap = 0;
    for (;;) {
        struct pollfd pfd = { .fd = pipefd[0], .events = POLLIN };
        int pr = poll(&pfd, 1, 200);
        if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
            char chunk[4096];
            ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
            if (n == 0) break;
            if (n < 0) { if (errno == EINTR) continue; break; }
            if (len + (size_t)n > MAX_CAPTURE) n = (ssize_t)(MAX_CAPTURE - len);
            if (n > 0) {
                if (len + (size_t)n + 1 > cap) {
                    size_t ncap = cap ? cap : 4096;
                    while (ncap < len + (size_t)n + 1) ncap *= 2;
                    char *nd = realloc(data, ncap);
                    if (!nd) break;
                    data = nd;
                    cap = ncap;
                }
                memcpy(data + len, chunk, (size_t)n);
                len += (size_t)n;
                data[len] = '\0';
            }
            if (len >= MAX_CAPTURE) break;
        } else if (pr == 0) {
            if (monotonic_now() >= deadline) { kill(pid, SIGKILL); break; }
        } else if (pr < 0 && errno != EINTR) {
            break;
        }
    }
    close(pipefd[0]);

    int status = 0;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        if (w < 0) { status = 0; break; }
        if (monotonic_now() >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            status = -1;
            break;
        }
        usleep(20000);
    }
    if (exit_code) *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    *output = data ? data : strdup("");
    return *output ? 0 : -1;
}

static int command_response(http_response_t *res, char *const argv[], int timeout_sec) {
    char *out = NULL;
    int code = -1;
    if (run_capture(argv, timeout_sec, &out, &code) != 0) {
        free(out);
        return http_response_text(res, 500, "Command execution failed");
    }
    if (code == 127 && (!out || !*out)) {
        free(out);
        out = strdup("command not found on this host");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(code == 0));
    json_object_set(obj, "exit_code", json_number(code));
    json_object_set(obj, "output", json_string(out));
    free(out);
    return http_response_json(res, 200, obj);
}

static int handle_ping(http_request_t *req, http_response_t *res, void *ud) {
    (void)ud;
    const char *host = http_get_query_param(req->query, "host");
    if (!diagnostics_host_is_valid(host)) {
        return http_response_text(res, 400, "Invalid host (IPv4/IPv6 address or DNS name)");
    }
    char *argv[] = {"ping", "-c", "2", "-W", "1", "-n", (char *)host, NULL};
    char *out = NULL;
    int code = -1;
    if (run_capture(argv, MAX_TIMEOUT, &out, &code) != 0) {
        free(out);
        return http_response_text(res, 500, "ping failed to run");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(code == 0));
    json_object_set(obj, "host", json_string(host));
    json_object_set(obj, "exit_code", json_number(code));
    json_object_set(obj, "output", json_string(out));
    free(out);
    return http_response_json(res, 200, obj);
}

static int handle_sockets(http_request_t *req, http_response_t *res, void *ud) {
    (void)req; (void)ud;
    char *argv[] = {"ss", "-tuna", NULL};
    return command_response(res, argv, MAX_TIMEOUT);
}

static int handle_neighbors(http_request_t *req, http_response_t *res, void *ud) {
    (void)req; (void)ud;
    char *argv[] = {"ip", "neigh", "show", NULL};
    return command_response(res, argv, MAX_TIMEOUT);
}

static int handle_conntrack(http_request_t *req, http_response_t *res, void *ud) {
    (void)req; (void)ud;
    char *argv[] = {"conntrack", "-L", NULL};
    return command_response(res, argv, MAX_TIMEOUT);
}

int diagnostics_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/diagnostics/ping", handle_ping, pool);
    http_server_add_route(srv, "GET", "/api/v1/diagnostics/sockets", handle_sockets, pool);
    http_server_add_route(srv, "GET", "/api/v1/diagnostics/neighbors", handle_neighbors, pool);
    http_server_add_route(srv, "GET", "/api/v1/diagnostics/conntrack", handle_conntrack, pool);
    return 0;
}

int diagnostics_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void diagnostics_shutdown(void) {
}
