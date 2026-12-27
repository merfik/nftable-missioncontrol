/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "cluster.h"
#include "terminal.h"
#include "nftmc_json.h"
#include "nftmc_ws.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int get_tenant_id(http_request_t *req) {
    if (req && req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

static int get_user_id(http_request_t *req) {
    if (req && req->session) return atoi(json_get_string(req->session, "user_id", "0"));
    return 0;
}

static int parse_id(const char *s, int *out) {
    if (!s || !*s) return -1;
    long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (*p - '0');
        if (v > 2147483647L) return -1;
    }
    if (v == 0) return -1;
    *out = (int)v;
    return 0;
}

static void relay_close(nftmc_conn_t *node, int fd, int code) {
    if (node && node->fd >= 0) {
        (void)ws_send_client_close(node, code, NULL, 0);
        nftmc_conn_close(node);
    }
    if (fd >= 0) {
        ws_send_close(fd, code, NULL, 0);
        close(fd);
    }
}

void cluster_terminal_ws(int fd, http_request_t *req, void *ud) {
    db_pool_t *pool = ud;
    int id;
    if (!req || parse_id(req->route_params[0], &id) != 0) {
        ws_send(fd, WS_OPCODE_TEXT, "invalid server\n", 15);
        relay_close(NULL, fd, 1008);
        return;
    }
    int tid = get_tenant_id(req);
    int user_id = get_user_id(req);

    cluster_server_t s;
    if (cluster_get_server(pool, tid, id, &s) != 0) {
        ws_send(fd, WS_OPCODE_TEXT, "server not found\n", 17);
        relay_close(NULL, fd, 1008);
        return;
    }
    if (!terminal_try_acquire(user_id)) {
        ws_send(fd, WS_OPCODE_TEXT, "terminal limit reached\n", 23);
        relay_close(NULL, fd, 1011);
        return;
    }

    int cols = 80, rows = 24;
    const char *c = http_get_query_param(req->query, "cols");
    const char *r = http_get_query_param(req->query, "rows");
    if (c) { int v = atoi(c); if (v >= 10 && v <= 500) cols = v; }
    if (r) { int v = atoi(r); if (v >= 5 && v <= 300) rows = v; }

    char host[256], path[512];
    int port = 0, tls = 0;
    char err[200];
    if (nftmc_url_parse(s.endpoint, host, sizeof(host), &port, &tls, path, sizeof(path),
                        err, sizeof(err)) != 0 || !tls) {
        ws_send(fd, WS_OPCODE_TEXT, "invalid node endpoint\n", 22);
        relay_close(NULL, fd, 1011);
        terminal_release(user_id);
        return;
    }

    nftmc_http_opts_t opts;
    cluster_tls_opts(&s, &opts);
    int begin = cluster_request_begin(s.id);
    if (begin != 0) {
        ws_send(fd, WS_OPCODE_TEXT, "node unavailable\n", 17);
        relay_close(NULL, fd, 1011);
        terminal_release(user_id);
        return;
    }
    nftmc_conn_t node;
    if (nftmc_conn_connect(&node, host, port, 1, &(nftmc_tls_opts_t){
            .ca_file = opts.ca_file,
            .client_cert = opts.client_cert,
            .client_key = opts.client_key,
            .verify = opts.verify,
            .pin_sha256 = opts.pin_sha256,
            .timeout_ms = opts.timeout_ms,
        }, err, sizeof(err)) != 0) {
        cluster_request_end(s.id, 0);
        ws_send(fd, WS_OPCODE_TEXT, "node unreachable\n", 17);
        relay_close(NULL, fd, 1011);
        terminal_release(user_id);
        return;
    }

    char hosthdr[320];
    int ipv6 = strchr(host, ':') != NULL;
    if (tls && port == 443) {
        snprintf(hosthdr, sizeof(hosthdr), ipv6 ? "[%s]" : "%s", host);
    } else {
        snprintf(hosthdr, sizeof(hosthdr), ipv6 ? "[%s]:%d" : "%s:%d", host, port);
    }
    char ws_path[600];
    snprintf(ws_path, sizeof(ws_path), "/api/v1/terminal?cols=%d&rows=%d", cols, rows);

    if (ws_client_handshake_io(&node, hosthdr, ws_path, NULL, err, sizeof(err)) != 0) {
        cluster_request_end(s.id, 0);
        char msg[256];
        snprintf(msg, sizeof(msg), "node terminal rejected: %s\n", err);
        ws_send(fd, WS_OPCODE_TEXT, msg, strlen(msg));
        relay_close(&node, fd, 1011);
        terminal_release(user_id);
        return;
    }
    cluster_request_end(s.id, 1);

    int track_slot = terminal_session_register_remote(fd, nftmc_conn_fd(&node));
    long long session_id = terminal_session_open(pool, req, s.id);
    int idle = terminal_idle_seconds();
    time_t last_activity = time(NULL);
    unsigned long long bytes_in = 0, bytes_out = 0;
    const char *close_reason = "client closed";
    int end_code = 1000;
    int node_fd = nftmc_conn_fd(&node);
    int client_open = 1;
    int node_open = 1;
    terminal_session_update_remote_node(track_slot, node_fd);

    while (client_open && node_open) {
        int wait_ms = 60000;
        if (idle > 0) {
            long remaining = (long)idle - (long)(time(NULL) - last_activity);
            if (remaining <= 0) { close_reason = "idle timeout"; break; }
            long ms = remaining * 1000;
            if (ms < wait_ms) wait_ms = ms > 0 ? (int)ms : 1;
        }

        struct pollfd pfds[2] = {
            {.fd = fd, .events = POLLIN},
            {.fd = node_fd, .events = POLLIN},
        };
        int pending = nftmc_conn_pending(&node);
        int pr = pending > 0 ? 1 : poll(pfds, 2, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            /* Shutdown wakes sockets via shutdown(); treat as normal close. */
            if (errno == EINVAL || errno == EBADF) { close_reason = "client closed"; break; }
            close_reason = "poll error";
            break;
        }
        if (pr == 0) {
            if (ws_send(fd, WS_OPCODE_PING, NULL, 0) != 0) break;
            continue;
        }

        int client_ready = (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
        int node_ready = pending > 0 ||
                         (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0;

        if (client_ready) {
            int op = 0;
            char *msg = NULL;
            size_t mlen = 0;
            int rrc = ws_recv_message(fd, &op, &msg, &mlen);
            if (rrc != 0) {
                close_reason = (rrc == -2) ? "client protocol error" : "client closed";
                if (rrc == -2) end_code = 1002;
                break;
            }
            last_activity = time(NULL);
            int stop = 0;
            if (op == WS_OPCODE_CLOSE) {
                ws_parse_close_code(msg, mlen, &end_code);
                client_open = 0;
                stop = 1;
            } else if (ws_send_message_io(&node, 1, op, msg, mlen) != 0) {
                close_reason = "node closed";
                stop = 1;
            } else {
                bytes_in += (unsigned long long)mlen;
            }
            free(msg);
            if (stop) break;
        }

        /* Recompute: the client branch may have closed the connection. */
        if (!client_open) break;
        if (node_ready) {
            int op = 0;
            char *msg = NULL;
            size_t mlen = 0;
            int rrc = ws_recv_message_io(&node, 0, &op, &msg, &mlen);
            if (rrc != 0) {
                close_reason = (rrc == -2) ? "node protocol error" : "node closed";
                if (rrc == -2) { end_code = 1002; node_open = 0; }
                free(msg);
                break;
            }
            last_activity = time(NULL);
            int stop = 0;
            if (op == WS_OPCODE_CLOSE) {
                ws_parse_close_code(msg, mlen, &end_code);
                node_open = 0;
                stop = 1;
            } else if (ws_send_message(fd, op, msg, mlen) != 0) {
                close_reason = "client closed";
                stop = 1;
            } else {
                bytes_out += (unsigned long long)mlen;
            }
            free(msg);
            if (stop) break;
        }
    }

    terminal_session_close(pool, session_id, bytes_in, bytes_out,
                           strcmp(close_reason, "poll error") == 0 ? "error" : "closed",
                           close_reason);
    terminal_session_unregister_remote(track_slot);
    relay_close(&node, fd, end_code);
    terminal_release(user_id);
}
