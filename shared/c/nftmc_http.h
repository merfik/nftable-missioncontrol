/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_HTTP_H
#define NFTMC_HTTP_H

#include <stddef.h>
#include "nftmc_json.h"

typedef struct http_request http_request_t;
typedef struct http_response http_response_t;
typedef struct http_server http_server_t;

typedef int (*http_handler_t)(http_request_t *req, http_response_t *res, void *user_data);
/* Returns 0 to allow the request, non-zero to reject it with 401. */
typedef int (*http_auth_fn)(http_request_t *req, void *user_data);
/* Returns 0 to allow the request, non-zero to reject it with 403. */
typedef int (*http_access_fn)(http_request_t *req, void *user_data);
/* Called after a request is handled (including 403 denials). */
typedef void (*http_audit_fn)(http_request_t *req, int status, const char *response_body, void *user_data);
/*
 * Long-lived connection handler (WebSocket). Receives the client fd after the
 * 101 handshake; it owns the fd and must close it. The request is freed by
 * the server after the handler returns.
 */
typedef void (*http_stream_handler_t)(int client_fd, http_request_t *req, void *user_data);

struct http_request {
    char *method;
    char *path;
    char *query; /* query string without '?', may be NULL */
    char *version;
    char **headers;
    size_t header_count;
    char *body;
    size_t body_len;
    json_value_t *json;
    json_value_t *session; /* set by the auth callback, owned by the request */
    void *user_data;
    char *route_params[16];
    int route_param_count;
};

struct http_response {
    int status;
    char **headers;
    size_t header_count;
    char *body;
    size_t body_len;
};

http_server_t *http_server_create(const char *socket_path, int backlog);
void http_server_destroy(http_server_t *srv);
int http_server_listen(http_server_t *srv);
typedef struct {
    unsigned long requests_total;
    unsigned long responses_2xx;
    unsigned long responses_3xx;
    unsigned long responses_4xx;
    unsigned long responses_5xx;
    unsigned long auth_rejected;
    unsigned long access_denied;
} http_stats_t;

int http_server_add_route(http_server_t *srv, const char *method, const char *path, http_handler_t handler, void *user_data);
int http_server_add_stream_route(http_server_t *srv, const char *method, const char *path, http_stream_handler_t handler, void *user_data);
void http_server_get_stats(http_server_t *srv, http_stats_t *out);
void http_server_set_auth(http_server_t *srv, http_auth_fn fn, void *user_data);
void http_server_set_access(http_server_t *srv, http_access_fn fn, void *user_data);
void http_server_set_audit(http_server_t *srv, http_audit_fn fn, void *user_data);
/* Bounded worker pool used by http_server_run(); call before starting it. */
void http_server_set_workers(http_server_t *srv, int workers, int queue_depth);
/*
 * Async-signal-safe: ask the accept loop to stop. Only a byte is written to
 * an internal pipe, so this is safe from a signal handler.
 */
void http_server_request_stop(http_server_t *srv);
/*
 * Stop accepting, drop queued connections and join workers. Idempotent.
 * Must not be called from a worker (handler) thread.
 */
void http_server_stop(http_server_t *srv);
int http_server_run(http_server_t *srv);
size_t http_server_route_count(http_server_t *srv);

void http_request_free(http_request_t *req);
void http_response_init(http_response_t *res);
void http_response_free(http_response_t *res);
int http_response_set_header(http_response_t *res, const char *key, const char *value);
/* Takes ownership of json (freed after serialization). */
int http_response_json(http_response_t *res, int status, json_value_t *json);
int http_response_text(http_response_t *res, int status, const char *text);
int http_response_empty(http_response_t *res, int status);

const char *http_get_header(http_request_t *req, const char *key);
const char *http_get_query_param(const char *path, const char *key);
int http_match_route(const char *pattern, const char *path, char **params, int *param_count);

/* Pagination/search options shared by list endpoints (limit/offset/q query params). */
typedef struct {
    int limit;      /* default 100, clamped to [1,1000] */
    int offset;     /* default 0, clamped to [0,1000000] */
    char q[256];    /* search token, empty when absent */
    int has_q;
} nftmc_list_opts_t;

int nftmc_list_opts_parse(const char *query, nftmc_list_opts_t *opts);
int nftmc_list_result_apply(json_value_t *arr, const nftmc_list_opts_t *opts);

#endif
