/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_CLUSTER_H
#define NFTMC_CLUSTER_H

#include "nftmc_db.h"
#include "nftmc_http.h"
#include "nftmc_http_client.h"

#define CLUSTER_CERT_DIR_MAX 255

typedef struct {
    int id;
    int tenant_id;
    char name[65];
    char endpoint[256];
    char cert_fingerprint[129];
    char role[16];
    int priority;
    int tls_verify;
    int enabled;
} cluster_server_t;

int cluster_register_routes(http_server_t *srv, db_pool_t *pool);
int cluster_init(db_pool_t *pool);
void cluster_shutdown(void);

void cluster_configure(int enabled, int health_interval, int timeout_ms,
                       int max_servers, const char *cert_dir);
void cluster_configure_breaker(int failure_threshold, int cooldown_seconds,
                               int max_in_flight);
const char *cluster_cert_dir(void);
int cluster_timeout_ms(void);
int cluster_max_servers(void);

/*
 * Per-node circuit breaker. begin returns 0 when a request may proceed
 * (0 means no tracking for an invalid id), -1 when the circuit is open and
 * -2 when the node already has the maximum requests in flight. Every
 * successful begin must be paired with end.
 */
int cluster_request_begin(int server_id);
void cluster_request_end(int server_id, int success);
void cluster_note_timeout(void);
unsigned long cluster_metric_requests(void);
unsigned long cluster_metric_timeouts(void);
unsigned long cluster_metric_breaker_open(void);

/* Validation helpers (also unit tested). */
int cluster_endpoint_valid(const char *endpoint);
int cluster_proxy_suffix_valid(const char *suffix);
int cluster_proxy_target(const char *endpoint, const char *suffix,
                         const char *query, char *out, size_t cap);
int cluster_fingerprint_valid(const char *fingerprint);
int cluster_validate_fields(const char *name, const char *endpoint,
                            const char *fingerprint, const char *role,
                            int priority, char *err, size_t errcap);

/* WebSocket relay for a remote terminal (implemented in terminal_proxy.c). */
void cluster_terminal_ws(int fd, http_request_t *req, void *user_data);

/* Look up an enabled server scoped to a tenant. 0 on success. */
int cluster_get_server(db_pool_t *pool, int tenant_id, int id, cluster_server_t *out);

/*
 * Probe GET /api/v1/health on a node. Returns 0 when the node answered,
 * -1 on transport/HTTP error. status/latency are always filled.
 */
int cluster_probe(const cluster_server_t *server, int *status, int *latency_ms,
                  char *err, size_t errcap);

/* Build TLS options for a server (cert files may be absent). */
void cluster_tls_opts(const cluster_server_t *server, nftmc_http_opts_t *opts);

/*
 * Perform one request against a node through the breaker, with the caller's
 * tenant scoping. extra_headers is optional CRLF-terminated header lines.
 * Returns 0 when the transport succeeded (check out->status), -1 otherwise.
 * out must be freed with nftmc_http_response_free().
 */
int cluster_node_request(db_pool_t *pool, int tenant_id, int server_id,
                         const char *method, const char *suffix,
                         const char *query, const char *extra_headers,
                         const void *body, size_t body_len,
                         nftmc_http_response_t *out, char *err, size_t errcap);

/*
 * Fetch the node's firewall export and return its SHA-256 hex checksum.
 * Used as the drift baseline. Returns 0 on success.
 */
int cluster_node_checksum(db_pool_t *pool, int tenant_id, int server_id,
                          char *out, size_t cap);

#endif
