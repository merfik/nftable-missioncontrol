/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_HTTP_CLIENT_H
#define NFTMC_HTTP_CLIENT_H

#include <stddef.h>
#include "nftmc_tls.h"

typedef struct {
    int status;
    char *content_type;
    char *etag;          /* ETag response header, when present */
    char *last_modified; /* Last-Modified response header, when present */
    char *body;
    size_t body_len;
} nftmc_http_response_t;

typedef struct {
    const char *ca_file;
    const char *client_cert;
    const char *client_key;
    int verify;
    const char *pin_sha256;
    int timeout_ms;
    /* Optional response body cap in bytes (0 = unlimited). Callers fetching
       untrusted content should set this to bound memory use. */
    size_t max_response_len;
    /* Optional literal IP to connect to (pins a pre-validated address;
       TLS/SNI still use the URL host). See nftmc_resolve_public_host(). */
    const char *connect_ip;
} nftmc_http_opts_t;

/*
 * Parse an absolute http(s) URL. Host and path buffers receive the endpoint.
 * Returns 0 on success, -1 on error.
 */
int nftmc_url_parse(const char *url, char *host, size_t host_cap, int *port,
                    int *tls, char *path, size_t path_cap,
                    char *err, size_t errcap);

/*
 * SSRF helpers.
 *
 * nftmc_ip_is_public(): 1 when an IPv4/IPv6 literal is publicly routable
 * (rejects loopback, private, link-local, CGNAT, multicast, reserved,
 * documentation and unspecified ranges, including IPv4-mapped and NAT64
 * embeds). 0 for anything else or unparseable input.
 *
 * nftmc_resolve_public_host(): resolve `host` and require every returned
 * address to be public; writes the first address as a literal to ip_out.
 * Returns 0 on success, -1 with err set otherwise. Use the result as
 * nftmc_http_opts_t.connect_ip to pin the validated address.
 */
int nftmc_ip_is_public(const char *ip);
int nftmc_resolve_public_host(const char *host, char *ip_out, size_t cap,
                              char *err, size_t errcap);

/*
 * Perform one HTTP/1.1 request. extra_headers is an optional string of
 * CRLF-terminated "Name: value" lines (no trailing blank line).
 * Returns 0 on success and fills res (caller frees with
 * nftmc_http_response_free).
 */
int nftmc_http_request(const char *url, const char *method,
                       const char *extra_headers,
                       const void *body, size_t body_len,
                       const nftmc_http_opts_t *opts,
                       nftmc_http_response_t *res,
                       char *err, size_t errcap);

void nftmc_http_response_free(nftmc_http_response_t *res);

#endif
