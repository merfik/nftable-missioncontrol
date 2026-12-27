/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_FEED_FETCH_H
#define NFTMC_FEED_FETCH_H

#include <stddef.h>

/*
 * Threat-intel feed fetchers (v0.9.5). URL feeds are HTTPS-only and pinned to
 * a publicly routable resolved address (SSRF guard); file feeds are restricted
 * to the nftmc data directory. Both enforce a byte cap and a timeout.
 */

#define FEED_FILE_PREFIX "/var/lib/nftmc/"

typedef struct {
    const char *kind;          /* "url", "file" or "resolver" */
    const char *source;        /* URL, file path or resolver domain list */
    const char *set_type;      /* ipv4_addr / ipv6_addr (resolver family filter) */
    const char *auth_username; /* optional basic-auth user */
    const char *auth_password; /* optional basic-auth password or header value */
    const char *auth_header;   /* optional static header name (only "Auth-Key") */
    const char *etag;          /* optional If-None-Match value */
    const char *last_modified; /* optional If-Modified-Since value */
    int timeout_seconds;       /* connect+read budget; <=0 uses default 30 */
    size_t max_bytes;          /* response/file size cap; <=0 uses default 16 MiB */
} feed_fetch_opts_t;

typedef struct {
    int status;        /* HTTP status (0 for file feeds) */
    int not_modified;  /* 1 when the server returned 304 */
    char *body;        /* malloc'd NUL-terminated body (NULL when not_modified) */
    size_t body_len;
    char *etag;        /* malloc'd ETag response header, when present */
    char *last_modified;
} feed_fetch_result_t;

/* Validate a feed source for its kind without performing any I/O.
   kind is "url", "file" or "resolver". Returns 0 on success, -1 with err. */
int feed_source_validate(const char *kind, const char *source,
                         char *err, size_t errcap);

/* Fetch one feed. Returns 0 on success (fills out), -1 with err. The caller
   frees the result with feed_fetch_result_free(). */
int feed_fetch(const feed_fetch_opts_t *opts, feed_fetch_result_t *out,
               char *err, size_t errcap);

void feed_fetch_result_free(feed_fetch_result_t *res);

/* Basic-auth header value ("Basic <base64>"); writes to out. Returns 0 or -1. */
int feed_basic_auth_header(const char *username, const char *password,
                           char *out, size_t cap);

#endif
