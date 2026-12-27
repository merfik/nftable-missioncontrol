/* SPDX-License-Identifier: MIT */
/*
 * Threat-intel feed fetchers. Feeds are untrusted input, so URL fetches are
 * HTTPS-only, resolve to a public address before connecting (SSRF guard),
 * never follow redirects and are capped by bytes and time. File feeds are
 * confined to the nftmc data directory.
 */
#define _GNU_SOURCE
#include "feed_fetch.h"
#include "feeds.h"
#include "nftmc_http_client.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FEED_DEFAULT_TIMEOUT 30
#define FEED_DEFAULT_MAX_BYTES (16 * 1024 * 1024)

static void feed_err(char *err, size_t errcap, const char *msg) {
    if (err && errcap) snprintf(err, errcap, "%s", msg);
}

static const char feed_b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int feed_basic_auth_header(const char *username, const char *password,
                           char *out, size_t cap) {
    if (!out || cap < 8) return -1;
    const char *u = username ? username : "";
    const char *p = password ? password : "";
    size_t ulen = strlen(u), plen = strlen(p);
    if (ulen > 512 || plen > 1024) return -1;
    size_t raw = ulen + 1 + plen;
    size_t b64len = ((raw + 2) / 3) * 4;
    if (b64len + 8 > cap) return -1;
    char *rawbuf = malloc(raw + 1);
    char *b64 = malloc(b64len + 1);
    if (!rawbuf || !b64) {
        free(rawbuf);
        free(b64);
        return -1;
    }
    memcpy(rawbuf, u, ulen);
    rawbuf[ulen] = ':';
    memcpy(rawbuf + ulen + 1, p, plen);
    rawbuf[raw] = '\0';
    size_t o = 0;
    for (size_t i = 0; i < raw; i += 3) {
        unsigned v = (unsigned char)rawbuf[i] << 16;
        if (i + 1 < raw) v |= (unsigned char)rawbuf[i + 1] << 8;
        if (i + 2 < raw) v |= (unsigned char)rawbuf[i + 2];
        b64[o++] = feed_b64[(v >> 18) & 63];
        b64[o++] = feed_b64[(v >> 12) & 63];
        b64[o++] = (i + 1 < raw) ? feed_b64[(v >> 6) & 63] : '=';
        b64[o++] = (i + 2 < raw) ? feed_b64[v & 63] : '=';
    }
    b64[o] = '\0';
    int n = snprintf(out, cap, "Authorization: Basic %s", b64);
    free(rawbuf);
    free(b64);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int feed_source_validate(const char *kind, const char *source,
                         char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!kind || !source || !*source) {
        feed_err(err, errcap, "invalid feed source");
        return -1;
    }
    if (strcmp(kind, "url") == 0) {
        if (strncasecmp(source, "https://", 8) != 0) {
            feed_err(err, errcap, "URL feeds must use https://");
            return -1;
        }
        char host[256], path[2048];
        int port = 0, tls = 0;
        char uerr[160] = "";
        if (nftmc_url_parse(source, host, sizeof(host), &port, &tls,
                            path, sizeof(path), uerr, sizeof(uerr)) != 0) {
            feed_err(err, errcap, uerr[0] ? uerr : "invalid URL");
            return -1;
        }
        /* Literal IPs must already be public; hostnames are resolved and
           pinned at fetch time. */
        struct in_addr a4;
        struct in6_addr a6;
        if ((inet_pton(AF_INET, host, &a4) == 1 ||
             inet_pton(AF_INET6, host, &a6) == 1) &&
            !nftmc_ip_is_public(host)) {
            feed_err(err, errcap, "URL host is not a public address");
            return -1;
        }
        return 0;
    }
    if (strcmp(kind, "file") == 0) {
        if (strncmp(source, FEED_FILE_PREFIX, strlen(FEED_FILE_PREFIX)) != 0) {
            feed_err(err, errcap, "file feeds must live under /var/lib/nftmc/");
            return -1;
        }
        if (strstr(source + strlen(FEED_FILE_PREFIX), "..") != NULL) {
            feed_err(err, errcap, "file feed path contains ..");
            return -1;
        }
        size_t len = strlen(source);
        if (len >= 1024) {
            feed_err(err, errcap, "file feed path too long");
            return -1;
        }
        return 0;
    }
    if (strcmp(kind, "resolver") == 0) {
        /* Domain feeds resolve one or more comma/whitespace separated names. */
        char serr[160] = "";
        char domains[64][128];
        if (feed_parse_domains(source, domains, 64, serr, sizeof(serr)) < 0) {
            if (err && errcap) snprintf(err, errcap, "%s", serr);
            return -1;
        }
        return 0;
    }
    feed_err(err, errcap, "unknown feed kind");
    return -1;
}

static int feed_fetch_file(const feed_fetch_opts_t *opts,
                           feed_fetch_result_t *out, char *err, size_t errcap) {
    int fd = open(opts->source, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        feed_err(err, errcap, "cannot open feed file");
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        feed_err(err, errcap, "feed file is not a regular file");
        return -1;
    }
    size_t max = opts->max_bytes > 0 ? opts->max_bytes : FEED_DEFAULT_MAX_BYTES;
    if ((size_t)st.st_size > max) {
        close(fd);
        feed_err(err, errcap, "feed file too large");
        return -1;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        feed_err(err, errcap, "out of memory");
        return -1;
    }
    size_t off = 0;
    while (off < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);
        if (n < 0) {
            free(buf);
            close(fd);
            feed_err(err, errcap, "read failed");
            return -1;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    out->status = 0;
    out->not_modified = 0;
    out->body = buf;
    out->body_len = off;
    out->etag = NULL;
    out->last_modified = NULL;
    return 0;
}

static int feed_fetch_url(const feed_fetch_opts_t *opts,
                          feed_fetch_result_t *out, char *err, size_t errcap) {
    char host[256], path[2048];
    int port = 0, tls = 0;
    if (nftmc_url_parse(opts->source, host, sizeof(host), &port, &tls,
                        path, sizeof(path), err, errcap) != 0) {
        return -1;
    }
    if (!tls) {
        feed_err(err, errcap, "URL feeds must use https://");
        return -1;
    }
    char ip[64] = "";
    if (nftmc_resolve_public_host(host, ip, sizeof(ip), err, errcap) != 0) {
        return -1;
    }

    char extra[2048];
    extra[0] = '\0';
    size_t off = 0;
    if (opts->auth_header && opts->auth_header[0] &&
        opts->auth_password && opts->auth_password[0]) {
        /* Provider connectors (e.g. abuse.ch) authenticate with a static
           header; only "Auth-Key" is accepted and the value must not carry
           CR/LF (injection guard). */
        if (strcasecmp(opts->auth_header, "Auth-Key") != 0) {
            feed_err(err, errcap, "unsupported feed auth header");
            return -1;
        }
        for (const char *v = opts->auth_password; *v; v++) {
            if (*v == '\r' || *v == '\n' || (unsigned char)*v < 0x20) {
                feed_err(err, errcap, "invalid feed auth header value");
                return -1;
            }
        }
        int n = snprintf(extra + off, sizeof(extra) - off,
                         "Auth-Key: %s\r\n", opts->auth_password);
        if (n < 0 || (size_t)n >= sizeof(extra) - off) {
            feed_err(err, errcap, "feed headers too large");
            return -1;
        }
        off += (size_t)n;
    } else if ((opts->auth_username && opts->auth_username[0]) ||
               (opts->auth_password && opts->auth_password[0])) {
        char auth[1200];
        if (feed_basic_auth_header(opts->auth_username, opts->auth_password,
                                   auth, sizeof(auth)) != 0) {
            feed_err(err, errcap, "invalid feed credentials");
            return -1;
        }
        int n = snprintf(extra + off, sizeof(extra) - off, "%s\r\n", auth);
        if (n < 0 || (size_t)n >= sizeof(extra) - off) {
            feed_err(err, errcap, "feed headers too large");
            return -1;
        }
        off += (size_t)n;
    }
    if (opts->etag && opts->etag[0]) {
        int n = snprintf(extra + off, sizeof(extra) - off,
                         "If-None-Match: %s\r\n", opts->etag);
        if (n < 0 || (size_t)n >= sizeof(extra) - off) {
            feed_err(err, errcap, "feed headers too large");
            return -1;
        }
        off += (size_t)n;
    } else if (opts->last_modified && opts->last_modified[0]) {
        int n = snprintf(extra + off, sizeof(extra) - off,
                         "If-Modified-Since: %s\r\n", opts->last_modified);
        if (n < 0 || (size_t)n >= sizeof(extra) - off) {
            feed_err(err, errcap, "feed headers too large");
            return -1;
        }
        off += (size_t)n;
    }

    nftmc_http_opts_t http;
    memset(&http, 0, sizeof(http));
    http.verify = 1;
    http.timeout_ms = (opts->timeout_seconds > 0 ? opts->timeout_seconds
                                                 : FEED_DEFAULT_TIMEOUT) * 1000;
    http.max_response_len = opts->max_bytes > 0 ? opts->max_bytes
                                                : FEED_DEFAULT_MAX_BYTES;
    http.connect_ip = ip;

    nftmc_http_response_t res;
    memset(&res, 0, sizeof(res));
    if (nftmc_http_request(opts->source, "GET",
                           extra[0] ? extra : NULL, NULL, 0, &http, &res,
                           err, errcap) != 0) {
        nftmc_http_response_free(&res);
        return -1;
    }
    if (res.status == 304) {
        out->status = 304;
        out->not_modified = 1;
        out->body = NULL;
        out->body_len = 0;
        out->etag = res.etag;
        out->last_modified = res.last_modified;
        res.etag = NULL;
        res.last_modified = NULL;
        nftmc_http_response_free(&res);
        return 0;
    }
    if (res.status >= 300 && res.status < 400) {
        nftmc_http_response_free(&res);
        feed_err(err, errcap, "feed redirects are not followed");
        return -1;
    }
    if (res.status != 200) {
        char msg[96];
        snprintf(msg, sizeof(msg), "feed HTTP status %d", res.status);
        nftmc_http_response_free(&res);
        feed_err(err, errcap, msg);
        return -1;
    }
    out->status = 200;
    out->not_modified = 0;
    out->body = res.body;
    out->body_len = res.body_len;
    out->etag = res.etag;
    out->last_modified = res.last_modified;
    res.body = NULL;
    res.etag = NULL;
    res.last_modified = NULL;
    nftmc_http_response_free(&res);
    return 0;
}

static int feed_fetch_resolver(const feed_fetch_opts_t *opts,
                               feed_fetch_result_t *out, char *err,
                               size_t errcap) {
    char *text = NULL;
    size_t len = 0;
    if (feed_resolve_public_ips(opts->source,
                                opts->set_type ? opts->set_type : "ipv4_addr",
                                &text, &len, err, errcap) != 0) {
        free(text);
        return -1;
    }
    out->status = 0;
    out->not_modified = 0;
    out->body = text;
    out->body_len = len;
    out->etag = NULL;
    out->last_modified = NULL;
    return 0;
}

int feed_fetch(const feed_fetch_opts_t *opts, feed_fetch_result_t *out,
               char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (out) memset(out, 0, sizeof(*out));
    if (!opts || !opts->source || !out) {
        feed_err(err, errcap, "invalid feed fetch options");
        return -1;
    }
    if (!opts->kind || !*opts->kind) {
        feed_err(err, errcap, "invalid feed kind");
        return -1;
    }
    if (strcmp(opts->kind, "file") == 0) return feed_fetch_file(opts, out, err, errcap);
    if (strcmp(opts->kind, "url") == 0) return feed_fetch_url(opts, out, err, errcap);
    if (strcmp(opts->kind, "resolver") == 0)
        return feed_fetch_resolver(opts, out, err, errcap);
    feed_err(err, errcap, "unknown feed kind");
    return -1;
}

void feed_fetch_result_free(feed_fetch_result_t *res) {
    if (!res) return;
    free(res->body);
    free(res->etag);
    free(res->last_modified);
    memset(res, 0, sizeof(*res));
}
