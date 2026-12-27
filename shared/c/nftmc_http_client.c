/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "nftmc_http_client.h"
#include <ctype.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

#define HC_MAX_HEADER (64 * 1024)
/* Must match the API server's request limit (named set documents). */
#define HC_MAX_BODY (16 * 1024 * 1024)

static void set_err(char *err, size_t cap, const char *msg) {
    if (!err || cap == 0) return;
    snprintf(err, cap, "%s", msg);
}

/* ---------- SSRF address classification ---------- */

/* o[0..3] in network byte order. */
static int ipv4_is_public(const unsigned char *o) {
    if (o[0] == 0) return 0;                                /* 0/8 "this host" */
    if (o[0] == 10) return 0;                               /* 10/8 private */
    if (o[0] == 127) return 0;                              /* 127/8 loopback */
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return 0;  /* 172.16/12 private */
    if (o[0] == 192 && o[1] == 168) return 0;               /* 192.168/16 private */
    if (o[0] == 169 && o[1] == 254) return 0;               /* 169.254/16 link-local (cloud metadata) */
    if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return 0; /* 100.64/10 CGNAT */
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) return 0;    /* 192.0.0/24 IETF protocol assign */
    if (o[0] == 192 && o[1] == 0 && o[2] == 2) return 0;    /* 192.0.2/24 TEST-NET-1 */
    if (o[0] == 198 && o[1] == 51 && o[2] == 100) return 0; /* 198.51.100/24 TEST-NET-2 */
    if (o[0] == 203 && o[1] == 0 && o[2] == 113) return 0;  /* 203.0.113/24 TEST-NET-3 */
    if (o[0] >= 224) return 0;                              /* 224/4 mcast, 240/4 reserved, broadcast */
    return 1;
}

/* o[0..15] in network byte order. */
static int ipv6_is_public(const unsigned char *o) {
    int all_zero = 1;
    for (int i = 0; i < 16; i++) if (o[i]) { all_zero = 0; break; }
    if (all_zero) return 0; /* :: unspecified */

    static const unsigned char loopback[16] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
    };
    if (memcmp(o, loopback, 16) == 0) return 0; /* ::1 */

    if (o[0] == 0xfe && (o[1] & 0xc0) == 0x80) return 0; /* fe80::/10 link-local */
    if ((o[0] & 0xfe) == 0xfc) return 0;                 /* fc00::/7 unique local */
    if (o[0] == 0xff) return 0;                          /* ff00::/8 multicast */

    /* ::ffff:a.b.c.d (IPv4-mapped): classify the embedded IPv4. */
    static const unsigned char v4map[12] = {
        0,0,0,0,0,0,0,0,0,0,0xff,0xff
    };
    if (memcmp(o, v4map, 12) == 0) return ipv4_is_public(o + 12);

    /* 64:ff9b::/96 (NAT64): classify the embedded IPv4. */
    static const unsigned char nat64[10] = {
        0x00,0x64,0xff,0x9b,0x00,0x00,0x00,0x00,0x00,0x00
    };
    if (memcmp(o, nat64, 10) == 0) return ipv4_is_public(o + 12);

    if (o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8)
        return 0; /* 2001:db8::/32 documentation */

    if ((o[0] & 0xe0) == 0x20) return 1; /* 2000::/3 global unicast */
    return 0;                            /* fail closed */
}

int nftmc_ip_is_public(const char *ip) {
    if (!ip || !*ip) return 0;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip, &a4) == 1)
        return ipv4_is_public((const unsigned char *)&a4.s_addr);
    if (inet_pton(AF_INET6, ip, &a6) == 1)
        return ipv6_is_public(a6.s6_addr);
    return 0;
}

int nftmc_resolve_public_host(const char *host, char *ip_out, size_t cap,
                              char *err, size_t errcap) {
    if (!host || !*host || !ip_out || cap == 0) {
        set_err(err, errcap, "invalid host");
        return -1;
    }
    /* Literal address: classify directly (URL parsing strips IPv6 brackets).
       Only true IP literals take this path — hostnames with dots (e.g.
       "example.com") must still go through getaddrinfo below. */
    struct in_addr lit4;
    struct in6_addr lit6;
    if (inet_pton(AF_INET, host, &lit4) == 1 ||
        inet_pton(AF_INET6, host, &lit6) == 1) {
        if (!nftmc_ip_is_public(host)) {
            set_err(err, errcap, "address is not publicly routable");
            return -1;
        }
        snprintf(ip_out, cap, "%s", host);
        return 0;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, NULL, &hints, &res);
    if (gai != 0) {
        set_err(err, errcap, gai_strerror(gai));
        return -1;
    }
    int found = 0;
    char first[INET6_ADDRSTRLEN] = "";
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        char addr[INET6_ADDRSTRLEN] = "";
        if (ai->ai_family == AF_INET) {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)ai->ai_addr;
            if (!inet_ntop(AF_INET, &sa->sin_addr, addr, sizeof(addr))) continue;
        } else if (ai->ai_family == AF_INET6) {
            const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)ai->ai_addr;
            if (!inet_ntop(AF_INET6, &sa->sin6_addr, addr, sizeof(addr))) continue;
        } else {
            continue;
        }
        if (!nftmc_ip_is_public(addr)) {
            freeaddrinfo(res);
            set_err(err, errcap, "host resolves to a non-public address");
            return -1;
        }
        if (!found) {
            snprintf(first, sizeof(first), "%s", addr);
            found = 1;
        }
    }
    freeaddrinfo(res);
    if (!found) {
        set_err(err, errcap, "host has no usable address");
        return -1;
    }
    snprintf(ip_out, cap, "%s", first);
    return 0;
}

int nftmc_url_parse(const char *url, char *host, size_t host_cap, int *port,
                    int *tls, char *path, size_t path_cap,
                    char *err, size_t errcap) {
    if (!url || !host || !path || !port || !tls || host_cap == 0 || path_cap == 0) {
        set_err(err, errcap, "invalid URL");
        return -1;
    }
    *port = 0;
    *tls = 0;
    host[0] = '\0';
    path[0] = '\0';

    const char *p = url;
    if (strncasecmp(p, "https://", 8) == 0) {
        *tls = 1;
        *port = 443;
        p += 8;
    } else if (strncasecmp(p, "http://", 7) == 0) {
        *tls = 0;
        *port = 80;
        p += 7;
    } else {
        set_err(err, errcap, "URL must start with https:// or http://");
        return -1;
    }

    if (*p == '\0' || *p == '/' || *p == '@' || *p == '?') {
        set_err(err, errcap, "URL has no host");
        return -1;
    }

    const char *auth_end = p;
    while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') auth_end++;
    if (memchr(p, '@', (size_t)(auth_end - p)) != NULL) {
        set_err(err, errcap, "URL userinfo is not allowed");
        return -1;
    }

    const char *host_start = p;
    const char *host_end = auth_end;
    const char *port_start = NULL;

    if (*p == '[') {
        const char *close = memchr(p, ']', (size_t)(auth_end - p));
        if (!close) {
            set_err(err, errcap, "invalid IPv6 host");
            return -1;
        }
        host_start = p + 1;
        host_end = close;
        if (close + 1 < auth_end) {
            if (close[1] != ':') {
                set_err(err, errcap, "invalid URL authority");
                return -1;
            }
            port_start = close + 2;
        }
    } else {
        const char *colon = memchr(p, ':', (size_t)(auth_end - p));
        if (colon) {
            /* Reject bare IPv6 literals; they must be bracketed. */
            if (memchr(colon + 1, ':', (size_t)(auth_end - colon - 1)) != NULL) {
                set_err(err, errcap, "IPv6 hosts must be written as [addr]");
                return -1;
            }
            host_end = colon;
            port_start = colon + 1;
        }
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= host_cap) {
        set_err(err, errcap, "invalid host");
        return -1;
    }
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)host_start[i];
        if (c <= 0x20 || c == '#' || c == '?' || c == '/' || c == '\\') {
            set_err(err, errcap, "invalid character in host");
            return -1;
        }
    }
    memcpy(host, host_start, hlen);
    host[hlen] = '\0';

    if (port_start) {
        if (port_start >= auth_end) {
            set_err(err, errcap, "empty port");
            return -1;
        }
        int v = 0;
        for (const char *q = port_start; q < auth_end; q++) {
            if (!isdigit((unsigned char)*q)) {
                set_err(err, errcap, "invalid port");
                return -1;
            }
            v = v * 10 + (*q - '0');
            if (v > 65535) {
                set_err(err, errcap, "port out of range");
                return -1;
            }
        }
        if (v == 0) {
            set_err(err, errcap, "port out of range");
            return -1;
        }
        *port = v;
    }

    if (*auth_end == '#') {
        set_err(err, errcap, "URL fragments are not allowed");
        return -1;
    }
    if (*auth_end == '\0') {
        if (path_cap < 2) {
            set_err(err, errcap, "path buffer too small");
            return -1;
        }
        path[0] = '/';
        path[1] = '\0';
        return 0;
    }
    size_t plen = strlen(auth_end);
    if (plen >= path_cap) {
        set_err(err, errcap, "URL path too long");
        return -1;
    }
    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)auth_end[i];
        if (c < 0x21 || c == 0x7f || c == '#') {
            set_err(err, errcap, "invalid character in URL path");
            return -1;
        }
    }
    memcpy(path, auth_end, plen + 1);
    return 0;
}

static int read_until(nftmc_conn_t *conn, char *buf, size_t cap, size_t *used,
                      const char *marker) {
    size_t off = *used;
    while (off + 1 < cap) {
        ssize_t n = nftmc_conn_read(conn, buf + off, cap - off - 1);
        if (n <= 0) return -1;
        off += (size_t)n;
        buf[off] = '\0';
        if (strstr(buf, marker)) {
            *used = off;
            return 0;
        }
    }
    return -1;
}

static const char *find_header(const char *headers, const char *name) {
    size_t nlen = strlen(name);
    const char *p = headers;
    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) break;
        if ((size_t)(eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            return v;
        }
        p = eol + 2;
    }
    return NULL;
}

static int count_header(const char *headers, const char *name) {
    size_t nlen = strlen(name);
    int n = 0;
    const char *p = headers;
    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) break;
        if ((size_t)(eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') n++;
        p = eol + 2;
    }
    return n;
}

/*
 * Strict Content-Length: at most one header, digits only, optional trailing
 * OWS, bounded by HC_MAX_BODY. Sets *invalid on any violation (callers must
 * reject the response rather than guess a body length).
 */
static long parse_content_length(const char *headers, int *invalid) {
    *invalid = 0;
    if (count_header(headers, "Content-Length") > 1) { *invalid = 1; return -1; }
    const char *v = find_header(headers, "Content-Length");
    if (!v) return -1;
    const char *p = v;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p)) { *invalid = 1; return -1; }
    long n = 0;
    while (isdigit((unsigned char)*p)) {
        n = n * 10 + (*p - '0');
        if (n > HC_MAX_BODY) { *invalid = 1; return -1; }
        p++;
    }
    while (*p == ' ' || *p == '\t') p++;
    if (*p && *p != '\r' && *p != '\n') { *invalid = 1; return -1; }
    return n;
}

void nftmc_http_response_free(nftmc_http_response_t *res) {
    if (!res) return;
    free(res->content_type);
    free(res->etag);
    free(res->last_modified);
    free(res->body);
    memset(res, 0, sizeof(*res));
}

/* Read one CRLF-terminated chunk-size line (extensions after ';' ignored). */
static int read_chunked_line(nftmc_conn_t *conn, char *buf, size_t cap) {
    size_t used = 0;
    for (;;) {
        char c;
        ssize_t n = nftmc_conn_read(conn, &c, 1);
        if (n <= 0) return -1;
        if (c == '\n') break;
        if (c != '\r') {
            if (used + 1 >= cap) return -1;
            buf[used++] = c;
        }
    }
    buf[used] = '\0';
    return 0;
}

/* Decode a chunked transfer-encoded body, bounded by `limit` bytes. */
static int read_chunked_body(nftmc_conn_t *conn, size_t limit,
                             char **out, size_t *out_len,
                             char *err, size_t errcap) {
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        set_err(err, errcap, "out of memory");
        return -1;
    }
    for (;;) {
        char line[64];
        if (read_chunked_line(conn, line, sizeof(line)) != 0) {
            free(buf);
            set_err(err, errcap, "truncated chunk size");
            return -1;
        }
        char *semi = strchr(line, ';');
        if (semi) *semi = '\0';
        unsigned long size = strtoul(line, NULL, 16);
        if (size == 0) break;
        if (size > limit - len) {
            free(buf);
            set_err(err, errcap, "response body too large");
            return -1;
        }
        if (len + size + 1 > cap) {
            size_t ncap = cap;
            while (ncap < len + size + 1) ncap *= 2;
            char *nbuf = realloc(buf, ncap);
            if (!nbuf) {
                free(buf);
                set_err(err, errcap, "out of memory");
                return -1;
            }
            buf = nbuf;
            cap = ncap;
        }
        size_t off = 0;
        while (off < size) {
            ssize_t n = nftmc_conn_read(conn, buf + len + off, size - off);
            if (n <= 0) {
                free(buf);
                set_err(err, errcap, "truncated chunk body");
                return -1;
            }
            off += (size_t)n;
        }
        len += (size_t)size;
        char crlf[2];
        if (nftmc_conn_read(conn, crlf, 2) <= 0) {
            free(buf);
            set_err(err, errcap, "truncated chunk terminator");
            return -1;
        }
    }
    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return 0;
}

int nftmc_http_request(const char *url, const char *method,
                       const char *extra_headers,
                       const void *body, size_t body_len,
                       const nftmc_http_opts_t *opts,
                       nftmc_http_response_t *res,
                       char *err, size_t errcap) {
    if (!url || !method || !res) {
        set_err(err, errcap, "invalid request");
        return -1;
    }
    if (body_len > HC_MAX_BODY) {
        set_err(err, errcap, "request body too large");
        return -1;
    }
    /* Request-line method must be a valid HTTP token (no CR/LF/space). */
    for (const char *m = method; *m; m++) {
        unsigned char c = (unsigned char)*m;
        if (!(isalnum(c) || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
              c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' ||
              c == '_' || c == '`' || c == '|' || c == '~')) {
            set_err(err, errcap, "invalid HTTP method");
            return -1;
        }
    }
    /* Extra headers: no stray control characters and no blank line (which
       would terminate the header block early and enable request smuggling). */
    if (extra_headers && *extra_headers) {
        for (const char *h = extra_headers; *h; h++) {
            unsigned char c = (unsigned char)*h;
            if (c == '\r' || c == '\n') continue;
            if (c < 0x20 || c == 0x7f) {
                set_err(err, errcap, "control character in extra headers");
                return -1;
            }
        }
        if (strstr(extra_headers, "\r\n\r\n")) {
            set_err(err, errcap, "invalid extra headers (blank line)");
            return -1;
        }
    }
    memset(res, 0, sizeof(*res));

    char host[256], path[2048];
    int port = 0, tls = 0;
    if (nftmc_url_parse(url, host, sizeof(host), &port, &tls, path, sizeof(path), err, errcap) != 0) {
        return -1;
    }

    size_t max_response = 0;
    nftmc_tls_opts_t topts;
    memset(&topts, 0, sizeof(topts));
    /* Secure defaults: verification is on unless a caller explicitly opts
       out (and cluster callers must pair verify=0 with a certificate pin). */
    topts.verify = 1;
    topts.timeout_ms = 3000;
    if (opts) {
        topts.ca_file = opts->ca_file;
        topts.client_cert = opts->client_cert;
        topts.client_key = opts->client_key;
        topts.verify = opts->verify;
        topts.pin_sha256 = opts->pin_sha256;
        topts.timeout_ms = opts->timeout_ms;
        topts.connect_ip = opts->connect_ip;
        max_response = opts->max_response_len;
    }
    if (max_response > HC_MAX_BODY) max_response = HC_MAX_BODY;
    if (topts.timeout_ms <= 0) topts.timeout_ms = 3000;

    nftmc_conn_t conn;
    if (nftmc_conn_connect(&conn, host, port, tls, &topts, err, errcap) != 0) {
        return -1;
    }

    char hosthdr[320];
    int ipv6 = strchr(host, ':') != NULL;
    if ((tls && port == 443) || (!tls && port == 80)) {
        snprintf(hosthdr, sizeof(hosthdr), ipv6 ? "[%s]" : "%s", host);
    } else {
        snprintf(hosthdr, sizeof(hosthdr), ipv6 ? "[%s]:%d" : "%s:%d", host, port);
    }

    char reqhdr[4096];
    int n = snprintf(reqhdr, sizeof(reqhdr),
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Connection: close\r\n"
                     "Content-Length: %zu\r\n"
                     "%s\r\n",
                     method, path, hosthdr, body_len,
                     extra_headers ? extra_headers : "");
    if (n < 0 || (size_t)n >= sizeof(reqhdr)) {
        set_err(err, errcap, "request headers too large");
        nftmc_conn_close(&conn);
        return -1;
    }
    if (nftmc_conn_write_all(&conn, reqhdr, (size_t)n) != 0 ||
        (body_len && nftmc_conn_write_all(&conn, body, body_len) != 0)) {
        set_err(err, errcap, "failed to send request");
        nftmc_conn_close(&conn);
        return -1;
    }

    char *headers = calloc(1, HC_MAX_HEADER);
    if (!headers) {
        set_err(err, errcap, "out of memory");
        nftmc_conn_close(&conn);
        return -1;
    }
    size_t used = 0;
    if (read_until(&conn, headers, HC_MAX_HEADER, &used, "\r\n\r\n") != 0) {
        set_err(err, errcap, "incomplete HTTP response");
        free(headers);
        nftmc_conn_close(&conn);
        return -1;
    }

    char *hdr_end = strstr(headers, "\r\n\r\n");
    size_t header_len = (size_t)(hdr_end - headers) + 4;
    size_t body_prefix = used > header_len ? used - header_len : 0;

    int status = 0;
    if (sscanf(headers, "HTTP/%*s %d", &status) != 1 || status < 100 || status > 599) {
        set_err(err, errcap, "invalid HTTP status line");
        free(headers);
        nftmc_conn_close(&conn);
        return -1;
    }
    res->status = status;

    const char *ct = find_header(headers, "Content-Type");
    if (ct) {
        size_t clen = strcspn(ct, "\r\n");
        res->content_type = strndup(ct, clen);
    }
    const char *etag = find_header(headers, "ETag");
    if (etag) {
        size_t elen = strcspn(etag, "\r\n");
        res->etag = strndup(etag, elen);
    }
    const char *lm = find_header(headers, "Last-Modified");
    if (lm) {
        size_t lmlen = strcspn(lm, "\r\n");
        res->last_modified = strndup(lm, lmlen);
    }

    /* Reject ambiguous framing; support chunked transfer encoding. */
    int cl_invalid = 0;
    long content_length = parse_content_length(headers, &cl_invalid);
    const char *te = find_header(headers, "Transfer-Encoding");
    int chunked = 0;
    if (te) {
        char telower[64];
        size_t tn = strcspn(te, "\r\n");
        if (tn >= sizeof(telower)) tn = sizeof(telower) - 1;
        for (size_t i = 0; i < tn; i++)
            telower[i] = (char)tolower((unsigned char)te[i]);
        telower[tn] = '\0';
        if (strstr(telower, "chunked")) {
            chunked = 1;
        } else {
            set_err(err, errcap, "unsupported Transfer-Encoding");
            free(headers);
            nftmc_conn_close(&conn);
            return -1;
        }
    }
    if (cl_invalid || (chunked && content_length >= 0)) {
        set_err(err, errcap, "invalid or ambiguous response framing "
                             "(duplicate/invalid Content-Length or Transfer-Encoding)");
        free(headers);
        nftmc_conn_close(&conn);
        return -1;
    }
    if (chunked) {
        size_t limit = max_response ? max_response : HC_MAX_BODY;
        char *cbody = NULL;
        size_t clen = 0;
        if (read_chunked_body(&conn, limit, &cbody, &clen, err, errcap) != 0) {
            free(headers);
            nftmc_conn_close(&conn);
            return -1;
        }
        free(headers);
        nftmc_conn_close(&conn);
        res->body = cbody;
        res->body_len = clen;
        return 0;
    }
    size_t need = content_length >= 0 ? (size_t)content_length : 0;
    if (max_response && ((content_length >= 0 && need > max_response) ||
                         body_prefix > max_response)) {
        set_err(err, errcap, "response body too large");
        free(headers);
        nftmc_conn_close(&conn);
        return -1;
    }
    size_t alloc = need ? need : (body_prefix ? body_prefix : 1);
    if (max_response && alloc > max_response) alloc = max_response;
    char *out = malloc(alloc + 1);
    if (!out) {
        set_err(err, errcap, "out of memory");
        free(headers);
        nftmc_conn_close(&conn);
        return -1;
    }
    size_t got = 0;
    if (body_prefix) {
        size_t copy = body_prefix;
        if (need && copy > need) copy = need;
        if (copy > alloc) copy = alloc;
        memcpy(out, hdr_end + 4, copy);
        got = copy;
    }
    if (content_length >= 0) {
        if (need > alloc) {
            char *grown = realloc(out, need + 1);
            if (!grown) {
                set_err(err, errcap, "out of memory");
                free(out);
                free(headers);
                nftmc_conn_close(&conn);
                return -1;
            }
            out = grown;
            alloc = need;
        }
        while (got < need) {
            if (max_response && got >= max_response) {
                set_err(err, errcap, "response body too large");
                free(out);
                free(headers);
                nftmc_conn_close(&conn);
                return -1;
            }
            ssize_t r = nftmc_conn_read(&conn, out + got, need - got);
            if (r <= 0) {
                set_err(err, errcap, "truncated HTTP response body");
                free(out);
                free(headers);
                nftmc_conn_close(&conn);
                return -1;
            }
            got += (size_t)r;
        }
    } else {
        for (;;) {
            if (got + 4096 > alloc) {
                size_t limit = max_response ? max_response : HC_MAX_BODY;
                size_t next = alloc ? alloc * 2 : 4096;
                if (next > limit) next = limit;
                if (next <= alloc) {
                    if (max_response && got >= max_response) {
                        /* Try one more byte to detect an over-cap body. */
                        unsigned char probe;
                        ssize_t pr = nftmc_conn_read(&conn, &probe, 1);
                        if (pr > 0) {
                            set_err(err, errcap, "response body too large");
                            free(out);
                            free(headers);
                            nftmc_conn_close(&conn);
                            return -1;
                        }
                    }
                    break;
                }
                char *grown = realloc(out, next + 1);
                if (!grown) {
                    set_err(err, errcap, "out of memory");
                    free(out);
                    free(headers);
                    nftmc_conn_close(&conn);
                    return -1;
                }
                out = grown;
                alloc = next;
            }
            size_t room = alloc - got;
            if (room > 4096) room = 4096;
            if (room == 0) break;
            ssize_t r = nftmc_conn_read(&conn, out + got, room);
            if (r < 0) {
                set_err(err, errcap, "failed to read response body");
                free(out);
                free(headers);
                nftmc_conn_close(&conn);
                return -1;
            }
            if (r == 0) break;
            got += (size_t)r;
        }
    }

    out[got] = '\0';
    res->body = out;
    res->body_len = got;

    free(headers);
    nftmc_conn_close(&conn);
    return 0;
}
