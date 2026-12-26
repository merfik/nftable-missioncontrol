/* SPDX-License-Identifier: MIT */
#include "metrics.h"
#include <stdarg.h>
#include <stdio.h>

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    int err;
} mb_t;

static void mb_addf(mb_t *b, const char *fmt, ...) {
    if (b->err) return;
    if (b->len >= b->cap) { b->err = 1; return; }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->buf + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) { b->err = 1; return; }
    b->len += (size_t)n;
}

int metrics_render(const nftmc_metrics_t *m, char *out, size_t cap) {
    if (!m || !out || cap == 0) return -1;
    mb_t b = {out, cap, 0, 0};
    out[0] = '\0';

    mb_addf(&b, "# HELP nftmc_http_requests_total HTTP requests handled.\n");
    mb_addf(&b, "# TYPE nftmc_http_requests_total counter\n");
    mb_addf(&b, "nftmc_http_requests_total %lu\n", m->http.requests_total);

    mb_addf(&b, "# HELP nftmc_http_responses_total HTTP responses by status class.\n");
    mb_addf(&b, "# TYPE nftmc_http_responses_total counter\n");
    mb_addf(&b, "nftmc_http_responses_total{class=\"2xx\"} %lu\n", m->http.responses_2xx);
    mb_addf(&b, "nftmc_http_responses_total{class=\"3xx\"} %lu\n", m->http.responses_3xx);
    mb_addf(&b, "nftmc_http_responses_total{class=\"4xx\"} %lu\n", m->http.responses_4xx);
    mb_addf(&b, "nftmc_http_responses_total{class=\"5xx\"} %lu\n", m->http.responses_5xx);

    mb_addf(&b, "# HELP nftmc_http_auth_rejected_total Requests rejected with 401.\n");
    mb_addf(&b, "# TYPE nftmc_http_auth_rejected_total counter\n");
    mb_addf(&b, "nftmc_http_auth_rejected_total %lu\n", m->http.auth_rejected);
    mb_addf(&b, "# HELP nftmc_http_access_denied_total Requests rejected with 403.\n");
    mb_addf(&b, "# TYPE nftmc_http_access_denied_total counter\n");
    mb_addf(&b, "nftmc_http_access_denied_total %lu\n", m->http.access_denied);

    mb_addf(&b, "# HELP nftmc_auth_login_failures_total Failed password logins.\n");
    mb_addf(&b, "# TYPE nftmc_auth_login_failures_total counter\n");
    mb_addf(&b, "nftmc_auth_login_failures_total %lu\n", m->login_failures);
    mb_addf(&b, "# HELP nftmc_auth_login_rate_limited_total Logins rejected by the rate limiter.\n");
    mb_addf(&b, "# TYPE nftmc_auth_login_rate_limited_total counter\n");
    mb_addf(&b, "nftmc_auth_login_rate_limited_total %lu\n", m->login_rate_limited);
    mb_addf(&b, "# HELP nftmc_auth_cert_logins_total Requests authenticated by client certificate.\n");
    mb_addf(&b, "# TYPE nftmc_auth_cert_logins_total counter\n");
    mb_addf(&b, "nftmc_auth_cert_logins_total %lu\n", m->cert_logins);

    mb_addf(&b, "# HELP nftmc_cluster_proxy_requests_total Requests sent to cluster nodes.\n");
    mb_addf(&b, "# TYPE nftmc_cluster_proxy_requests_total counter\n");
    mb_addf(&b, "nftmc_cluster_proxy_requests_total %lu\n", m->cluster_proxy_requests);
    mb_addf(&b, "# HELP nftmc_cluster_proxy_timeouts_total Node requests that hit the timeout.\n");
    mb_addf(&b, "# TYPE nftmc_cluster_proxy_timeouts_total counter\n");
    mb_addf(&b, "nftmc_cluster_proxy_timeouts_total %lu\n", m->cluster_proxy_timeouts);
    mb_addf(&b, "# HELP nftmc_cluster_breaker_open_total Requests rejected by an open circuit breaker.\n");
    mb_addf(&b, "# TYPE nftmc_cluster_breaker_open_total counter\n");
    mb_addf(&b, "nftmc_cluster_breaker_open_total %lu\n", m->cluster_breaker_open);

    mb_addf(&b, "# HELP nftmc_uptime_seconds Process uptime in seconds.\n");
    mb_addf(&b, "# TYPE nftmc_uptime_seconds gauge\n");
    mb_addf(&b, "nftmc_uptime_seconds %lu\n", m->uptime_seconds);

    if (b.err) { out[0] = '\0'; return -1; }
    return 0;
}
