/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_METRICS_H
#define NFTMC_METRICS_H

#include <stddef.h>
#include "nftmc_http.h"

typedef struct {
    http_stats_t http;
    unsigned long uptime_seconds;
    unsigned long login_failures;
    unsigned long login_rate_limited;
    unsigned long cert_logins;
    unsigned long cluster_proxy_requests;
    unsigned long cluster_proxy_timeouts;
    unsigned long cluster_breaker_open;
} nftmc_metrics_t;

/*
 * Render a snapshot in Prometheus text exposition format (version 0.0.4).
 * Returns 0 on success, -1 on NULL input or buffer overflow.
 */
int metrics_render(const nftmc_metrics_t *m, char *out, size_t cap);

#endif
