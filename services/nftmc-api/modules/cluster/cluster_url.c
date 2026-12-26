/* SPDX-License-Identifier: MIT */
#include "cluster.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static int valid_name(const char *name) {
    if (!name || !*name) return 0;
    size_t n = strlen(name);
    if (n > 63) return 0;
    for (const char *p = name; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '.' && *p != '-') return 0;
    }
    return 1;
}

int cluster_endpoint_valid(const char *endpoint) {
    if (!endpoint || !*endpoint) return 0;
    if (strlen(endpoint) > 255) return 0;
    for (const char *p = endpoint; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7f) return 0;
    }
    char host[256], path[1024], err[128];
    int port = 0, tls = 0;
    if (nftmc_url_parse(endpoint, host, sizeof(host), &port, &tls, path, sizeof(path),
                        err, sizeof(err)) != 0) return 0;
    if (!tls || port <= 0 || port > 65535) return 0;
    if (strcmp(path, "/") != 0 && path[0] != '\0') return 0;
    /* A server endpoint is an origin only: no query or trailing path. */
    if (strchr(endpoint, '?')) return 0;
    return 1;
}

int cluster_fingerprint_valid(const char *fingerprint) {
    if (!fingerprint) return 0;
    if (!*fingerprint) return 1; /* optional */
    int nibbles = 0;
    for (const char *p = fingerprint; *p; p++) {
        if (*p == ':' || *p == ' ') continue;
        if (!isxdigit((unsigned char)*p)) return 0;
        nibbles++;
    }
    return nibbles == 64; /* SHA-256 */
}

int cluster_proxy_suffix_valid(const char *suffix) {
    if (!suffix || !*suffix) return 0;
    if (*suffix == '/') suffix++;
    if (!*suffix) return 0;
    if (strstr(suffix, "..") || strstr(suffix, "//") || strchr(suffix, '\\')) return 0;

    size_t first_len = strcspn(suffix, "/?");
    static const char *allowed[] = {
        "firewall", "network", "system", "diagnostics",
        "users", "audit", "metrics", NULL
    };
    int ok = 0;
    for (int i = 0; allowed[i]; i++) {
        if (strlen(allowed[i]) == first_len && strncmp(suffix, allowed[i], first_len) == 0) {
            ok = 1;
            break;
        }
    }
    if (!ok) return 0;

    for (const char *p = suffix; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isalnum(c) && !strchr("-._~/", c)) return 0;
    }
    return 1;
}

int cluster_proxy_target(const char *endpoint, const char *suffix,
                         const char *query, char *out, size_t cap) {
    if (!endpoint || !suffix || !out || cap == 0) return -1;
    const char *rest = suffix;
    while (*rest == '/') rest++;
    if (!*rest) return -1;

    size_t elen = strlen(endpoint);
    while (elen > 0 && endpoint[elen - 1] == '/') elen--;
    int n = snprintf(out, cap, "%.*s/api/v1/%s", (int)elen, endpoint, rest);
    if (n < 0 || (size_t)n >= cap) return -1;
    if (query && *query) {
        size_t used = (size_t)n;
        int q = snprintf(out + used, cap - used, "?%s", query);
        if (q < 0 || (size_t)q >= cap - used) return -1;
    }
    return 0;
}

static int valid_role(const char *role) {
    return role && (strcmp(role, "primary") == 0 ||
                    strcmp(role, "secondary") == 0 ||
                    strcmp(role, "standalone") == 0);
}

/* Used by api.c for create/update validation. */
int cluster_validate_fields(const char *name, const char *endpoint,
                            const char *fingerprint, const char *role,
                            int priority, char *err, size_t errcap) {
    if (!valid_name(name)) {
        snprintf(err, errcap, "Invalid name (use A-Za-z0-9_.-, max 63)");
        return -1;
    }
    if (!cluster_endpoint_valid(endpoint)) {
        snprintf(err, errcap, "Invalid endpoint (https://host[:port] only)");
        return -1;
    }
    if (!cluster_fingerprint_valid(fingerprint)) {
        snprintf(err, errcap, "Invalid certificate fingerprint (SHA-256 hex)");
        return -1;
    }
    if (!valid_role(role)) {
        snprintf(err, errcap, "Invalid role");
        return -1;
    }
    if (priority < 0 || priority > 1000) {
        snprintf(err, errcap, "Priority must be 0-1000");
        return -1;
    }
    return 0;
}
