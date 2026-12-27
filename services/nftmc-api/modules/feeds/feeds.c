/* SPDX-License-Identifier: MIT */
/*
 * Threat-intel feed parsing helpers. Feed text is untrusted input: every value
 * is canonicalized through the named-set element rules, deduplicated, bounded
 * and filtered against the never-block allowlist before it can reach storage
 * or a rollout. The pure parsers are unit/fuzz testable; the resolver helper
 * performs DNS lookups but still returns canonical text for the parser.
 */
#define _GNU_SOURCE
#include "feeds.h"
#include "sets.h"
#include "nftmc_http_client.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Hard ceiling on raw parsed lines (before dedup) so a hostile feed cannot
   exhaust memory even when max_elements is large. */
#define FEED_MAX_RAW_ELEMENTS 1048576

static const char *const feed_default_allowlist_ranges[] = {
    /* IPv4: this-network, loopback, private, link-local, CGNAT, multicast and
       reserved. Documentation/benchmarking ranges are deliberately not
       included so legitimate test feeds still flow. */
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    /* IPv6: unspecified, loopback, link-local, ULA and multicast. */
    "::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8",
    NULL
};

static void feed_set_err(char *err, size_t errcap, const char *msg) {
    if (err && errcap) snprintf(err, errcap, "%s", msg);
}

json_value_t *feed_default_allowlist(void) {
    json_value_t *arr = json_array();
    if (!arr) return NULL;
    for (int i = 0; feed_default_allowlist_ranges[i]; i++) {
        json_value_t *v = json_string(feed_default_allowlist_ranges[i]);
        if (!v || json_array_push(arr, v) != 0) {
            json_free(v);
            json_free(arr);
            return NULL;
        }
    }
    return arr;
}

/* Parse a canonical or loose CIDR into a network prefix. IP-only strings get
   a host prefix (/32 or /128). */
typedef struct {
    int family; /* AF_INET or AF_INET6 */
    unsigned prefix;
    unsigned char addr[16];
} feed_prefix_t;

static int feed_parse_cidr(const char *cidr, feed_prefix_t *out) {
    if (!cidr || !out) return -1;
    const char *slash = strchr(cidr, '/');
    unsigned prefix;
    if (slash) {
        char *end = NULL;
        unsigned long p = strtoul(slash + 1, &end, 10);
        if (!end || *end != '\0' || end == slash + 1) return -1;
        prefix = (unsigned)p;
    } else {
        prefix = 0; /* filled in below */
    }

    if (strchr(cidr, ':')) {
        struct in6_addr a;
        size_t addrlen = slash ? (size_t)(slash - cidr) : strlen(cidr);
        char tmp[64];
        if (addrlen >= sizeof(tmp)) return -1;
        memcpy(tmp, cidr, addrlen);
        tmp[addrlen] = '\0';
        if (inet_pton(AF_INET6, tmp, &a) != 1) return -1;
        if (!slash) prefix = 128;
        if (prefix > 128) return -1;
        out->family = AF_INET6;
        out->prefix = prefix;
        memcpy(out->addr, &a, sizeof(a));
        /* Mask to the network. */
        unsigned bits = prefix;
        for (int i = 0; i < 16; i++) {
            if (bits == 0) { out->addr[i] = 0; continue; }
            if (bits >= 8) { bits -= 8; continue; }
            unsigned char mask = (unsigned char)(~((1u << (8 - bits)) - 1u));
            out->addr[i] = (unsigned char)(out->addr[i] & mask);
            bits = 0;
        }
        return 0;
    }

    struct in_addr a;
    size_t addrlen = slash ? (size_t)(slash - cidr) : strlen(cidr);
    char tmp[46];
    if (addrlen >= sizeof(tmp)) return -1;
    memcpy(tmp, cidr, addrlen);
    tmp[addrlen] = '\0';
    if (inet_pton(AF_INET, tmp, &a) != 1) return -1;
    if (!slash) prefix = 32;
    if (prefix > 32) return -1;
    out->family = AF_INET;
    out->prefix = prefix;
    uint32_t v = ntohl(a.s_addr);
    uint32_t mask = prefix == 0 ? 0u :
                    (prefix == 32 ? 0xffffffffu :
                     ~((1u << (32u - prefix)) - 1u));
    v &= mask;
    memset(out->addr, 0, sizeof(out->addr));
    out->addr[0] = (unsigned char)((v >> 24) & 0xFF);
    out->addr[1] = (unsigned char)((v >> 16) & 0xFF);
    out->addr[2] = (unsigned char)((v >> 8) & 0xFF);
    out->addr[3] = (unsigned char)(v & 0xFF);
    return 0;
}

int feed_allowlist_normalize(const char *cidr, char *out, size_t cap) {
    feed_prefix_t p;
    if (feed_parse_cidr(cidr, &p) != 0) return -1;
    char addr[46];
    if (p.family == AF_INET) {
        uint32_t v = ((uint32_t)p.addr[0] << 24) | ((uint32_t)p.addr[1] << 16) |
                     ((uint32_t)p.addr[2] << 8) | p.addr[3];
        struct in_addr a;
        a.s_addr = htonl(v);
        if (!inet_ntop(AF_INET, &a, addr, sizeof(addr))) return -1;
    } else {
        struct in6_addr a;
        memcpy(&a, p.addr, sizeof(a));
        if (!inet_ntop(AF_INET6, &a, addr, sizeof(addr))) return -1;
    }
    int n = snprintf(out, cap, "%s/%u", addr, p.prefix);
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int feed_prefix_overlaps(const feed_prefix_t *a, const feed_prefix_t *b) {
    if (a->family != b->family) return 0;
    int bits = a->family == AF_INET ? 32 : 128;
    int addrb = a->family == AF_INET ? 4 : 16;
    unsigned p = a->prefix <= b->prefix ? a->prefix : b->prefix;
    (void)bits;
    int full = (int)(p / 8);
    int rem = (int)(p % 8);
    for (int i = 0; i < full; i++) {
        if (a->addr[i] != b->addr[i]) return 0;
    }
    if (rem) {
        unsigned char mask = (unsigned char)(~((1u << (8 - rem)) - 1u));
        if ((a->addr[full] & mask) != (b->addr[full] & mask)) return 0;
    }
    (void)addrb;
    return 1;
}

static int cmp_cstr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static void free_cstr_array(char **arr, size_t n) {
    if (!arr) return;
    for (size_t i = 0; i < n; i++) free(arr[i]);
    free(arr);
}

static int feed_type_is_ip(const char *set_type) {
    return set_type && (strcmp(set_type, "ipv4_addr") == 0 ||
                        strcmp(set_type, "ipv6_addr") == 0);
}

int feed_parse_elements(const char *set_type, const char *text, size_t len,
                        int max_elements, const json_value_t *allowlist,
                        json_value_t **out_elements,
                        feed_parse_stats_t *stats, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (out_elements) *out_elements = NULL;
    if (stats) memset(stats, 0, sizeof(*stats));
    if (!feed_type_is_ip(set_type)) {
        feed_set_err(err, errcap, "feed set_type must be ipv4_addr or ipv6_addr");
        return -1;
    }
    if (!text && len) {
        feed_set_err(err, errcap, "empty feed");
        return -1;
    }
    if (max_elements <= 0 || max_elements > FEED_MAX_RAW_ELEMENTS) {
        feed_set_err(err, errcap, "invalid max_elements");
        return -1;
    }

    /* Parse allowlist prefixes once. */
    feed_prefix_t allow[64];
    size_t allow_n = 0;
    if (allowlist && allowlist->type == JSON_ARRAY) {
        for (size_t i = 0; i < allowlist->data.array.count; i++) {
            json_value_t *v = allowlist->data.array.items[i];
            if (!v || v->type != JSON_STRING) {
                feed_set_err(err, errcap, "allowlist entries must be strings");
                return -1;
            }
            if (allow_n >= sizeof(allow) / sizeof(allow[0])) {
                feed_set_err(err, errcap, "too many allowlist entries");
                return -1;
            }
            if (feed_parse_cidr(v->data.string, &allow[allow_n]) != 0) {
                feed_set_err(err, errcap, "invalid allowlist CIDR");
                return -1;
            }
            allow_n++;
        }
    }

    char **values = NULL;
    size_t cap = 0, count = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t nl = pos;
        while (nl < len && text[nl] != '\n') nl++;
        size_t linelen = nl - pos;
        /* Trim trailing CR and surrounding whitespace. */
        while (linelen && (text[pos + linelen - 1] == '\r' ||
                           isspace((unsigned char)text[pos + linelen - 1])))
            linelen--;
        size_t start = 0;
        while (start < linelen && isspace((unsigned char)text[pos + start])) start++;
        size_t trimmed = linelen - start;
        if (trimmed && text[pos + start] != '#') {
            if (count >= FEED_MAX_RAW_ELEMENTS) {
                free_cstr_array(values, count);
                feed_set_err(err, errcap, "feed exceeds maximum parsed elements");
                return -1;
            }
            char norm[FEED_MAX_ELEMENT_LEN + 1];
            char line[FEED_MAX_ELEMENT_LEN + 1];
            if (trimmed > sizeof(line) - 1) {
                stats->rejected++;
            } else {
                memcpy(line, text + pos + start, trimmed);
                line[trimmed] = '\0';
                /* Strip inline comments ("; description" in Spamhaus-style
                   feeds, "#" elsewhere) and re-trim. */
                char *comment = strpbrk(line, ";#");
                if (comment) {
                    *comment = '\0';
                    size_t cl = strlen(line);
                    while (cl && isspace((unsigned char)line[cl - 1])) line[--cl] = '\0';
                }
                /* Feeds carry addresses/CIDRs, not ranges; normalize with the
                   interval rules so CIDRs are accepted, but reject '-' lines. */
                if (!*line) {
                    /* comment-only line: ignore */
                } else if (strchr(line, '-')) {
                    stats->rejected++;
                } else if (nft_set_element_normalize(set_type, 1, line, norm,
                                                     sizeof(norm)) != 0) {
                    stats->rejected++;
                } else {
                    char *copy = strdup(norm);
                    if (!copy) {
                        free_cstr_array(values, count);
                        feed_set_err(err, errcap, "out of memory");
                        return -1;
                    }
                    if (count == cap) {
                        size_t ncap = cap ? cap * 2 : 256;
                        char **nvalues = realloc(values, ncap * sizeof(char *));
                        if (!nvalues) {
                            free(copy);
                            free_cstr_array(values, count);
                            feed_set_err(err, errcap, "out of memory");
                            return -1;
                        }
                        values = nvalues;
                        cap = ncap;
                    }
                    values[count++] = copy;
                }
            }
        }
        pos = nl + 1;
    }

    if (count == 0) {
        free_cstr_array(values, count);
        json_value_t *empty = json_array();
        if (!empty) {
            feed_set_err(err, errcap, "out of memory");
            return -1;
        }
        if (out_elements) *out_elements = empty;
        if (stats) stats->accepted = 0;
        return 0;
    }

    qsort(values, count, sizeof(char *), cmp_cstr);

    json_value_t *out = json_array();
    if (!out) {
        free_cstr_array(values, count);
        feed_set_err(err, errcap, "out of memory");
        return -1;
    }

    size_t accepted = 0;
    for (size_t i = 0; i < count; i++) {
        if (i > 0 && strcmp(values[i - 1], values[i]) == 0) {
            stats->duplicates++;
            continue;
        }
        if (accepted >= (size_t)max_elements) {
            json_free(out);
            free_cstr_array(values, count);
            char msg[96];
            snprintf(msg, sizeof(msg),
                     "too many elements (max %d)", max_elements);
            feed_set_err(err, errcap, msg);
            return -1;
        }
        feed_prefix_t ep;
        if (feed_parse_cidr(values[i], &ep) != 0) {
            /* Should not happen after normalization; count as rejected. */
            stats->rejected++;
            continue;
        }
        int blocked = 0;
        for (size_t a = 0; a < allow_n; a++) {
            if (feed_prefix_overlaps(&ep, &allow[a])) { blocked = 1; break; }
        }
        if (blocked) {
            stats->allowlisted++;
            continue;
        }
        json_value_t *obj = json_object();
        if (!obj || json_object_set(obj, "value", json_string(values[i])) != 0 ||
            json_array_push(out, obj) != 0) {
            json_free(obj);
            json_free(out);
            free_cstr_array(values, count);
            feed_set_err(err, errcap, "out of memory");
            return -1;
        }
        accepted++;
    }

    free_cstr_array(values, count);
    if (stats) stats->accepted = (int)accepted;
    if (out_elements) *out_elements = out;
    else json_free(out);
    return 0;
}

static int valid_table_name(const char *name) {
    size_t n = strlen(name);
    if (n == 0 || n > 63) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '_' || c == '.' || c == '-')) return 0;
    }
    return 1;
}

static int valid_family_name(const char *family) {
    static const char *const families[] = {
        "ip", "ip6", "inet", "arp", "bridge", "netdev", NULL
    };
    for (int i = 0; families[i]; i++) {
        if (strcmp(family, families[i]) == 0) return 1;
    }
    return 0;
}

int feed_target_valid(const char *family, const char *table_name) {
    return family && valid_family_name(family) &&
           table_name && valid_table_name(table_name);
}

int feed_build_document(const json_value_t *elements, const char *family,
                        const char *table_name, const char *set_name,
                        const char *set_type, json_value_t **out,
                        char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (out) *out = NULL;
    if (!family || !valid_family_name(family)) {
        feed_set_err(err, errcap, "invalid table family");
        return -1;
    }
    if (!table_name || !valid_table_name(table_name)) {
        feed_set_err(err, errcap, "invalid table name");
        return -1;
    }
    if (!set_name || !nft_set_name_is_valid(set_name)) {
        feed_set_err(err, errcap, "invalid set name");
        return -1;
    }
    if (!feed_type_is_ip(set_type)) {
        feed_set_err(err, errcap, "feed set_type must be ipv4_addr or ipv6_addr");
        return -1;
    }
    if (!elements || elements->type != JSON_ARRAY) {
        feed_set_err(err, errcap, "feed elements must be an array");
        return -1;
    }

    json_value_t *doc = json_object();
    json_value_t *tables = json_array();
    json_value_t *table = json_object();
    json_value_t *sets = json_array();
    json_value_t *set = json_object();
    if (!doc || !tables || !table || !sets || !set) {
        json_free(doc); json_free(tables); json_free(table);
        json_free(sets); json_free(set);
        feed_set_err(err, errcap, "out of memory");
        return -1;
    }
    json_object_set(doc, "version", json_number(2));
    json_object_set(doc, "replace", json_bool(0));
    json_object_set(doc, "apply", json_bool(1));
    json_object_set(doc, "tables", tables);

    json_object_set(table, "family", json_string(family));
    json_object_set(table, "name", json_string(table_name));
    json_object_set(table, "sets", sets);

    json_object_set(set, "name", json_string(set_name));
    json_object_set(set, "type", json_string(set_type));
    /* Feed elements may be CIDRs, so the generated set always carries the
       interval flag (single addresses are valid interval elements too). */
    json_object_set(set, "flags", json_string("interval"));
    json_object_set(set, "timeout", json_null());
    json_value_t *elems = json_clone(elements);
    if (!elems || json_object_set(set, "elements", elems) != 0) {
        json_free(elems);
        json_free(doc); json_free(tables); json_free(table);
        json_free(sets); json_free(set);
        feed_set_err(err, errcap, "out of memory");
        return -1;
    }
    if (json_array_push(sets, set) != 0) {
        json_free(doc); json_free(tables); json_free(table); json_free(sets);
        feed_set_err(err, errcap, "out of memory");
        return -1;
    }
    /* set ownership moved into the document. */
    set = NULL;
    if (json_array_push(tables, table) != 0) {
        json_free(doc); json_free(tables); json_free(table);
        feed_set_err(err, errcap, "out of memory");
        return -1;
    }
    table = NULL;
    if (out) *out = doc;
    else json_free(doc);
    return 0;
}

int feed_parse_domains(const char *source, char out[][128], size_t max,
                       char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!source || !out || max == 0) {
        feed_set_err(err, errcap, "invalid domain list");
        return -1;
    }
    size_t count = 0;
    const char *p = source;
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p)) p++;
        size_t len = (size_t)(p - start);
        if (len == 0) continue;
        if (len >= 128 || count >= max) {
            feed_set_err(err, errcap, "too many or too long domains");
            return -1;
        }
        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)start[i];
            if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
                feed_set_err(err, errcap, "invalid domain character");
                return -1;
            }
        }
        memcpy(out[count], start, len);
        out[count][len] = '\0';
        count++;
    }
    if (count == 0) {
        feed_set_err(err, errcap, "no domains in resolver source");
        return -1;
    }
    return (int)count;
}

int feed_resolve_public_ips(const char *source, const char *set_type,
                            char **out_text, size_t *out_len,
                            char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (out_text) *out_text = NULL;
    if (out_len) *out_len = 0;
    if (!feed_type_is_ip(set_type)) {
        feed_set_err(err, errcap, "feed set_type must be ipv4_addr or ipv6_addr");
        return -1;
    }
    int want_v6 = strcmp(set_type, "ipv6_addr") == 0;

    char domains[64][128];
    int ndom = feed_parse_domains(source, domains, 64, err, errcap);
    if (ndom < 0) return -1;

    char *buf = NULL;
    size_t cap = 0, len = 0;
    int found = 0;
    for (int d = 0; d < ndom; d++) {
        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_UNSPEC;
        struct addrinfo *res = NULL;
        int rc = getaddrinfo(domains[d], NULL, &hints, &res);
        if (rc != 0) continue; /* try the next domain */
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            char ip[INET6_ADDRSTRLEN] = "";
            int family = 0;
            if (ai->ai_family == AF_INET) {
                struct sockaddr_in *sa = (struct sockaddr_in *)ai->ai_addr;
                inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
                family = AF_INET;
            } else if (ai->ai_family == AF_INET6) {
                struct sockaddr_in6 *sa = (struct sockaddr_in6 *)ai->ai_addr;
                inet_ntop(AF_INET6, &sa->sin6_addr, ip, sizeof(ip));
                family = AF_INET6;
            } else {
                continue;
            }
            if ((want_v6 ? AF_INET6 : AF_INET) != family) continue;
            if (!nftmc_ip_is_public(ip)) continue;
            size_t need = len + strlen(ip) + 1;
            if (need > cap) {
                size_t ncap = cap ? cap * 2 : 512;
                while (ncap < need) ncap *= 2;
                char *nbuf = realloc(buf, ncap);
                if (!nbuf) {
                    free(buf);
                    freeaddrinfo(res);
                    feed_set_err(err, errcap, "out of memory");
                    return -1;
                }
                buf = nbuf;
                cap = ncap;
            }
            if (len) buf[len++] = '\n';
            memcpy(buf + len, ip, strlen(ip));
            len += strlen(ip);
            found = 1;
        }
        freeaddrinfo(res);
    }
    if (!found) {
        free(buf);
        feed_set_err(err, errcap, "no public addresses resolved");
        return -1;
    }
    if (!buf) buf = strdup("");
    if (!buf) {
        feed_set_err(err, errcap, "out of memory");
        return -1;
    }
    if (out_text) *out_text = buf;
    else free(buf);
    if (out_len) *out_len = len;
    return 0;
}
