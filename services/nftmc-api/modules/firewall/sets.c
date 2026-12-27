/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "sets.h"
#include "ast.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- small helpers ---------- */

static void set_err(char *err, size_t errcap, const char *msg) {
    if (err && errcap) snprintf(err, errcap, "%s", msg);
}

static void set_errf(char *err, size_t errcap, const char *fmt, ...) {
    if (!err || !errcap) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errcap, fmt, ap);
    va_end(ap);
}

/* Trim ASCII whitespace, reject control characters, copy into out. */
static int copy_trimmed(const char *s, char *out, size_t cap) {
    if (!s || !out || cap == 0) return -1;
    const unsigned char *start = (const unsigned char *)s;
    while (*start && isspace(*start)) start++;
    const unsigned char *end = start + strlen((const char *)start);
    while (end > start && isspace(end[-1])) end--;
    size_t n = (size_t)(end - start);
    if (n == 0 || n >= cap) return -1;
    for (const unsigned char *p = start; p < end; p++) {
        if (*p < 0x20 || *p == 0x7f) return -1;
    }
    memcpy(out, start, n);
    out[n] = '\0';
    return 0;
}

static int parse_uint_range(const char *s, unsigned max, unsigned *out) {
    if (!s || !*s || !out) return -1;
    unsigned v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10u + (unsigned)(*p - '0');
        if (v > max) return -1;
    }
    *out = v;
    return 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* ---------- types / names / flags ---------- */

static const char *const nft_set_types[] = {
    "ipv4_addr", "ipv6_addr", "inet_service", "inet_proto", "ether_addr", NULL
};

int nft_set_type_is_valid(const char *type) {
    if (!type) return 0;
    for (int i = 0; nft_set_types[i]; i++) {
        if (strcmp(type, nft_set_types[i]) == 0) return 1;
    }
    return 0;
}

/*
 * nft keywords cannot be used as set names (the lexer sees them as syntax),
 * so reject them up front instead of failing at apply time.
 */
static const char *const reserved_names[] = {
    "add", "delete", "destroy", "flush", "list", "insert", "replace",
    "create", "table", "chain", "set", "map", "meter", "flowtable",
    "object", "counter", "quota", "limit", "log", "reject", "accept",
    "drop", "return", "continue", "jump", "goto", "masquerade", "snat",
    "dnat", "redirect", "tproxy", "dup", "fwd", "notrack", "flow",
    "reset", "synproxy", "queue", "type", "flags", "elements", "timeout",
    "constant", "interval", "dynamic", "comment", "policy", "hook",
    "priority", "device", "devices", "protocol", "define", "include",
    "handle", "position", "index", "rule", "rules", "state", "status",
    "size", "ttl", "gc-interval", "auto-merge", "expr", "vlan", "ether",
    "ip", "ip6", "inet", "arp", "bridge", "netdev", "input", "output",
    "forward", "prerouting", "postrouting", "ingress", "egress", "filter",
    "route", "nat", "all", "in", "out", "and", "or", "not", "xor", "meta",
    "payload", "socket", "osf", "fib", "numgen", "hash", "jhash",
    "symhash", "num", "burst", "packets", "bytes", "rate", "over",
    "until", "with", "to", "via", "on", "off", "up", "down", "present",
    "absent", "missing", "exists", "never", "always", "default", "auto",
    "merge", "range", "prefix", "value", "name", "id", "key", "level",
    "group", "expires", "last", "dormant", "busy", "users", "ct",
    "begin", "end", "label", "l2", "l3", "l4", "raw", "th", "nh",
    NULL
};

int nft_set_name_is_valid(const char *name) {
    if (!nft_name_is_valid(name)) return 0;
    for (int i = 0; reserved_names[i]; i++) {
        if (strcmp(name, reserved_names[i]) == 0) return 0;
    }
    return 1;
}

int nft_set_flags_normalize(const char *flags_csv, char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    out[0] = '\0';
    if (!flags_csv) return 0;
    int interval = 0, timeout = 0;
    const char *p = flags_csv;
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        const char *start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p)) p++;
        size_t len = (size_t)(p - start);
        if (len == 0) continue;
        if (len == 8 && strncmp(start, "interval", 8) == 0) interval = 1;
        else if (len == 7 && strncmp(start, "timeout", 7) == 0) timeout = 1;
        else return -1;
    }
    if (interval && timeout) {
        if (cap < 17) return -1;
        memcpy(out, "interval,timeout", 17);
    } else if (interval) {
        if (cap < 9) return -1;
        memcpy(out, "interval", 9);
    } else if (timeout) {
        if (cap < 8) return -1;
        memcpy(out, "timeout", 8);
    }
    return 0;
}

int nft_set_flags_has(const char *flags_csv, const char *flag) {
    if (!flags_csv || !flag || !*flag) return 0;
    size_t flen = strlen(flag);
    const char *p = flags_csv;
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        const char *start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p)) p++;
        size_t len = (size_t)(p - start);
        if (len == flen && strncmp(start, flag, flen) == 0) return 1;
    }
    return 0;
}

int nft_set_timeout_is_valid(int seconds) {
    return seconds >= 1 && seconds <= NFT_SET_MAX_TIMEOUT;
}

/* ---------- element normalization ---------- */

static int normalize_ipv4(const char *s, int interval, char *out, size_t cap) {
    const char *slash = strchr(s, '/');
    const char *dash = strchr(s, '-');
    if (slash && dash) return -1;

    if (slash) {
        if (!interval || strchr(slash + 1, '/')) return -1;
        char addrpart[64];
        size_t alen = (size_t)(slash - s);
        if (alen == 0 || alen >= sizeof(addrpart)) return -1;
        memcpy(addrpart, s, alen);
        addrpart[alen] = '\0';
        struct in_addr a;
        if (inet_pton(AF_INET, addrpart, &a) != 1) return -1;
        unsigned prefix;
        if (parse_uint_range(slash + 1, 32, &prefix) != 0) return -1;
        uint32_t v = ntohl(a.s_addr);
        uint32_t mask = prefix == 0 ? 0u :
                        (prefix == 32 ? 0xffffffffu :
                         ~((1u << (32u - prefix)) - 1u));
        a.s_addr = htonl(v & mask);
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &a, ip, sizeof(ip))) return -1;
        int n = snprintf(out, cap, "%s/%u", ip, prefix);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }

    if (dash) {
        if (!interval || strchr(dash + 1, '-')) return -1;
        char left[64];
        size_t llen = (size_t)(dash - s);
        if (llen == 0 || llen >= sizeof(left)) return -1;
        memcpy(left, s, llen);
        left[llen] = '\0';
        struct in_addr a, b;
        if (inet_pton(AF_INET, left, &a) != 1) return -1;
        if (inet_pton(AF_INET, dash + 1, &b) != 1) return -1;
        if (ntohl(a.s_addr) > ntohl(b.s_addr)) return -1;
        char ip1[INET_ADDRSTRLEN], ip2[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &a, ip1, sizeof(ip1))) return -1;
        if (!inet_ntop(AF_INET, &b, ip2, sizeof(ip2))) return -1;
        int n = snprintf(out, cap, "%s-%s", ip1, ip2);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }

    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return -1;
    return inet_ntop(AF_INET, &a, out, (socklen_t)cap) ? 0 : -1;
}

static int normalize_ipv6(const char *s, int interval, char *out, size_t cap) {
    const char *slash = strchr(s, '/');
    const char *dash = strchr(s, '-');
    if (slash && dash) return -1;

    if (slash) {
        if (!interval || strchr(slash + 1, '/')) return -1;
        char addrpart[64];
        size_t alen = (size_t)(slash - s);
        if (alen == 0 || alen >= sizeof(addrpart)) return -1;
        memcpy(addrpart, s, alen);
        addrpart[alen] = '\0';
        struct in6_addr a;
        if (inet_pton(AF_INET6, addrpart, &a) != 1) return -1;
        unsigned prefix;
        if (parse_uint_range(slash + 1, 128, &prefix) != 0) return -1;
        unsigned char b[16];
        memcpy(b, a.s6_addr, 16);
        for (int i = 0; i < 16; i++) {
            int bits = (int)prefix - i * 8;
            if (bits <= 0) b[i] = 0;
            else if (bits < 8) b[i] &= (unsigned char)(0xFFu << (8 - bits));
        }
        memcpy(a.s6_addr, b, 16);
        char ip[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &a, ip, sizeof(ip))) return -1;
        int n = snprintf(out, cap, "%s/%u", ip, prefix);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }

    if (dash) {
        if (!interval || strchr(dash + 1, '-')) return -1;
        char left[64];
        size_t llen = (size_t)(dash - s);
        if (llen == 0 || llen >= sizeof(left)) return -1;
        memcpy(left, s, llen);
        left[llen] = '\0';
        struct in6_addr a, b;
        if (inet_pton(AF_INET6, left, &a) != 1) return -1;
        if (inet_pton(AF_INET6, dash + 1, &b) != 1) return -1;
        if (memcmp(a.s6_addr, b.s6_addr, 16) > 0) return -1;
        char ip1[INET6_ADDRSTRLEN], ip2[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &a, ip1, sizeof(ip1))) return -1;
        if (!inet_ntop(AF_INET6, &b, ip2, sizeof(ip2))) return -1;
        int n = snprintf(out, cap, "%s-%s", ip1, ip2);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }

    struct in6_addr a;
    if (inet_pton(AF_INET6, s, &a) != 1) return -1;
    return inet_ntop(AF_INET6, &a, out, (socklen_t)cap) ? 0 : -1;
}

static int normalize_service(const char *s, int interval, char *out, size_t cap) {
    const char *dash = strchr(s, '-');
    if (dash) {
        if (!interval || strchr(dash + 1, '-')) return -1;
        char left[16];
        size_t llen = (size_t)(dash - s);
        if (llen == 0 || llen >= sizeof(left)) return -1;
        memcpy(left, s, llen);
        left[llen] = '\0';
        unsigned a, b;
        if (parse_uint_range(left, 65535, &a) != 0) return -1;
        if (parse_uint_range(dash + 1, 65535, &b) != 0) return -1;
        if (a > b) return -1;
        int n = snprintf(out, cap, "%u-%u", a, b);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    unsigned p;
    if (parse_uint_range(s, 65535, &p) != 0) return -1;
    int n = snprintf(out, cap, "%u", p);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static const char *const proto_names[] = {
    "tcp", "udp", "udplite", "icmp", "icmpv6", "ipv6-icmp", "esp", "ah",
    "sctp", "dccp", "gre", "igmp", "mh", NULL
};

static int normalize_proto(const char *s, char *out, size_t cap) {
    size_t len = strlen(s);
    if (len == 0 || len > 15) return -1;
    char low[16];
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        // ASCII lowercase only; avoids locale-dependent ctype surprises.
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return -1;
        low[i] = (char)c;
    }
    low[len] = '\0';
    if (low[0] >= '0' && low[0] <= '9') {
        unsigned v;
        if (parse_uint_range(low, 255, &v) != 0) return -1;
        int n = snprintf(out, cap, "%u", v);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    for (int i = 0; proto_names[i]; i++) {
        if (strcmp(low, proto_names[i]) == 0) {
            size_t n = strlen(low);
            if (n + 1 > cap) return -1;
            memcpy(out, low, n + 1);
            return 0;
        }
    }
    return -1;
}

static int normalize_ether(const char *s, char *out, size_t cap) {
    if (strlen(s) != 17) return -1;
    unsigned char bytes[6];
    for (int i = 0; i < 6; i++) {
        int hi = hexval(s[i * 3]);
        int lo = hexval(s[i * 3 + 1]);
        if (hi < 0 || lo < 0) return -1;
        if (i < 5 && s[i * 3 + 2] != ':') return -1;
        bytes[i] = (unsigned char)((hi << 4) | lo);
    }
    int n = snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x",
                     bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int nft_set_element_normalize(const char *type, int interval, const char *value,
                              char *out, size_t cap) {
    if (!nft_set_type_is_valid(type) || !value || !out || cap == 0) return -1;
    char buf[256];
    if (copy_trimmed(value, buf, sizeof(buf)) != 0) return -1;
    if (strlen(buf) > NFT_SET_MAX_VALUE_LEN) return -1;

    if (strcmp(type, "ipv4_addr") == 0) return normalize_ipv4(buf, interval, out, cap);
    if (strcmp(type, "ipv6_addr") == 0) return normalize_ipv6(buf, interval, out, cap);
    if (strcmp(type, "inet_service") == 0) return normalize_service(buf, interval, out, cap);
    if (strcmp(type, "inet_proto") == 0) return normalize_proto(buf, out, cap);
    if (strcmp(type, "ether_addr") == 0) return normalize_ether(buf, out, cap);
    return -1;
}

/* ---------- JSON helpers ---------- */

static int json_to_uint(json_value_t *v, int min, int max, int *out) {
    if (!v || v->type != JSON_NUMBER) return -1;
    double d = v->data.number;
    if (d < (double)min || d > (double)max || d != (double)(long long)d) return -1;
    *out = (int)d;
    return 0;
}

static int parse_flags_field(json_value_t *def, char *flags_out, size_t flags_cap,
                             char *err, size_t errcap) {
    json_value_t *fv = json_object_get(def, "flags");
    if (!fv || fv->type == JSON_NULL) {
        if (flags_out && flags_cap) flags_out[0] = '\0';
        return 0;
    }
    char csv[256];
    if (fv->type == JSON_STRING) {
        if (strlen(fv->data.string) >= sizeof(csv)) {
            set_err(err, errcap, "flags too long");
            return -1;
        }
        snprintf(csv, sizeof(csv), "%s", fv->data.string);
    } else if (fv->type == JSON_ARRAY) {
        size_t off = 0;
        csv[0] = '\0';
        for (size_t i = 0; i < fv->data.array.count; i++) {
            json_value_t *it = fv->data.array.items[i];
            if (!it || it->type != JSON_STRING) {
                set_err(err, errcap, "flags array entries must be strings");
                return -1;
            }
            int n = snprintf(csv + off, sizeof(csv) - off, "%s%s",
                             i ? "," : "", it->data.string);
            if (n < 0 || (size_t)n >= sizeof(csv) - off) {
                set_err(err, errcap, "flags too long");
                return -1;
            }
            off += (size_t)n;
        }
    } else {
        set_err(err, errcap, "flags must be a string or an array of strings");
        return -1;
    }
    if (nft_set_flags_normalize(csv, flags_out, flags_cap) != 0) {
        set_err(err, errcap, "invalid flags (allowed: interval, timeout)");
        return -1;
    }
    return 0;
}

typedef struct {
    char *value;
    int timeout;
} elem_norm_t;

static int cmp_elem_norm(const void *a, const void *b) {
    const elem_norm_t *x = (const elem_norm_t *)a;
    const elem_norm_t *y = (const elem_norm_t *)b;
    return strcmp(x->value, y->value);
}

int nft_set_validate_definition(json_value_t *def, json_value_t **out_elements,
                                char *flags_out, size_t flags_cap,
                                int *timeout_out, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (out_elements) *out_elements = NULL;
    if (flags_out && flags_cap) flags_out[0] = '\0';
    if (timeout_out) *timeout_out = 0;
    if (!def || def->type != JSON_OBJECT) {
        set_err(err, errcap, "set definition must be a JSON object");
        return -1;
    }
    const char *name = json_get_string(def, "name", "");
    if (!nft_set_name_is_valid(name)) {
        set_err(err, errcap, "invalid or reserved set name");
        return -1;
    }
    const char *type = json_get_string(def, "type", "");
    if (!nft_set_type_is_valid(type)) {
        set_err(err, errcap, "invalid set type (allowed: ipv4_addr, ipv6_addr, inet_service, inet_proto, ether_addr)");
        return -1;
    }

    char flags[NFT_SET_MAX_FLAGS_LEN + 1];
    if (parse_flags_field(def, flags, sizeof(flags), err, errcap) != 0) return -1;
    int interval = nft_set_flags_has(flags, "interval");
    int has_timeout_flag = nft_set_flags_has(flags, "timeout");

    int def_timeout = 0;
    json_value_t *tv = json_object_get(def, "timeout");
    if (tv && tv->type != JSON_NULL) {
        if (json_to_uint(tv, 1, NFT_SET_MAX_TIMEOUT, &def_timeout) != 0) {
            set_errf(err, errcap, "invalid timeout (1..%d seconds)", NFT_SET_MAX_TIMEOUT);
            return -1;
        }
    }

    json_value_t *elements = json_object_get(def, "elements");
    if (elements && elements->type != JSON_NULL && elements->type != JSON_ARRAY) {
        set_err(err, errcap, "elements must be an array");
        return -1;
    }
    size_t count = (elements && elements->type == JSON_ARRAY) ? elements->data.array.count : 0;
    if (count > NFT_SET_MAX_ELEMENTS) {
        set_errf(err, errcap, "too many elements (max %d)", NFT_SET_MAX_ELEMENTS);
        return -1;
    }

    elem_norm_t *items = count ? calloc(count, sizeof(*items)) : NULL;
    if (count && !items) {
        set_err(err, errcap, "out of memory");
        return -1;
    }

    int failed = 0;
    for (size_t i = 0; i < count && !failed; i++) {
        json_value_t *e = elements->data.array.items[i];
        if (!e || e->type != JSON_OBJECT) {
            set_errf(err, errcap, "elements[%zu]: must be an object", i);
            failed = 1;
            break;
        }
        const char *raw = json_get_string(e, "value", NULL);
        if (!raw) {
            set_errf(err, errcap, "elements[%zu]: value is required", i);
            failed = 1;
            break;
        }
        char norm[NFT_SET_MAX_VALUE_LEN + 1];
        if (nft_set_element_normalize(type, interval, raw, norm, sizeof(norm)) != 0) {
            set_errf(err, errcap, "elements[%zu]: invalid value for %s", i, type);
            failed = 1;
            break;
        }
        int etimeout = 0;
        json_value_t *etv = json_object_get(e, "timeout");
        if (etv && etv->type != JSON_NULL) {
            if (json_to_uint(etv, 1, NFT_SET_MAX_TIMEOUT, &etimeout) != 0) {
                set_errf(err, errcap, "elements[%zu]: invalid timeout", i);
                failed = 1;
                break;
            }
            if (!has_timeout_flag) {
                set_errf(err, errcap,
                         "elements[%zu]: per-element timeout requires the timeout flag", i);
                failed = 1;
                break;
            }
        }
        items[i].value = strdup(norm);
        items[i].timeout = etimeout;
        if (!items[i].value) {
            set_err(err, errcap, "out of memory");
            failed = 1;
            break;
        }
    }

    if (!failed && count > 1) {
        qsort(items, count, sizeof(*items), cmp_elem_norm);
        for (size_t i = 1; i < count; i++) {
            if (strcmp(items[i - 1].value, items[i].value) == 0) {
                set_errf(err, errcap, "duplicate element: %.80s", items[i].value);
                failed = 1;
                break;
            }
        }
    }

    json_value_t *arr = NULL;
    if (!failed && out_elements) {
        arr = json_array();
        if (!arr) {
            set_err(err, errcap, "out of memory");
            failed = 1;
        }
        for (size_t i = 0; i < count && !failed; i++) {
            json_value_t *o = json_object();
            if (!o) { failed = 1; break; }
            json_object_set(o, "value", json_string(items[i].value));
            json_object_set(o, "timeout",
                            items[i].timeout > 0 ? json_number(items[i].timeout) : json_null());
            if (json_array_push(arr, o) != 0) {
                json_free(o);
                failed = 1;
                break;
            }
        }
        if (failed) {
            json_free(arr);
            arr = NULL;
        }
    }

    for (size_t i = 0; i < count; i++) free(items[i].value);
    free(items);
    if (failed) {
        if (err && errcap && !err[0]) set_err(err, errcap, "out of memory");
        return -1;
    }
    if (flags_out && flags_cap) snprintf(flags_out, flags_cap, "%s", flags);
    if (timeout_out) *timeout_out = def_timeout;
    if (out_elements) *out_elements = arr;
    return 0;
}

/* ---------- element diff ---------- */

typedef struct {
    const char *value;
    int timeout;
} elem_pair_t;

static int cmp_elem_pair(const void *a, const void *b) {
    const elem_pair_t *x = (const elem_pair_t *)a;
    const elem_pair_t *y = (const elem_pair_t *)b;
    int c = strcmp(x->value, y->value);
    if (c != 0) return c;
    return (x->timeout > y->timeout) - (x->timeout < y->timeout);
}

static int collect_elements(const json_value_t *arr, elem_pair_t **out, size_t *count) {
    *out = NULL;
    *count = 0;
    if (!arr || arr->type == JSON_NULL) return 0;
    if (arr->type != JSON_ARRAY) return -1;
    size_t n = arr->data.array.count;
    elem_pair_t *items = n ? calloc(n, sizeof(*items)) : NULL;
    if (n && !items) return -1;
    size_t k = 0;
    json_value_t *a = (json_value_t *)arr;
    for (size_t i = 0; i < n; i++) {
        json_value_t *e = a->data.array.items[i];
        if (!e || e->type != JSON_OBJECT) continue;
        const char *v = json_get_string(e, "value", NULL);
        if (!v || !*v) continue;
        int timeout = 0;
        json_value_t *tv = json_object_get(e, "timeout");
        if (tv && tv->type == JSON_NUMBER) {
            int t;
            if (json_to_uint(tv, 1, NFT_SET_MAX_TIMEOUT, &t) == 0) timeout = t;
        }
        items[k].value = v;
        items[k].timeout = timeout;
        k++;
    }
    if (k > 1) qsort(items, k, sizeof(*items), cmp_elem_pair);
    /* Collapse duplicate values in the same input (keep the first). */
    size_t uniq = 0;
    for (size_t i = 0; i < k; i++) {
        if (uniq > 0 && strcmp(items[uniq - 1].value, items[i].value) == 0) continue;
        items[uniq++] = items[i];
    }
    *out = items;
    *count = uniq;
    return 0;
}

int nft_set_diff_elements(const json_value_t *old_elements,
                          const json_value_t *new_elements,
                          nft_elem_diff_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    elem_pair_t *old_items = NULL, *new_items = NULL;
    size_t oc = 0, nc = 0;
    if (collect_elements(old_elements, &old_items, &oc) != 0) {
        free(old_items);
        return -1;
    }
    if (collect_elements(new_elements, &new_items, &nc) != 0) {
        free(old_items);
        free(new_items);
        return -1;
    }
    size_t i = 0, j = 0;
    while (i < oc && j < nc) {
        int c = strcmp(old_items[i].value, new_items[j].value);
        if (c < 0) {
            out->removed++;
            i++;
        } else if (c > 0) {
            out->added++;
            j++;
        } else {
            if (old_items[i].timeout != new_items[j].timeout) out->changed++;
            i++;
            j++;
        }
    }
    out->removed += (int)(oc - i);
    out->added += (int)(nc - j);
    free(old_items);
    free(new_items);
    return 0;
}
