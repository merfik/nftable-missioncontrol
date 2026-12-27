/* SPDX-License-Identifier: MIT */
/*
 * Deterministic fuzz/adversarial corpus for named-set validation, flags,
 * names, definition JSON and @set AST references. Runs as a normal ctest
 * suite so every CI build exercises malformed CIDRs/elements and random
 * mutations without needing an external fuzzing engine.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "sets.h"
#include "nftmc_json.h"

static int failures = 0;
static long checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        if (failures < 20) printf("FAIL: %s\n", what);
        failures++;
    }
}

static uint32_t rng_state = 0x9e3779b9u;

static uint32_t rng_next(void) {
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static const char *const set_types[] = {
    "ipv4_addr", "ipv6_addr", "inet_service", "inet_proto", "ether_addr"
};

static const char *const value_alphabet =
    "0123456789abcdefABCDEFabcdef:.-/; \t\n{}[]\"'%\\+*?!=@#$,()";

static int output_token_safe(const char *s) {
    if (!s || !*s || strlen(s) > NFT_SET_MAX_VALUE_LEN) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || strchr(".:/_-", *p))
            continue;
        return 0;
    }
    return 1;
}

static void check_normalize(const char *type, int interval, const char *in) {
    char out[NFT_SET_MAX_VALUE_LEN + 1];
    memset(out, 0, sizeof(out));
    int rc = nft_set_element_normalize(type, interval, in, out, sizeof(out));
    if (rc != 0) return;
    check(output_token_safe(out), "normalized value is a bounded safe token");
    char out2[NFT_SET_MAX_VALUE_LEN + 1];
    int rc2 = nft_set_element_normalize(type, interval, out, out2, sizeof(out2));
    check(rc2 == 0 && strcmp(out, out2) == 0, "normalization is idempotent");
}

static void check_flags(const char *in) {
    char out[NFT_SET_MAX_FLAGS_LEN + 1];
    int rc = nft_set_flags_normalize(in, out, sizeof(out));
    if (rc != 0) return;
    check(strcmp(out, "") == 0 || strcmp(out, "interval") == 0 ||
              strcmp(out, "timeout") == 0 ||
              strcmp(out, "interval,timeout") == 0,
          "normalized flags are canonical");
}

static void check_name(const char *name) {
    if (!nft_set_name_is_valid(name)) return;
    size_t n = strlen(name);
    check(n >= 1 && n <= 63, "valid set name length");
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        check((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') || *p == '_' || *p == '.' || *p == '-',
              "valid set name has only allowed characters");
    }
}

static void mutate(char *buf, size_t cap, size_t *len) {
    size_t blen = *len;
    int edits = 1 + (int)(rng_next() % 4);
    for (int e = 0; e < edits; e++) {
        uint32_t op = rng_next() % 3;
        if (op == 0 && blen > 0) {
            buf[rng_next() % blen] =
                value_alphabet[rng_next() % (sizeof(value_alphabet) - 1)];
        } else if (op == 1 && blen + 1 < cap) {
            size_t at = blen ? rng_next() % (blen + 1) : 0;
            memmove(buf + at + 1, buf + at, blen - at);
            buf[at] = value_alphabet[rng_next() % (sizeof(value_alphabet) - 1)];
            blen++;
        } else if (op == 2 && blen > 1) {
            size_t at = rng_next() % blen;
            memmove(buf + at, buf + at + 1, blen - at);
            blen--;
        }
    }
    buf[blen] = '\0';
    *len = blen;
}

int main(void) {
    static const char *const malformed[] = {
        "", " ", "\t", "\n", ";", ";;;", "{", "}", "{{}}", "\"", "\\",
        "10.0.0.1", "10.0.0.1/", "/24", "10.0.0.1/33", "10.0.0.1/-1",
        "10.0.0.1/24/24", "10.0.0.1/ 24", "10.0.0.1/+24", "010.0.0.1",
        "10.0.0.1-", "-10.0.0.1", "10.0.0.10-10.0.0.2", "10.0.0.1/24-10.0.0.5",
        "10.0.0.1; flush ruleset", "10.0.0.1\nflush ruleset", "10.0.0.1 timeout 5m",
        "1.2.3.4.5", "256.0.0.1", "999.999.999.999", "1.2.3.4\x01",
        "2001:db8::1", "2001:db8:::1", "2001:db8::/64", "2001:db8::/129",
        "2001:db8::/", "/128", "fe80::1%eth0", "[2001:db8::1]",
        "2001:db8::ff-2001:db8::1", "2001:db8::1\x7f", "not-an-address",
        "22", "00443", "0", "65535", "65536", "65535-65536", "2000-1000",
        "1-2-3", "-1", "+80", "80,443", "80-", "-80", "http", "443/tcp",
        "tcp", "TCP", "icmpv6", "255", "256", "bogus", "tcp4", "tcp; drop",
        "00:11:22:33:44:55", "00:11:22:33:44:AA", "00:11:22:33:44:5",
        "00:11:22:33:44:55:66", "00-11-22-33-44-55", "gg:11:22:33:44:55",
        "00:11:22:33:44:55; drop", "\xff\xfe\xfd", "10.0.0.1\x0b",
        NULL
    };
    for (size_t i = 0; malformed[i]; i++) {
        for (size_t t = 0; t < sizeof(set_types) / sizeof(set_types[0]); t++) {
            check_normalize(set_types[t], 0, malformed[i]);
            check_normalize(set_types[t], 1, malformed[i]);
        }
        check_flags(malformed[i]);
        check_name(malformed[i]);
    }
    check_normalize(NULL, 0, "10.0.0.1");
    check_normalize("ipv4_addr", 0, NULL);

    /* Random byte/token strings: normalization never emits unsafe tokens. */
    char buf[300];
    for (int iter = 0; iter < 2000; iter++) {
        size_t len = rng_next() % 160;
        for (size_t i = 0; i < len; i++) {
            if ((rng_next() & 3u) == 0)
                buf[i] = (char)(1u + (rng_next() % 254u));
            else
                buf[i] = value_alphabet[rng_next() % (sizeof(value_alphabet) - 1)];
        }
        buf[len] = '\0';
        const char *type = set_types[rng_next() % (sizeof(set_types) / sizeof(set_types[0]))];
        check_normalize(type, (int)(rng_next() & 1u), buf);
        if ((iter & 1) == 0) {
            check_flags(buf);
            check_name(buf);
        }
    }

    /* Mutated valid definition JSON: parser + validator must stay safe. */
    static const char *const def_bases[] = {
        "{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
        "\"timeout\":3600,\"elements\":[{\"value\":\"10.0.0.0/25\",\"timeout\":300},"
        "{\"value\":\"10.0.0.128-10.0.0.200\",\"timeout\":null}]}",
        "{\"name\":\"v6\",\"type\":\"ipv6_addr\",\"flags\":[\"interval\",\"timeout\"],"
        "\"timeout\":60,\"elements\":[{\"value\":\"2001:db8::/64\"},"
        "{\"value\":\"2001:db8:0:1::1\",\"timeout\":120}]}",
        "{\"name\":\"ports\",\"type\":\"inet_service\",\"flags\":[\"interval\",\"timeout\"],"
        "\"timeout\":60,\"elements\":[{\"value\":\"22-23\",\"timeout\":300},"
        "{\"value\":\"443\"}]}",
        "{\"name\":\"protos\",\"type\":\"inet_proto\",\"elements\":[{\"value\":\"tcp\"},"
        "{\"value\":\"udp\"}]}",
        "{\"name\":\"macs\",\"type\":\"ether_addr\",\"elements\":["
        "{\"value\":\"00:11:22:33:44:55\"}]}",
        "{\"name\":\"empty\",\"type\":\"ipv4_addr\",\"elements\":[]}"
    };
    for (int iter = 0; iter < 4000; iter++) {
        const char *base = def_bases[rng_next() %
            (sizeof(def_bases) / sizeof(def_bases[0]))];
        size_t len = strlen(base);
        if (len + 8 >= sizeof(buf)) continue;
        memcpy(buf, base, len + 1);
        mutate(buf, sizeof(buf) - 1, &len);
        char *perr = NULL;
        json_value_t *doc = json_parse(buf, len, &perr);
        free(perr);
        if (!doc) continue;
        json_value_t *elems = NULL;
        char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "";
        int timeout = -1;
        char err[160] = "";
        int rc = nft_set_validate_definition(doc, &elems, flags, sizeof(flags),
                                             &timeout, err, sizeof(err));
        if (rc == 0) {
            check(elems != NULL && elems->type == JSON_ARRAY,
                  "valid definition returns element array");
            check(strcmp(flags, "") == 0 || strcmp(flags, "interval") == 0 ||
                      strcmp(flags, "timeout") == 0 ||
                      strcmp(flags, "interval,timeout") == 0,
                  "definition flags canonical");
            check(timeout >= 0 && timeout <= NFT_SET_MAX_TIMEOUT,
                  "definition timeout bounded");
        } else {
            check(elems == NULL, "invalid definition returns no elements");
        }
        json_free(elems);
        json_free(doc);
    }

    /* Mutated rule AST JSON with @set references: renderer never escapes. */
    static const char *const rule_bases[] = {
        "{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"op\":\"in\","
        "\"right\":{\"@set\":\"blocked4\"}},{\"type\":\"drop\"}]}",
        "{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"in\","
        "\"right\":{\"set\":[\"22\",\"80\"]}},{\"type\":\"accept\"}],"
        "\"comment\":\"web\"}"
    };
    for (int iter = 0; iter < 2500; iter++) {
        const char *base = rule_bases[rng_next() %
            (sizeof(rule_bases) / sizeof(rule_bases[0]))];
        size_t len = strlen(base);
        if (len + 8 >= sizeof(buf)) continue;
        memcpy(buf, base, len + 1);
        mutate(buf, sizeof(buf) - 1, &len);
        char *perr = NULL;
        json_value_t *rule = json_parse(buf, len, &perr);
        free(perr);
        if (!rule) continue;
        char out[2048];
        memset(out, 0, sizeof(out));
        int rc = ast_render_rule(rule, out, sizeof(out), NULL);
        if (rc == AST_OK) {
            check(out[0] != '\0', "rendered rule is non-empty");
            for (const unsigned char *p = (const unsigned char *)out; *p; p++) {
                if (*p < 0x20 || *p == 0x7f) {
                    check(0, "rendered rule has no control bytes");
                    break;
                }
            }
        } else {
            check(rc == AST_ERR_INVALID || rc == AST_ERR_OVERFLOW ||
                      rc == AST_ERR_UNSAFE,
                  "render failure uses a known error code");
        }
        json_free(rule);
    }

    printf("%ld checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
