/* SPDX-License-Identifier: MIT */
/*
 * Deterministic fuzz/adversarial corpus for the v0.9.5+ threat-intel feed
 * parsers (feed_parse_elements, feed_allowlist_normalize, feed_source_validate,
 * feed_basic_auth_header, feed_build_document). Runs as a normal ctest suite so
 * every CI build exercises malformed feed text without an external fuzzer.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "feeds.h"
#include "feed_fetch.h"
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

static uint32_t rng_state = 0xc0ffeebau;
static uint32_t rng_next(void) {
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static const char feed_alphabet[] =
    "0123456789abcdefABCDEF:.//- \t\r\n;#%{}[]\"\\'()<>|!@^*~`?,=+_";

/* Mutate a buffer in place: insert/replace/delete/truncate random bytes. */
static void mutate(char *buf, size_t len) {
    if (len == 0) return;
    int ops = 1 + (int)(rng_next() % 6);
    for (int i = 0; i < ops; i++) {
        if (len == 0) break;
        size_t pos = rng_next() % len;
        switch (rng_next() % 5) {
            case 0: buf[pos] = feed_alphabet[rng_next() % (sizeof(feed_alphabet) - 1)]; break;
            case 1: buf[pos] = '\0'; break;
            case 2: if (pos + 1 < len) memmove(buf + pos + 1, buf + pos, len - pos - 1), buf[pos] = feed_alphabet[rng_next() % (sizeof(feed_alphabet) - 1)]; break;
            case 3: len = pos; break;
            default: buf[pos] = (char)rng_next(); break;
        }
    }
}

static void run_parse(const char *type, char *text, size_t len, int max_elements) {
    json_value_t *elems = NULL;
    feed_parse_stats_t st;
    char err[160];
    int rc = feed_parse_elements(type, text, len, max_elements, NULL, &elems,
                                 &st, err, sizeof(err));
    check(rc == 0 || rc == -1, "feed parse returns 0/-1");
    if (rc == 0) {
        check(elems && elems->type == JSON_ARRAY, "parse success yields array");
        check(elems->data.array.count <= (size_t)(max_elements > 0 ? max_elements : 1),
              "element count respects cap");
    } else {
        check(err[0] != '\0', "parse failure has message");
    }
    json_free(elems);
}

int main(void) {
    /* Adversarial corpus. */
    static const char *const corpus[] = {
        "", "\n", "#\n", "; comment\n", "1.2.3.4", "1.2.3.4/33", "1.2.3.4/-1",
        "255.255.255.255", "0.0.0.0/0", "::", "::1/129", "fe80::/10",
        "1.2.3.4-1.2.3.9", "1.2.3.4 ; desc", "1.2.3.4 # c", "01.02.03.04",
        "1.2.3.4.5", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "1.2.3.4\r\n5.6.7.8\r\n", "\x00\x01\x02", "1.2.3.4\x005.6.7.8",
        "%n%s%d", "{{{{", "]]]]", "-1", "--", "/32", "1.2.3.4/", "1.2.3.4/ 32",
        "2001:db8:::1", "1.2.3.4:80", "[::1]", "1.2.3.4 timeout 5",
    };
    for (size_t i = 0; i < sizeof(corpus) / sizeof(corpus[0]); i++) {
        run_parse("ipv4_addr", (char *)corpus[i], strlen(corpus[i]), 1000);
        run_parse("ipv6_addr", (char *)corpus[i], strlen(corpus[i]), 1000);
    }

    /* Random mutations of a base feed. */
    char base[] = "1.2.3.4\n5.6.7.0/24\n# comment\n8.8.8.8 ; note\n9.9.9.9\n";
    for (int iter = 0; iter < 3000; iter++) {
        char buf[256];
        snprintf(buf, sizeof(buf), "%s", base);
        size_t len = strlen(buf);
        mutate(buf, len);
        run_parse((iter & 1) ? "ipv4_addr" : "ipv6_addr", buf, strlen(buf),
                  1 + (int)(rng_next() % 100));
    }

    /* Allowlist normalization fuzz. */
    static const char *const cidr_corpus[] = {
        "", "x", "1.2.3.4", "1.2.3.4/33", "::1/129", "1.2.3.4/", "/24",
        "0.0.0.0/0", "255.255.255.255/32", "fe80::/10", "fc00::/7",
        "1.2.3.4.5/24", " 1.2.3.4 /24", "1.2.3.4\t/24",
    };
    for (size_t i = 0; i < sizeof(cidr_corpus) / sizeof(cidr_corpus[0]); i++) {
        char out[64];
        int rc = feed_allowlist_normalize(cidr_corpus[i], out, sizeof(out));
        check(rc == 0 || rc == -1, "allowlist normalize returns 0/-1");
        if (rc == 0) check(strlen(out) < sizeof(out), "normalized cidr fits");
    }
    for (int iter = 0; iter < 2000; iter++) {
        char buf[48];
        snprintf(buf, sizeof(buf), "%s", cidr_corpus[iter % (sizeof(cidr_corpus)/sizeof(cidr_corpus[0]))]);
        mutate(buf, strlen(buf));
        char out[64];
        int rc = feed_allowlist_normalize(buf, out, sizeof(out));
        check(rc == 0 || rc == -1, "allowlist fuzz returns 0/-1");
    }

    /* Source validation + basic auth fuzz. */
    for (int iter = 0; iter < 1000; iter++) {
        char buf[64];
        snprintf(buf, sizeof(buf), "%s",
                 iter % 2 ? "https://example.com/f" : "file:///etc/passwd");
        mutate(buf, strlen(buf));
        char err[160];
        int rc = feed_source_validate(iter % 3 == 0 ? "url" : (iter % 3 == 1 ? "file" : "resolver"),
                                      buf, err, sizeof(err));
        check(rc == 0 || rc == -1, "source validate returns 0/-1");
        char auth[64];
        feed_basic_auth_header(buf, buf, auth, sizeof(auth));
    }

    /* Document builder fuzz with mutated element arrays. */
    for (int iter = 0; iter < 1000; iter++) {
        json_value_t *elems = json_array();
        int n = (int)(rng_next() % 5);
        for (int i = 0; i < n; i++) {
            json_value_t *o = json_object();
            char val[24];
            snprintf(val, sizeof(val), "%d.%d.%d.%d",
                     (int)(rng_next() % 256), (int)(rng_next() % 256),
                     (int)(rng_next() % 256), (int)(rng_next() % 256));
            json_object_set(o, "value", json_string(val));
            json_array_push(elems, o);
        }
        json_value_t *doc = NULL;
        char err[160];
        int rc = feed_build_document(elems, "inet", "filter", "s",
                                     "ipv4_addr", &doc, err, sizeof(err));
        check(rc == 0 || rc == -1, "build document returns 0/-1");
        json_free(doc);
        json_free(elems);
    }

    printf("%ld checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
