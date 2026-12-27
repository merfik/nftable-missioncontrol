/* SPDX-License-Identifier: MIT */
/* Unit tests for the pure threat-intel feed parser. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "feeds.h"
#include "feed_fetch.h"
#include "nftmc_json.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static json_value_t *parse(const char *s) {
    char *err = NULL;
    json_value_t *v = json_parse(s, strlen(s), &err);
    free(err);
    return v;
}

static char *elements_json(json_value_t *arr) {
    return arr ? json_stringify(arr, 0) : NULL;
}

static void expect_parse(const char *type, const char *text, int max_elements,
                         json_value_t *allowlist, const char *expected,
                         int exp_accepted, int exp_dups, int exp_allow,
                         int exp_reject) {
    json_value_t *out = NULL;
    feed_parse_stats_t st;
    char err[160] = "";
    int rc = feed_parse_elements(type, text, strlen(text), max_elements,
                                 allowlist, &out, &st, err, sizeof(err));
    if (expected) {
        check(rc == 0, "parse succeeds");
        char *got = elements_json(out);
        check(got && strcmp(got, expected) == 0, "elements match");
        free(got);
        check(st.accepted == exp_accepted && st.duplicates == exp_dups &&
              st.allowlisted == exp_allow && st.rejected == exp_reject,
              "stats match");
    } else {
        check(rc == -1, "parse rejected");
        check(err[0] != '\0', "rejection has error message");
    }
    json_free(out);
}

int main(void) {
    /* ---- allowlist normalization ---- */
    {
        char out[64];
        check(feed_allowlist_normalize("10.0.0.1/8", out, sizeof(out)) == 0 &&
              strcmp(out, "10.0.0.0/8") == 0, "v4 CIDR normalized");
        check(feed_allowlist_normalize("192.0.2.5", out, sizeof(out)) == 0 &&
              strcmp(out, "192.0.2.5/32") == 0, "v4 IP becomes /32");
        check(feed_allowlist_normalize("2001:db8::1/64", out, sizeof(out)) == 0 &&
              strcmp(out, "2001:db8::/64") == 0, "v6 CIDR normalized");
        check(feed_allowlist_normalize("fe80::1/10", out, sizeof(out)) == 0 &&
              strcmp(out, "fe80::/10") == 0, "v6 link-local normalized");
        check(feed_allowlist_normalize("10.0.0.0/33", out, sizeof(out)) == -1,
              "v4 prefix over max rejected");
        check(feed_allowlist_normalize("::1/129", out, sizeof(out)) == -1,
              "v6 prefix over max rejected");
        check(feed_allowlist_normalize("not-an-ip", out, sizeof(out)) == -1,
              "invalid allowlist rejected");
        check(feed_allowlist_normalize("", out, sizeof(out)) == -1,
              "empty allowlist rejected");

        json_value_t *def = feed_default_allowlist();
        check(def && def->type == JSON_ARRAY && def->data.array.count >= 10,
              "default allowlist populated");
        json_free(def);
    }

    /* ---- basic parsing ---- */
    json_value_t *def = feed_default_allowlist();
    expect_parse("ipv4_addr", "192.0.2.1\n198.51.100.0/24\n", 100, def,
                 "[{\"value\":\"192.0.2.1\"},{\"value\":\"198.51.100.0/24\"}]",
                 2, 0, 0, 0);

    /* duplicates, comments, blank lines and CRLF */
    expect_parse("ipv4_addr",
                 "192.0.2.1\r\n# comment\r\n\r\n192.0.2.1\n  198.51.100.7  \n",
                 100, def,
                 "[{\"value\":\"192.0.2.1\"},{\"value\":\"198.51.100.7\"}]",
                 2, 1, 0, 0);

    /* invalid lines are rejected but do not fail the whole feed */
    expect_parse("ipv4_addr", "192.0.2.1\nnot-an-ip\n10.0.0.0/999\n", 100, def,
                 "[{\"value\":\"192.0.2.1\"}]", 1, 0, 0, 2);

    /* inline comments ("; description", "#") are stripped */
    expect_parse("ipv4_addr",
                 "1.0.0.0/24 ; Spamhaus DROP\n; header comment\n2.0.0.0 # note\n",
                 100, def,
                 "[{\"value\":\"1.0.0.0/24\"},{\"value\":\"2.0.0.0\"}]",
                 2, 0, 0, 0);

    /* address ranges are not feed elements */
    expect_parse("ipv4_addr", "192.0.2.1-192.0.2.9\n192.0.2.10\n", 100, def,
                 "[{\"value\":\"192.0.2.10\"}]", 1, 0, 0, 1);

    /* never-block filtering with the default allowlist */
    expect_parse("ipv4_addr", "10.0.0.1\n172.16.5.5\n192.168.1.1\n192.0.2.99\n",
                 100, def, "[{\"value\":\"192.0.2.99\"}]", 1, 0, 3, 0);
    expect_parse("ipv4_addr", "10.1.0.0/16\n192.0.2.0/24\n", 100, def,
                 "[{\"value\":\"192.0.2.0/24\"}]", 1, 0, 1, 0);

    /* custom allowlist replaces the defaults for this call */
    {
        json_value_t *custom = parse("[\"192.0.2.0/24\"]");
        expect_parse("ipv4_addr", "192.0.2.5\n198.51.100.5\n10.0.0.1\n", 100,
                     custom, "[{\"value\":\"10.0.0.1\"},{\"value\":\"198.51.100.5\"}]",
                     2, 0, 1, 0);
        json_free(custom);
    }

    /* IPv6 feeds */
    expect_parse("ipv6_addr", "2001:db8::1\n::1\nfe80::/10\n2001:db8::2\n",
                 100, def,
                 "[{\"value\":\"2001:db8::1\"},{\"value\":\"2001:db8::2\"}]",
                 2, 0, 2, 0);

    /* max_elements enforcement */
    expect_parse("ipv4_addr", "192.0.2.1\n198.51.100.1\n", 1, def, NULL,
                 0, 0, 0, 0);
    expect_parse("ipv4_addr", "192.0.2.1\n198.51.100.1\n", 2, def,
                 "[{\"value\":\"192.0.2.1\"},{\"value\":\"198.51.100.1\"}]",
                 2, 0, 0, 0);

    /* invalid set type and bad max */
    expect_parse("inet_service", "192.0.2.1\n", 100, def, NULL, 0, 0, 0, 0);
    expect_parse("ipv4_addr", "192.0.2.1\n", 0, def, NULL, 0, 0, 0, 0);

    /* empty feed yields an empty list, not an error */
    expect_parse("ipv4_addr", "\n# only comments\n\n", 100, def, "[]", 0, 0, 0, 0);

    /* over-long lines are rejected, not truncated */
    {
        char big[200];
        memset(big, '9', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        expect_parse("ipv4_addr", big, 100, def, "[]", 0, 0, 0, 1);
    }

    /* malformed allowlist input is rejected */
    {
        json_value_t *bad = parse("[123]");
        expect_parse("ipv4_addr", "192.0.2.1\n", 100, bad, NULL, 0, 0, 0, 0);
        json_free(bad);
        json_value_t *badcidr = parse("[\"999.0.0.0/8\"]");
        expect_parse("ipv4_addr", "192.0.2.1\n", 100, badcidr, NULL, 0, 0, 0, 0);
        json_free(badcidr);
    }

    /* normalization: uppercase hex IPv6 and mixed-case canonicalization */
    expect_parse("ipv6_addr", "2001:DB8::0001\n", 100, def,
                 "[{\"value\":\"2001:db8::1\"}]", 1, 0, 0, 0);

    json_free(def);

    /* ---- firewall document builder ---- */
    {
        json_value_t *elems = parse("[{\"value\":\"192.0.2.1\"},{\"value\":\"198.51.100.0/24\"}]");
        json_value_t *doc = NULL;
        char err[160] = "";
        check(feed_build_document(elems, "inet", "filter", "blocked4",
                                  "ipv4_addr", &doc, err, sizeof(err)) == 0,
              "document builds");
        check(doc && json_get_number(doc, "version", 0) == 2, "document version 2");
        json_value_t *tables = json_object_get(doc, "tables");
        check(tables && tables->type == JSON_ARRAY && tables->data.array.count == 1,
              "document has one table");
        json_value_t *table = tables ? tables->data.array.items[0] : NULL;
        check(table && strcmp(json_get_string(table, "family", ""), "inet") == 0 &&
              strcmp(json_get_string(table, "name", ""), "filter") == 0,
              "table family/name");
        json_value_t *sets = table ? json_object_get(table, "sets") : NULL;
        check(sets && sets->type == JSON_ARRAY && sets->data.array.count == 1,
              "table has one set");
        json_value_t *set = sets ? sets->data.array.items[0] : NULL;
        check(set && strcmp(json_get_string(set, "name", ""), "blocked4") == 0 &&
              strcmp(json_get_string(set, "type", ""), "ipv4_addr") == 0,
              "set name/type");
        json_value_t *selems = set ? json_object_get(set, "elements") : NULL;
        check(selems && selems->type == JSON_ARRAY && selems->data.array.count == 2,
              "set elements cloned");
        char *doc_str = doc ? json_stringify(doc, 0) : NULL;
        check(doc_str && strstr(doc_str, "\"apply\":true") != NULL,
              "document applies on import");
        free(doc_str);
        json_free(doc);
        json_free(elems);

        check(feed_build_document(elems, "xxx", "filter", "s", "ipv4_addr",
                                  NULL, err, sizeof(err)) == -1, "bad family rejected");
        check(feed_build_document(elems, "inet", "bad name!", "s", "ipv4_addr",
                                  NULL, err, sizeof(err)) == -1, "bad table rejected");
        check(feed_build_document(elems, "inet", "filter", "set", "ipv4_addr",
                                  NULL, err, sizeof(err)) == -1, "reserved set name rejected");
        check(feed_build_document(elems, "inet", "filter", "s", "inet_service",
                                  NULL, err, sizeof(err)) == -1, "non-IP set type rejected");
    }

    /* ---- feed fetch helpers ---- */
    {
        char auth[256];
        check(feed_basic_auth_header("user", "pass", auth, sizeof(auth)) == 0 &&
              strcmp(auth, "Authorization: Basic dXNlcjpwYXNz") == 0,
              "basic auth header");
        check(feed_basic_auth_header(NULL, NULL, auth, sizeof(auth)) == -1 ||
              feed_basic_auth_header("", "", auth, sizeof(auth)) == 0,
              "basic auth empty tolerated");
        check(feed_basic_auth_header("user", "pass", auth, 4) == -1,
              "basic auth small buffer rejected");

        char err[160];
        check(feed_source_validate("url", "https://feeds.example.com/list.txt",
                                   err, sizeof(err)) == 0, "https url valid");
        check(feed_source_validate("url", "http://feeds.example.com/list.txt",
                                   err, sizeof(err)) == -1, "http url rejected");
        check(feed_source_validate("url", "https://127.0.0.1/feed",
                                   err, sizeof(err)) == -1, "loopback URL rejected");
        check(feed_source_validate("url", "https://10.0.0.1/feed",
                                   err, sizeof(err)) == -1, "private URL rejected");
        check(feed_source_validate("url", "https://user:pass@example.com/feed",
                                   err, sizeof(err)) == -1, "URL userinfo rejected");
        check(feed_source_validate("file", "/var/lib/nftmc/feeds/x.txt",
                                   err, sizeof(err)) == 0, "file path valid");
        check(feed_source_validate("file", "/etc/passwd",
                                   err, sizeof(err)) == -1, "file outside data dir rejected");
        check(feed_source_validate("file", "/var/lib/nftmc/../etc/passwd",
                                   err, sizeof(err)) == -1, "file traversal rejected");
        check(feed_source_validate("resolver", "example.com",
                                   err, sizeof(err)) == 0, "resolver domain valid");
        check(feed_source_validate("resolver", "example.com, test.org",
                                   err, sizeof(err)) == 0, "resolver multi-domain valid");
        check(feed_source_validate("resolver", "bad domain!",
                                   err, sizeof(err)) == -1, "resolver domain rejected");
        check(feed_source_validate("resolver", "",
                                   err, sizeof(err)) == -1, "resolver empty rejected");

        char domains[8][128];
        check(feed_parse_domains("example.com, test.net\nother.org", domains, 8,
                                 err, sizeof(err)) == 3 &&
              strcmp(domains[0], "example.com") == 0 &&
              strcmp(domains[1], "test.net") == 0 &&
              strcmp(domains[2], "other.org") == 0, "parse domains splits tokens");
        check(feed_parse_domains("", domains, 8, err, sizeof(err)) == -1,
              "parse domains empty rejected");
        check(feed_parse_domains("bad name!", domains, 8, err, sizeof(err)) == -1,
              "parse domains invalid char rejected");
        check(feed_source_validate("unknown", "x", err, sizeof(err)) == -1,
              "unknown kind rejected");

        /* Non-existent file under the data directory fails cleanly. */
        feed_fetch_opts_t fo;
        memset(&fo, 0, sizeof(fo));
        fo.kind = "file";
        fo.source = "/var/lib/nftmc/definitely-missing-feed-file";
        feed_fetch_result_t fr;
        check(feed_fetch(&fo, &fr, err, sizeof(err)) == -1,
              "missing feed file rejected");

        /* Literal non-public URL fails SSRF guard without any network I/O. */
        fo.kind = "url";
        fo.source = "https://127.0.0.1/feed";
        check(feed_fetch(&fo, &fr, err, sizeof(err)) == -1,
              "non-public URL fetch rejected");

        /* Resolver fetching requires live DNS; covered by the live lab test. */
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
