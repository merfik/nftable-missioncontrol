/* SPDX-License-Identifier: MIT */
/* Unit tests for named set validation, normalization, diffing and @set refs. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "sets.h"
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

static void expect_elem(const char *type, int interval, const char *in,
                        const char *expected) {
    char out[128];
    int rc = nft_set_element_normalize(type, interval, in, out, sizeof(out));
    checks++;
    if (rc != 0) {
        printf("FAIL: normalize %s %s (%s): rc=%d\n", type, in,
               interval ? "interval" : "plain", rc);
        failures++;
    } else if (strcmp(out, expected) != 0) {
        printf("FAIL: normalize %s %s: expected '%s', got '%s'\n",
               type, in, expected, out);
        failures++;
    }
}

static void expect_elem_bad(const char *type, int interval, const char *in) {
    char out[128];
    int rc = nft_set_element_normalize(type, interval, in, out, sizeof(out));
    checks++;
    if (rc == 0) {
        printf("FAIL: expected %s '%s' to be rejected, got '%s'\n", type, in, out);
        failures++;
    }
}

static void expect_flags(const char *in, const char *expected) {
    char out[64];
    int rc = nft_set_flags_normalize(in, out, sizeof(out));
    checks++;
    if (rc != 0 || strcmp(out, expected) != 0) {
        printf("FAIL: flags '%s': rc=%d got '%s', expected '%s'\n",
               in, rc, out, expected);
        failures++;
    }
}

static void expect_flags_bad(const char *in) {
    char out[64];
    checks++;
    if (nft_set_flags_normalize(in, out, sizeof(out)) == 0) {
        printf("FAIL: expected flags '%s' to be rejected, got '%s'\n", in, out);
        failures++;
    }
}

static void expect_def(const char *json, int expect_rc, const char *flags,
                       int timeout, const char *elements_json) {
    char *perr = NULL;
    json_value_t *def = json_parse(json, strlen(json), &perr);
    free(perr);
    checks++;
    if (!def) {
        printf("FAIL: cannot parse %s\n", json);
        failures++;
        return;
    }
    json_value_t *elems = NULL;
    char flags_out[64] = "";
    int timeout_out = -1;
    char err[256] = "";
    int rc = nft_set_validate_definition(def, &elems, flags_out, sizeof(flags_out),
                                         &timeout_out, err, sizeof(err));
    if (rc != expect_rc) {
        printf("FAIL: definition %s: rc=%d expected %d (%s)\n",
               json, rc, expect_rc, err);
        failures++;
    } else if (rc == 0) {
        if (strcmp(flags_out, flags) != 0) {
            printf("FAIL: definition %s: flags '%s' expected '%s'\n",
                   json, flags_out, flags);
            failures++;
        }
        if (timeout_out != timeout) {
            printf("FAIL: definition %s: timeout %d expected %d\n",
                   json, timeout_out, timeout);
            failures++;
        }
        if (elements_json) {
            char *got = elems ? json_stringify(elems, 0) : NULL;
            if (!got || strcmp(got, elements_json) != 0) {
                printf("FAIL: definition %s:\n  expected elements %s\n  got                %s\n",
                       json, elements_json, got ? got : "(null)");
                failures++;
            }
            free(got);
        }
    }
    json_free(elems);
    json_free(def);
}

static void expect_rule(const char *json, int expect_rc, const char *expected) {
    char out[512] = "";
    int rc = ast_render_rule_json(json, out, sizeof(out));
    checks++;
    if (rc != expect_rc) {
        printf("FAIL: rule %s: rc=%d expected %d (%s)\n", json, rc, expect_rc, out);
        failures++;
    } else if (expect_rc == AST_OK && strcmp(out, expected) != 0) {
        printf("FAIL: rule %s\n  expected %s\n  got      %s\n", json, expected, out);
        failures++;
    }
}

static void expect_diff(const char *old_json, const char *new_json,
                        int added, int removed, int changed) {
    char *perr = NULL;
    json_value_t *o = old_json ? json_parse(old_json, strlen(old_json), &perr) : json_null();
    free(perr);
    perr = NULL;
    json_value_t *n = new_json ? json_parse(new_json, strlen(new_json), &perr) : json_null();
    free(perr);
    nft_elem_diff_t d;
    int rc = nft_set_diff_elements(o, n, &d);
    checks++;
    if (!o || !n || rc != 0 || d.added != added || d.removed != removed ||
        d.changed != changed) {
        printf("FAIL: diff %s -> %s: rc=%d got +%d -%d ~%d, expected +%d -%d ~%d\n",
               old_json, new_json, rc, d.added, d.removed, d.changed,
               added, removed, changed);
        failures++;
    }
    json_free(o);
    json_free(n);
}

static void expect_diff_script(const char *old_json, const char *new_json,
                               const char *expected, int added, int removed,
                               int changed) {
    char *perr = NULL;
    json_value_t *o = old_json ? json_parse(old_json, strlen(old_json), &perr) : NULL;
    free(perr);
    perr = NULL;
    json_value_t *n = new_json ? json_parse(new_json, strlen(new_json), &perr) : NULL;
    free(perr);
    char *script = NULL;
    nft_elem_diff_t d = {0};
    int rc = nft_set_diff_script("inet", "filter", "blocked4", o, n, &script, &d);
    checks++;
    if (rc != 0 || !script || strcmp(script, expected) != 0 ||
        d.added != added || d.removed != removed || d.changed != changed) {
        printf("FAIL: diff script %s -> %s: rc=%d +%d -%d ~%d\n  expected:\n%s  got:\n%s\n",
               old_json ? old_json : "null", new_json ? new_json : "null",
               rc, d.added, d.removed, d.changed, expected,
               script ? script : "(null)");
        failures++;
    }
    free(script);
    json_free(o);
    json_free(n);
}

static void expect_doc_diffs(const char *old_json, const char *new_json,
                             const char *expected_json) {
    char *perr = NULL;
    json_value_t *old_doc = old_json ? json_parse(old_json, strlen(old_json), &perr) : NULL;
    free(perr); perr = NULL;
    json_value_t *new_doc = new_json ? json_parse(new_json, strlen(new_json), &perr) : NULL;
    free(perr); perr = NULL;
    json_value_t *expected = json_parse(expected_json, strlen(expected_json), &perr);
    free(perr); perr = NULL;
    json_value_t *got = NULL;
    char *exp_s = expected ? json_stringify(expected, 0) : NULL;
    checks++;
    int rc = nft_set_diff_documents(old_doc, new_doc, &got);
    char *got_s = got ? json_stringify(got, 0) : NULL;
    if (rc != 0 || !got || !exp_s || !got_s || strcmp(exp_s, got_s) != 0) {
        printf("FAIL: diff documents: rc=%d\n  expected: %s\n  got:      %s\n",
               rc, exp_s ? exp_s : "(null)", got_s ? got_s : "(null)");
        failures++;
    }
    free(exp_s);
    free(got_s);
    json_free(expected);
    json_free(got);
    json_free(old_doc);
    json_free(new_doc);
}

static void expect_doc_diff_invalid(const char *old_json, const char *new_json) {
    char *perr = NULL;
    json_value_t *old_doc = old_json ? json_parse(old_json, strlen(old_json), &perr) : NULL;
    free(perr); perr = NULL;
    json_value_t *new_doc = new_json ? json_parse(new_json, strlen(new_json), &perr) : NULL;
    free(perr); perr = NULL;
    json_value_t *got = NULL;
    checks++;
    if (nft_set_diff_documents(old_doc, new_doc, &got) == 0 || got) failures++;
    json_free(got);
    json_free(old_doc);
    json_free(new_doc);
}

int main(void) {
    /* ---- set types ---- */
    check(nft_set_type_is_valid("ipv4_addr"), "type ipv4_addr");
    check(nft_set_type_is_valid("ipv6_addr"), "type ipv6_addr");
    check(nft_set_type_is_valid("inet_service"), "type inet_service");
    check(nft_set_type_is_valid("inet_proto"), "type inet_proto");
    check(nft_set_type_is_valid("ether_addr"), "type ether_addr");
    check(!nft_set_type_is_valid("ipv4_addr; flush"), "type injection");
    check(!nft_set_type_is_valid(""), "type empty");
    check(!nft_set_type_is_valid(NULL), "type NULL");

    /* ---- set names ---- */
    check(nft_set_name_is_valid("blocked4"), "name plain");
    check(nft_set_name_is_valid("allow_http.80-x"), "name punctuation");
    check(!nft_set_name_is_valid("bad name"), "name space");
    check(!nft_set_name_is_valid("bad;name"), "name semicolon");
    check(!nft_set_name_is_valid("set"), "name reserved set");
    check(!nft_set_name_is_valid("interval"), "name reserved interval");
    check(!nft_set_name_is_valid("table"), "name reserved table");
    check(!nft_set_name_is_valid(""), "name empty");
    check(!nft_set_name_is_valid(NULL), "name NULL");
    {
        char longname[80];
        memset(longname, 'a', sizeof(longname));
        longname[64] = '\0';
        check(!nft_set_name_is_valid(longname), "name too long");
        longname[63] = '\0';
        check(nft_set_name_is_valid(longname), "name max length");
    }

    /* ---- flags ---- */
    expect_flags("", "");
    expect_flags(NULL, "");
    expect_flags("interval", "interval");
    expect_flags("timeout", "timeout");
    expect_flags("timeout,interval", "interval,timeout");
    expect_flags("interval, timeout", "interval,timeout");
    expect_flags("interval,interval", "interval");
    expect_flags_bad("constant");
    expect_flags_bad("interval,constant");
    expect_flags_bad("dynamic");
    check(nft_set_flags_has("interval,timeout", "timeout"), "flags has timeout");
    check(nft_set_flags_has("interval", "interval"), "flags has interval");
    check(!nft_set_flags_has("interval", "timeout"), "flags lacks timeout");
    check(!nft_set_flags_has("", "interval"), "flags empty lacks interval");

    /* ---- timeouts ---- */
    check(nft_set_timeout_is_valid(1), "timeout min");
    check(nft_set_timeout_is_valid(NFT_SET_MAX_TIMEOUT), "timeout max");
    check(!nft_set_timeout_is_valid(0), "timeout zero");
    check(!nft_set_timeout_is_valid(-5), "timeout negative");
    check(!nft_set_timeout_is_valid(NFT_SET_MAX_TIMEOUT + 1), "timeout over max");

    /* ---- IPv4 elements ---- */
    expect_elem("ipv4_addr", 0, "10.0.0.1", "10.0.0.1");
    expect_elem("ipv4_addr", 0, " 10.0.0.1 ", "10.0.0.1");
    expect_elem("ipv4_addr", 1, "10.0.0.77/24", "10.0.0.0/24");
    expect_elem("ipv4_addr", 1, "0.0.0.0/0", "0.0.0.0/0");
    expect_elem("ipv4_addr", 1, "10.0.0.9/32", "10.0.0.9/32");
    expect_elem("ipv4_addr", 1, "10.0.0.2-10.0.0.10", "10.0.0.2-10.0.0.10");
    expect_elem("ipv4_addr", 1, "10.0.0.5-10.0.0.5", "10.0.0.5-10.0.0.5");
    expect_elem_bad("ipv4_addr", 0, "10.0.0.0/24");
    expect_elem_bad("ipv4_addr", 0, "10.0.0.1-10.0.0.5");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/33");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/-1");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/24/24");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.10-10.0.0.2");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/24-10.0.0.5");
    expect_elem_bad("ipv4_addr", 0, "256.0.0.1");
    expect_elem_bad("ipv4_addr", 0, "10.0.0");
    expect_elem_bad("ipv4_addr", 0, "10.0.0.1; flush ruleset");
    expect_elem_bad("ipv4_addr", 0, "10.0.0.1\nflush ruleset");
    expect_elem_bad("ipv4_addr", 0, "10.0.0.1 timeout 5m");
    expect_elem_bad("ipv4_addr", 0, "");
    expect_elem_bad("ipv4_addr", 0, NULL);
    expect_elem_bad("bogus", 0, "10.0.0.1");
    /* malformed CIDR / boundary corpus */
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/");
    expect_elem_bad("ipv4_addr", 1, "/24");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/ 24");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/+24");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1/24; drop");
    expect_elem_bad("ipv4_addr", 1, "010.0.0.1");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1.5");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1-");
    expect_elem_bad("ipv4_addr", 1, "-10.0.0.1");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1--10.0.0.2");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1\x01");
    expect_elem_bad("ipv4_addr", 1, "10.0.0.1\x7f");

    /* ---- IPv6 elements ---- */
    expect_elem("ipv6_addr", 0, "2001:DB8::1", "2001:db8::1");
    expect_elem("ipv6_addr", 0, "::1", "::1");
    expect_elem("ipv6_addr", 1, "2001:db8:0:0:1234::/64", "2001:db8::/64");
    expect_elem("ipv6_addr", 1, "::/0", "::/0");
    expect_elem("ipv6_addr", 1, "2001:db8::1-2001:db8::ff", "2001:db8::1-2001:db8::ff");
    expect_elem_bad("ipv6_addr", 0, "2001:db8::/64");
    expect_elem_bad("ipv6_addr", 0, "2001:db8::1-2001:db8::ff");
    expect_elem_bad("ipv6_addr", 1, "2001:db8::/129");
    expect_elem_bad("ipv6_addr", 1, "2001:db8::ff-2001:db8::1");
    expect_elem_bad("ipv6_addr", 0, "2001:db8:::1");
    expect_elem_bad("ipv6_addr", 0, "2001:db8::1; drop");
    expect_elem_bad("ipv6_addr", 0, "not-an-address");
    expect_elem_bad("ipv6_addr", 1, "2001:db8::1/");
    expect_elem_bad("ipv6_addr", 1, "/64");
    expect_elem_bad("ipv6_addr", 1, "2001:db8::1/ 64");
    expect_elem_bad("ipv6_addr", 1, "2001:db8::1/-1");
    expect_elem_bad("ipv6_addr", 0, "[2001:db8::1]");
    expect_elem_bad("ipv6_addr", 0, "fe80::1%eth0");
    expect_elem_bad("ipv6_addr", 1, "2001:db8::1-");
    expect_elem_bad("ipv6_addr", 1, "-2001:db8::1");

    /* ---- inet_service elements ---- */
    expect_elem("inet_service", 0, "22", "22");
    expect_elem("inet_service", 0, " 00443 ", "443");
    expect_elem("inet_service", 0, "0", "0");
    expect_elem("inet_service", 0, "65535", "65535");
    expect_elem("inet_service", 1, "1000-2000", "1000-2000");
    expect_elem_bad("inet_service", 0, "1000-2000");
    expect_elem_bad("inet_service", 0, "65536");
    expect_elem_bad("inet_service", 0, "http");
    expect_elem_bad("inet_service", 0, "-1");
    expect_elem_bad("inet_service", 0, "80,443");
    expect_elem_bad("inet_service", 1, "2000-1000");
    expect_elem_bad("inet_service", 1, "1-2-3");
    expect_elem_bad("inet_service", 0, "");
    expect_elem_bad("inet_service", 1, "-80");
    expect_elem_bad("inet_service", 1, "80-");
    expect_elem_bad("inet_service", 1, "+80");
    expect_elem_bad("inet_service", 0, "443/tcp");
    expect_elem_bad("inet_service", 1, "65535-65536");
    {
        char longnum[160];
        memset(longnum, '9', sizeof(longnum) - 1);
        longnum[sizeof(longnum) - 1] = '\0';
        expect_elem_bad("inet_service", 0, longnum);
    }

    /* ---- inet_proto elements ---- */
    expect_elem("inet_proto", 0, "tcp", "tcp");
    expect_elem("inet_proto", 0, "TCP", "tcp");
    expect_elem("inet_proto", 0, "udp", "udp");
    expect_elem("inet_proto", 0, "icmpv6", "icmpv6");
    expect_elem("inet_proto", 0, "6", "6");
    expect_elem("inet_proto", 0, "255", "255");
    expect_elem_bad("inet_proto", 0, "256");
    expect_elem_bad("inet_proto", 0, "bogus");
    expect_elem_bad("inet_proto", 0, "tcp; drop");
    expect_elem_bad("inet_proto", 0, "");
    expect_elem_bad("inet_proto", 0, "-1");
    expect_elem_bad("inet_proto", 0, "+1");
    expect_elem_bad("inet_proto", 0, "tcp/udp");
    expect_elem_bad("inet_proto", 0, "tcp4");

    /* ---- ether_addr elements ---- */
    expect_elem("ether_addr", 0, "00:11:22:33:44:AA", "00:11:22:33:44:aa");
    expect_elem_bad("ether_addr", 0, "00:11:22:33:44");
    expect_elem_bad("ether_addr", 0, "00:11:22:33:44:55:66");
    expect_elem_bad("ether_addr", 0, "00-11-22-33-44-55");
    expect_elem_bad("ether_addr", 0, "gg:11:22:33:44:55");
    expect_elem_bad("ether_addr", 0, "00:11:22:33:44:55; drop");
    expect_elem_bad("ether_addr", 0, "00:11:22:33:44:5");
    expect_elem_bad("ether_addr", 0, "00:11:22:33:44:55/24");
    expect_elem_bad("ether_addr", 0, "00:11:22:33:44:5g");

    /* ---- definitions ---- */
    expect_def("{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.1/24\"},{\"value\":\"10.0.1.1\"}]}",
               0, "interval", 0,
               "[{\"value\":\"10.0.0.0/24\",\"timeout\":null},{\"value\":\"10.0.1.1\",\"timeout\":null}]");
    expect_def("{\"name\":\"temp\",\"type\":\"ipv4_addr\",\"flags\":\"timeout\","
               "\"timeout\":3600,\"elements\":[{\"value\":\"10.0.0.2\",\"timeout\":300},"
               "{\"value\":\"10.0.0.1\"}]}",
               0, "timeout", 3600,
               "[{\"value\":\"10.0.0.1\",\"timeout\":null},{\"value\":\"10.0.0.2\",\"timeout\":300}]");
    expect_def("{\"name\":\"empty\",\"type\":\"ipv6_addr\"}", 0, "", 0, "[]");
    expect_def("{\"name\":\"empty2\",\"type\":\"ipv6_addr\",\"elements\":[]}", 0, "", 0, "[]");

    /* adjacent intervals are valid, overlapping intervals are rejected */
    expect_def("{\"name\":\"adj4\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.1-10.0.0.5\"},"
               "{\"value\":\"10.0.0.6-10.0.0.10\"}]}", 0, "interval", 0,
               "[{\"value\":\"10.0.0.1-10.0.0.5\",\"timeout\":null},"
               "{\"value\":\"10.0.0.6-10.0.0.10\",\"timeout\":null}]");
    expect_def("{\"name\":\"adjcidr\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.0/25\"},"
               "{\"value\":\"10.0.0.128/25\"}]}", 0, "interval", 0, NULL);
    expect_def("{\"name\":\"all4\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"0.0.0.0/0\"}]}", 0, "interval", 0, NULL);
    expect_def("{\"name\":\"adjport\",\"type\":\"inet_service\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"1000-2000\"},"
               "{\"value\":\"2001-3000\"}]}", 0, "interval", 0, NULL);
    expect_def("{\"name\":\"adj6\",\"type\":\"ipv6_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"2001:db8::/64\"},"
               "{\"value\":\"2001:db8:0:1::/64\"}]}", 0, "interval", 0, NULL);
    expect_def("{\"name\":\"disjoint_timeouts\",\"type\":\"ipv4_addr\","
               "\"flags\":[\"interval\",\"timeout\"],\"timeout\":60,"
               "\"elements\":[{\"value\":\"10.0.0.1/24\",\"timeout\":300},"
               "{\"value\":\"10.0.1.1\",\"timeout\":null}]}", 0, "interval,timeout", 60, NULL);
    expect_def("{\"name\":\"over4\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.1-10.0.0.5\"},"
               "{\"value\":\"10.0.0.5-10.0.0.10\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"over4b\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.0/24\"},"
               "{\"value\":\"10.0.0.1\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"over4c\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.0/24\"},"
               "{\"value\":\"10.0.0.128/25\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"over4all\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"0.0.0.0/0\"},"
               "{\"value\":\"10.0.0.1\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"overport\",\"type\":\"inet_service\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"1000-2000\"},"
               "{\"value\":\"2000-3000\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"overportb\",\"type\":\"inet_service\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"80\"},"
               "{\"value\":\"1-100\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"over6\",\"type\":\"ipv6_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"2001:db8::/32\"},"
               "{\"value\":\"2001:db8:1::1\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"over6b\",\"type\":\"ipv6_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"2001:db8::1-2001:db8::10\"},"
               "{\"value\":\"2001:db8::10-2001:db8::20\"}]}", -1, NULL, 0, NULL);
    /* semantically duplicate values are rejected after normalization */
    expect_def("{\"name\":\"dup4\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
               "\"elements\":[{\"value\":\"10.0.0.77/24\"},"
               "{\"value\":\"10.0.0.0/24\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"dup6\",\"type\":\"ipv6_addr\","
               "\"elements\":[{\"value\":\"2001:0db8::1\"},"
               "{\"value\":\"2001:db8::1\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"dupport\",\"type\":\"inet_service\","
               "\"elements\":[{\"value\":\"00443\"},{\"value\":\"443\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"dupproto\",\"type\":\"inet_proto\","
               "\"elements\":[{\"value\":\"TCP\"},{\"value\":\"tcp\"}]}", -1, NULL, 0, NULL);
    expect_def("{\"name\":\"dupmac\",\"type\":\"ether_addr\","
               "\"elements\":[{\"value\":\"00:11:22:33:44:AA\"},"
               "{\"value\":\"00:11:22:33:44:aa\"}]}", -1, NULL, 0, NULL);

    /* invalid definitions */
    const char *bad_defs[] = {
        "[]",
        "{}",
        "{\"name\":\"set\",\"type\":\"ipv4_addr\"}",
        "{\"name\":\"bad name\",\"type\":\"ipv4_addr\"}",
        "{\"name\":\"ok\",\"type\":\"bogus\"}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":\"constant\"}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":[1]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":{}}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"timeout\":0}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"timeout\":99999999}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"timeout\":\"1h\"}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"timeout\":1.5}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"elements\":{}}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"elements\":[1]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"elements\":[{}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"elements\":[{\"value\":\"10.0.0.1/24\"}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
            "\"elements\":[{\"value\":\"10.0.0.0/24\"},{\"value\":\"10.0.0.0/24\"}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":[\"interval\"],"
            "\"elements\":[{\"value\":\"10.0.0.1/24\"},{\"value\":\"10.0.0.0/24\"}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\","
            "\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":60}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":[\"timeout\"],"
            "\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":0}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\",\"flags\":[\"timeout\"],"
            "\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":\"60\"}]}",
        "{\"name\":\"ok\",\"type\":\"ipv4_addr\","
            "\"elements\":[{\"value\":\"10.0.0.1; flush ruleset\"}]}",
        NULL
    };
    for (int i = 0; bad_defs[i]; i++) expect_def(bad_defs[i], -1, NULL, 0, NULL);

    /* maximum element count is enforced before allocation/iteration */
    {
        json_value_t *def = json_object();
        json_object_set(def, "name", json_string("huge"));
        json_object_set(def, "type", json_string("ipv4_addr"));
        json_value_t *arr = json_array();
        for (size_t i = 0; i <= (size_t)NFT_SET_MAX_ELEMENTS; i++) {
            if (json_array_push(arr, json_object()) != 0) break;
        }
        json_object_set(def, "elements", arr);
        char err[128] = "";
        checks++;
        if (nft_set_validate_definition(def, NULL, NULL, 0, NULL, err, sizeof(err)) == 0) {
            printf("FAIL: over-limit element count accepted\n");
            failures++;
        }
        /* Element diff helpers enforce the same cap. */
        nft_elem_diff_t ed;
        checks++;
        if (nft_set_diff_elements(arr, arr, &ed) == 0) {
            printf("FAIL: over-limit element diff accepted\n");
            failures++;
        }
        json_free(def);
    }

    /* ---- element diff ---- */
    expect_diff("[]", "[]", 0, 0, 0);
    expect_diff(NULL, NULL, 0, 0, 0);
    expect_diff("[{\"value\":\"10.0.0.1\"}]", "[{\"value\":\"10.0.0.1\"}]", 0, 0, 0);
    expect_diff("[{\"value\":\"10.0.0.1\"}]",
                "[{\"value\":\"10.0.0.1\"},{\"value\":\"10.0.0.2\"}]", 1, 0, 0);
    expect_diff("[{\"value\":\"10.0.0.1\"},{\"value\":\"10.0.0.2\"}]",
                "[{\"value\":\"10.0.0.2\"}]", 0, 1, 0);
    expect_diff("[{\"value\":\"10.0.0.1\",\"timeout\":60}]",
                "[{\"value\":\"10.0.0.1\",\"timeout\":300}]", 0, 0, 1);
    expect_diff("[{\"value\":\"10.0.0.1\"}]",
                "[{\"value\":\"10.0.0.1\",\"timeout\":60}]", 0, 0, 1);
    expect_diff("[{\"value\":\"10.0.0.1\",\"timeout\":60}]",
                "[{\"value\":\"10.0.0.1\"}]", 0, 0, 1);
    expect_diff("[{\"value\":\"10.0.0.1\"},{\"value\":\"10.0.0.2\"}]",
                "[{\"value\":\"10.0.0.2\"},{\"value\":\"10.0.0.3\"}]", 1, 1, 0);
    expect_diff("[{\"value\":\"10.0.0.1\"},{\"value\":\"10.0.0.1\"}]",
                "[{\"value\":\"10.0.0.1\"}]", 0, 0, 0);

    /* ---- incremental element reconciliation script ---- */
    expect_diff_script("[]", "[]", "", 0, 0, 0);
    expect_diff_script(NULL, NULL, "", 0, 0, 0);
    expect_diff_script("[{\"value\":\"10.0.0.1\"}]",
                       "[{\"value\":\"10.0.0.1\"}]", "", 0, 0, 0);
    expect_diff_script("[{\"value\":\"10.0.0.1\"}]",
                       "[{\"value\":\"10.0.0.1\"},{\"value\":\"10.0.0.2\"}]",
                       "add element inet filter blocked4 { 10.0.0.2 }\n",
                       1, 0, 0);
    expect_diff_script("[{\"value\":\"10.0.0.1\"}]",
                       "[{\"value\":\"10.0.0.2\"}]",
                       "delete element inet filter blocked4 { 10.0.0.1 }\n"
                       "add element inet filter blocked4 { 10.0.0.2 }\n",
                       1, 1, 0);
    expect_diff_script("[{\"value\":\"10.0.0.1\"}]",
                       "[{\"value\":\"10.0.0.1\",\"timeout\":300}]",
                       "delete element inet filter blocked4 { 10.0.0.1 }\n"
                       "add element inet filter blocked4 { 10.0.0.1 timeout 300s }\n",
                       0, 0, 1);
    expect_diff_script("[{\"value\":\"10.0.0.1\",\"timeout\":60}]",
                       "[{\"value\":\"10.0.0.1\"}]",
                       "delete element inet filter blocked4 { 10.0.0.1 }\n"
                       "add element inet filter blocked4 { 10.0.0.1 }\n",
                       0, 0, 1);
    expect_diff_script("[{\"value\":\"10.0.0.2\"},{\"value\":\"10.0.0.1\"}]",
                       "[{\"value\":\"10.0.0.3\"},{\"value\":\"10.0.0.1\",\"timeout\":90}]",
                       "delete element inet filter blocked4 { 10.0.0.1 }\n"
                       "add element inet filter blocked4 { 10.0.0.1 timeout 90s }\n"
                       "delete element inet filter blocked4 { 10.0.0.2 }\n"
                       "add element inet filter blocked4 { 10.0.0.3 }\n",
                       1, 1, 1);
    {
        char *script = NULL;
        char *perr = NULL;
        const char *ok_json = "[{\"value\":\"10.0.0.1\"}]";
        json_value_t *n = json_parse(ok_json, strlen(ok_json), &perr);
        free(perr);
        perr = NULL;
        checks++;
        if (nft_set_diff_script("inet", "filter", "blocked4", NULL, n, &script, NULL) != 0)
            failures++;
        free(script);
        script = NULL;
        checks++;
        if (nft_set_diff_script("evil", "filter", "blocked4", NULL, n, &script, NULL) == 0)
            failures++;
        checks++;
        if (nft_set_diff_script("inet", "bad table", "blocked4", NULL, n, &script, NULL) == 0)
            failures++;
        checks++;
        if (nft_set_diff_script("inet", "filter", "set", NULL, n, &script, NULL) == 0)
            failures++;
        const char *bad_json = "[{\"value\":\"10.0.0.1; drop\"}]";
        json_value_t *bad = json_parse(bad_json, strlen(bad_json), &perr);
        free(perr);
        checks++;
        if (nft_set_diff_script("inet", "filter", "blocked4", NULL, bad, &script, NULL) == 0)
            failures++;
        json_free(n);
        json_free(bad);
    }

    /* ---- export document set diff (dry-run preview) ---- */
    expect_doc_diffs(NULL, NULL, "[]");
    expect_doc_diffs("{\"version\":1,\"tables\":[]}",
                     "{\"version\":1,\"tables\":[]}", "[]");
    {
        const char *d1 = "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                         "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\","
                         "\"flags\":\"\",\"timeout\":null,\"elements\":["
                         "{\"value\":\"10.0.0.1\",\"timeout\":null}]}]}]}";
        const char *d2 = "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                         "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\","
                         "\"flags\":\"\",\"timeout\":null,\"elements\":["
                         "{\"value\":\"10.0.0.1\",\"timeout\":null},"
                         "{\"value\":\"10.0.0.2\",\"timeout\":null}]}]}]}";
        const char *d3 = "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                         "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\","
                         "\"flags\":\"timeout\",\"timeout\":null,\"elements\":["
                         "{\"value\":\"10.0.0.1\",\"timeout\":300},"
                         "{\"value\":\"10.0.0.2\",\"timeout\":null}]},"
                         "{\"name\":\"allow4\",\"type\":\"ipv4_addr\","
                         "\"flags\":\"\",\"timeout\":null,\"elements\":["
                         "{\"value\":\"192.0.2.10\",\"timeout\":null},"
                         "{\"value\":\"192.0.2.2\",\"timeout\":null}]}]}]}";
        /* unchanged set is omitted */
        expect_doc_diffs(d1, d1, "[]");
        expect_doc_diffs(d1, d2,
            "[{\"family\":\"inet\",\"table\":\"filter\",\"set\":\"blocked4\","
            "\"change\":\"updated\",\"definition_changed\":false,"
            "\"added\":1,\"removed\":0,\"changed\":0,"
            "\"script\":\"add element inet filter blocked4 { 10.0.0.2 }\\n\"}]");
        expect_doc_diffs(d2, d3,
            "[{\"family\":\"inet\",\"table\":\"filter\",\"set\":\"blocked4\","
            "\"change\":\"updated\",\"definition_changed\":true,"
            "\"added\":0,\"removed\":0,\"changed\":1,"
            "\"script\":\"delete element inet filter blocked4 { 10.0.0.1 }\\n"
            "add element inet filter blocked4 { 10.0.0.1 timeout 300s }\\n\"},"
            "{\"family\":\"inet\",\"table\":\"filter\",\"set\":\"allow4\","
            "\"change\":\"added\",\"definition_changed\":true,"
            "\"added\":2,\"removed\":0,\"changed\":0,"
            "\"script\":\"add element inet filter allow4 { 192.0.2.10 }\\n"
            "add element inet filter allow4 { 192.0.2.2 }\\n\"}]");
        expect_doc_diffs(d3, d1,
            "[{\"family\":\"inet\",\"table\":\"filter\",\"set\":\"blocked4\","
            "\"change\":\"updated\",\"definition_changed\":true,"
            "\"added\":0,\"removed\":1,\"changed\":1,"
            "\"script\":\"delete element inet filter blocked4 { 10.0.0.1 }\\n"
            "add element inet filter blocked4 { 10.0.0.1 }\\n"
            "delete element inet filter blocked4 { 10.0.0.2 }\\n\"},"
            "{\"family\":\"inet\",\"table\":\"filter\",\"set\":\"allow4\","
            "\"change\":\"removed\",\"definition_changed\":true,"
            "\"added\":0,\"removed\":2,\"changed\":0,"
            "\"script\":\"delete element inet filter allow4 { 192.0.2.10 }\\n"
            "delete element inet filter allow4 { 192.0.2.2 }\\n\"}]");
    }
    /* definition-only change (type change with no elements) */
    expect_doc_diffs(
        "{\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"sets\":["
        "{\"name\":\"ports\",\"type\":\"inet_service\",\"flags\":\"\",\"timeout\":null,"
        "\"elements\":[]}]}]}",
        "{\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"sets\":["
        "{\"name\":\"ports\",\"type\":\"inet_proto\",\"flags\":\"\",\"timeout\":null,"
        "\"elements\":[]}]}]}",
        "[{\"family\":\"inet\",\"table\":\"filter\",\"set\":\"ports\","
        "\"change\":\"updated\",\"definition_changed\":true,"
        "\"added\":0,\"removed\":0,\"changed\":0,\"script\":\"\"}]");
    /* table present only in old/new */
    expect_doc_diffs(
        "{\"tables\":[{\"family\":\"inet\",\"name\":\"old\",\"sets\":["
        "{\"name\":\"s1\",\"type\":\"ipv4_addr\",\"flags\":\"\",\"timeout\":null,"
        "\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":null}]}]}]}",
        "{\"tables\":[{\"family\":\"inet\",\"name\":\"new\",\"sets\":["
        "{\"name\":\"s2\",\"type\":\"ipv4_addr\",\"flags\":\"\",\"timeout\":null,"
        "\"elements\":[{\"value\":\"10.0.0.9\",\"timeout\":null}]}]}]}",
        "[{\"family\":\"inet\",\"table\":\"old\",\"set\":\"s1\","
        "\"change\":\"removed\",\"definition_changed\":true,"
        "\"added\":0,\"removed\":1,\"changed\":0,"
        "\"script\":\"delete element inet old s1 { 10.0.0.1 }\\n\"},"
        "{\"family\":\"inet\",\"table\":\"new\",\"set\":\"s2\","
        "\"change\":\"added\",\"definition_changed\":true,"
        "\"added\":1,\"removed\":0,\"changed\":0,"
        "\"script\":\"add element inet new s2 { 10.0.0.9 }\\n\"}]");
    /* malformed input */
    expect_doc_diff_invalid("{\"tables\":{}}", NULL);
    expect_doc_diff_invalid("[]", NULL);
    expect_doc_diff_invalid(NULL, "{\"tables\":[{\"family\":\"evil\",\"name\":\"x\"}]}");
    expect_doc_diff_invalid(
        "{\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"sets\":["
        "{\"name\":\"set\",\"type\":\"ipv4_addr\",\"elements\":[]}]}]}", NULL);
    expect_doc_diff_invalid(
        "{\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"sets\":{}}]}", NULL);

    /* ---- definition merge for partial PUT updates ---- */
    {
        char *err = NULL;
        const char *existing_s =
            "{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
            "\"timeout\":60,\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":5}]}";
        json_value_t *existing = json_parse(existing_s, strlen(existing_s), &err);
        check(existing != NULL, "merge parse existing");
        free(err); err = NULL;
        const char *patch_s = "{\"timeout\":120,\"bogus\":true}";
        json_value_t *patch = json_parse(patch_s, strlen(patch_s), &err);
        check(patch != NULL, "merge parse patch");
        free(err); err = NULL;
        json_value_t *merged = nft_set_definition_merge(existing, patch);
        char *out = merged ? json_stringify(merged, 0) : NULL;
        check(out && strcmp(out,
            "{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
            "\"timeout\":120,\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":5}]}") == 0,
            "merge keeps omitted fields and ignores unknown keys");
        /* merged must be independent of existing */
        json_object_set(merged, "name", json_string("changed"));
        char *orig_out = json_stringify(existing, 0);
        check(orig_out && strcmp(orig_out, existing_s) == 0, "merge deep-copies existing");
        free(orig_out);
        free(out);
        json_free(merged);
        json_free(patch);

        /* explicit null clears flags/timeout/elements and still validates */
        const char *clear_s = "{\"flags\":null,\"timeout\":null,\"elements\":null}";
        patch = json_parse(clear_s, strlen(clear_s), &err);
        merged = nft_set_definition_merge(existing, patch);
        char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "x";
        int timeout = -1;
        json_value_t *elems = NULL;
        char verr[128] = "";
        check(merged && nft_set_validate_definition(merged, &elems, flags, sizeof(flags),
                                                     &timeout, verr, sizeof(verr)) == 0,
              "merge null clear validates");
        check(strcmp(flags, "") == 0 && timeout == 0 &&
              elems && elems->data.array.count == 0, "merge null clears fields");
        json_free(elems);
        json_free(merged);
        json_free(patch);
        free(err); err = NULL;

        /* patch replaces elements wholesale and can rename/retag */
        const char *p2_s = "{\"name\":\"blocked4b\",\"elements\":[{\"value\":\"10.0.0.2\"}]}";
        patch = json_parse(p2_s, strlen(p2_s), &err);
        merged = nft_set_definition_merge(existing, patch);
        elems = NULL;
        flags[0] = 'x';
        timeout = -1;
        check(merged && nft_set_validate_definition(merged, &elems, flags, sizeof(flags),
                                                     &timeout, verr, sizeof(verr)) == 0,
              "merge element replacement validates");
        out = elems ? json_stringify(elems, 0) : NULL;
        check(strcmp(json_get_string(merged, "name", ""), "blocked4b") == 0 &&
              strcmp(flags, "interval") == 0 && timeout == 60 &&
              out && strcmp(out, "[{\"value\":\"10.0.0.2\",\"timeout\":null}]") == 0,
              "merge replaces elements, keeps type/flags/timeout");
        free(out);
        json_free(elems);
        json_free(merged);
        json_free(patch);
        free(err); err = NULL;

        /* invalid inputs */
        const char *bad_s = "[]";
        patch = json_parse(bad_s, strlen(bad_s), &err);
        check(nft_set_definition_merge(existing, patch) == NULL, "merge rejects non-object patch");
        check(nft_set_definition_merge(NULL, patch) == NULL, "merge rejects NULL existing");
        json_free(patch);
        merged = nft_set_definition_merge(existing, NULL);
        out = merged ? json_stringify(merged, 0) : NULL;
        check(out && strcmp(out, existing_s) == 0, "merge NULL patch clones existing");
        free(out);
        json_free(merged);
        free(err);
        json_free(existing);
    }

    /* ---- AST @set references ---- */
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"op\":\"in\","
                "\"right\":{\"@set\":\"blocked4\"}},{\"type\":\"accept\"}]}",
                AST_OK, "ip saddr @blocked4 accept");
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"op\":\"!=\","
                "\"right\":{\"@set\":\"blocked4\"}}]}",
                AST_OK, "ip saddr != @blocked4");
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"==\","
                "\"right\":{\"@set\":\"allowed_ports\"}}]}",
                AST_OK, "tcp dport @allowed_ports");
    /* Existing anonymous set syntax is unchanged. */
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"in\","
                "\"right\":{\"set\":[\"22\",\"80\"]}}]}",
                AST_OK, "tcp dport { 22, 80 }");
    /* Invalid references are rejected as malformed AST, never rendered. */
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"right\":"
                "{\"@set\":\"x; flush ruleset\"}}]}", AST_ERR_INVALID, NULL);
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"right\":"
                "{\"@set\":\"table\"}}]}", AST_ERR_INVALID, NULL);
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"right\":"
                "{\"@set\":\"\"}}]}", AST_ERR_INVALID, NULL);
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"right\":"
                "{\"@set\":42}}]}", AST_ERR_INVALID, NULL);
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"right\":"
                "{\"@set\":null}}]}", AST_ERR_INVALID, NULL);

    /* System-owned set name reservation (ROADMAP-2.0 Milestone 2). */
    check(nft_set_name_is_system("dpi_quarantine4"), "dpi_quarantine4 is system");
    check(nft_set_name_is_system("dpi_quarantine6"), "dpi_quarantine6 is system");
    check(!nft_set_name_is_system("dpi_quarantine5"), "dpi_quarantine5 is not system");
    check(!nft_set_name_is_system("quarantine4"), "quarantine4 is not system");
    check(!nft_set_name_is_system("dpi_quarantine4x"), "suffix variant is not system");
    check(!nft_set_name_is_system("DPI_QUARANTINE4"), "case-sensitive");
    check(!nft_set_name_is_system(""), "empty is not system");
    check(!nft_set_name_is_system(NULL), "NULL is not system");
    /* Reserved names stay valid nft identifiers (the system flow creates
       them; only tenant mutations are refused). */
    check(nft_set_name_is_valid("dpi_quarantine4"), "reserved name is a valid nft id");

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
