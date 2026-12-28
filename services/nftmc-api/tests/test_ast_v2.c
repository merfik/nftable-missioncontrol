/* SPDX-License-Identifier: MIT */
/* Unit tests for AST v2 DPI statement validation (ROADMAP-2.0 Milestone 1).
 * Pure validation logic: no DB, no root, no nft binary. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "dpi.h"

static int failures = 0;
static int checks = 0;

static json_value_t *parse(const char *s) {
    char *err = NULL;
    json_value_t *j = json_parse(s, strlen(s), &err);
    free(err);
    return j;
}

static void expect_stmt_ok(const char *input) {
    checks++;
    json_value_t *j = parse(input);
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        return;
    }
    char err[256];
    int rc = nftmc_dpi_validate_stmt(j, err, sizeof(err));
    if (rc != AST_OK) {
        printf("FAIL: expected OK for %s\n  %s\n", input, err);
        failures++;
    }
    json_free(j);
}

static void expect_stmt_fail(const char *input) {
    checks++;
    json_value_t *j = parse(input);
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        return;
    }
    char err[256] = "";
    int rc = nftmc_dpi_validate_stmt(j, err, sizeof(err));
    if (rc == AST_OK) {
        printf("FAIL: expected rejection for %s\n", input);
        failures++;
    }
    json_free(j);
}

static void expect_is_v2(const char *input, int expected) {
    checks++;
    json_value_t *j = parse(input);
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        return;
    }
    int got = nftmc_ast_stmt_is_v2(j);
    if (got != expected) {
        printf("FAIL: is_v2(%s) = %d, expected %d\n", input, got, expected);
        failures++;
    }
    json_free(j);
}

static void expect_rule_has_v2(const char *input, int expected) {
    checks++;
    json_value_t *j = parse(input);
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        return;
    }
    int got = nftmc_ast_rule_has_v2(j);
    if (got != expected) {
        printf("FAIL: rule_has_v2(%s) = %d, expected %d\n", input, got, expected);
        failures++;
    }
    json_free(j);
}

static void expect_rule_validate(const char *input, int expected_ok) {
    checks++;
    json_value_t *j = parse(input);
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        return;
    }
    char err[256];
    int rc = nftmc_dpi_validate_rule(j, err, sizeof(err));
    if (expected_ok ? rc != AST_OK : rc == AST_OK) {
        printf("FAIL: rule validation %s for %s%s%s\n",
               expected_ok ? "should pass" : "should fail", input,
               rc == AST_OK ? "" : ": ", err);
        failures++;
    }
    json_free(j);
}

static void expect_v1_renderer_rejects(const char *rule_json) {
    checks++;
    char out[512];
    int rc = ast_render_rule_json(rule_json, out, sizeof(out));
    if (rc == AST_OK) {
        printf("FAIL: v1 renderer accepted v2 statement, rendered: %s\n", out);
        failures++;
    }
}

int main(void) {
    /* ---------- statement type detection ---------- */
    expect_is_v2("{\"type\":\"dpi\"}", 1);
    expect_is_v2("{\"type\":\"tls_inspect\"}", 1);
    expect_is_v2("{\"type\":\"l7_match\"}", 1);
    expect_is_v2("{\"type\":\"quarantine\"}", 1);
    expect_is_v2("{\"type\":\"match\"}", 0);
    expect_is_v2("{\"type\":\"queue\"}", 0);
    expect_is_v2("{\"type\":\"accept\"}", 0);
    expect_is_v2("{\"type\":\"dpii\"}", 0);
    expect_is_v2("\"string\"", 0);
    expect_is_v2("42", 0);
    expect_is_v2("null", 0);

    /* ---------- rule detection ---------- */
    expect_rule_has_v2("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":80},"
                       "{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":0}]}", 1);
    expect_rule_has_v2("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":80}]}", 0);
    expect_rule_has_v2("{\"statements\":[]}", 0);
    expect_rule_has_v2("{\"match\":\"tcp dport 80\",\"action\":\"accept\"}", 0);
    expect_rule_has_v2("{\"statements\":\"nope\"}", 0);
    expect_rule_has_v2("null", 0);

    /* ---------- dpi: queue ---------- */
    expect_stmt_ok("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":0}");
    expect_stmt_ok("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":65535}");
    expect_stmt_ok("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":3}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"queue\"}");                    /* missing num */
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":65536}"); /* out of range */
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":-1}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":1.5}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":\"3\"}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":3,\"port\":80}"); /* strict keys */
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"steal\",\"queue_num\":0}");
    expect_stmt_fail("{\"type\":\"dpi\",\"queue_num\":0}");                       /* missing mode */

    /* ---------- dpi: tproxy ---------- */
    expect_stmt_ok("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444}");
    expect_stmt_ok("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":1}");
    expect_stmt_ok("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":65535,"
                   "\"bypass4\":true,\"bypass6\":false}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"tproxy\"}");                    /* missing port */
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":0}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":65536}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":\"80\"}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":80,\"bypass4\":\"yes\"}");
    expect_stmt_fail("{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":80,\"queue_num\":0}");

    /* ---------- tls_inspect ---------- */
    expect_stmt_ok("{\"type\":\"tls_inspect\",\"mode\":\"bypass\"}");
    expect_stmt_ok("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"*.example.com\"}");
    expect_stmt_ok("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"example.com\"}");
    expect_stmt_ok("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"*\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\"}");             /* neither */
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\","
                     "\"sni\":\"a.com\",\"sni_regex\":\"^a\"}");                    /* both */
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"bypass\",\"sni\":\"a.com\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"exa*mple.com\"}"); /* * mid-label */
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"a..b\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"-bad.com\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"a b.com\"}");
    expect_stmt_ok("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni_regex\":\"^mail\\\\.\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni_regex\":\"((\"}"); /* bad regex */
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni_regex\":\"\"}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni_regex\":42}");
    expect_stmt_fail("{\"type\":\"tls_inspect\",\"mode\":\"snoop\",\"sni\":\"a.com\"}");

    /* ---------- l7_match ---------- */
    expect_stmt_ok("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                   "\"op\":\"==\",\"value\":\"evil.example\"}");
    expect_stmt_ok("{\"type\":\"l7_match\",\"protocol\":\"dns\",\"field\":\"qname\","
                   "\"op\":\"!=\",\"value\":\"c2.example\"}");
    expect_stmt_ok("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                   "\"op\":\"=~\",\"value_regex\":\"^bad\\\\.\"}");
    expect_stmt_ok("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"path\","
                   "\"op\":\"!~\",\"value_regex\":\"^/admin\"}");
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"==\"}");                                             /* missing value */
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"==\",\"value\":\"\",\"x\":1}");                      /* unknown key */
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"HTTp\",\"field\":\"host\","
                     "\"op\":\"==\",\"value\":\"a\"}");
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"1http\",\"field\":\"host\","
                     "\"op\":\"==\",\"value\":\"a\"}");
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"ho st\","
                     "\"op\":\"==\",\"value\":\"a\"}");
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"=>\",\"value\":\"a\"}");
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"==\",\"value\":\"a\\\"b\"}");                        /* quote in value */
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"==\",\"value\":\"a\\\\b\"}");                        /* backslash */
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"=~\",\"value\":\"a\"}");                             /* =~ needs regex */
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"==\",\"value_regex\":\"^a\"}");                      /* == needs value */
    expect_stmt_fail("{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
                     "\"op\":\"=~\",\"value_regex\":\"((\"}");                      /* bad regex */

    /* ---------- quarantine ---------- */
    expect_stmt_ok("{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
                   "\"set\":\"quarantine_hosts\"}");
    expect_stmt_ok("{\"type\":\"quarantine\",\"target\":\"flow\",\"action\":\"mark\","
                   "\"set\":\"q-flows\"}");
    expect_stmt_fail("{\"type\":\"quarantine\",\"target\":\"pod\",\"action\":\"drop\","
                     "\"set\":\"q\"}");
    expect_stmt_fail("{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"reject\","
                     "\"set\":\"q\"}");
    expect_stmt_fail("{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
                     "\"set\":\"bad name\"}");
    expect_stmt_fail("{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\"}");

    /* ---------- rule-level validation ---------- */
    expect_rule_validate("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":443},"
                         "{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"*.example.com\"}]}", 1);
    expect_rule_validate("{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":99999}]}", 0);
    expect_rule_validate("{\"statements\":[{\"type\":\"accept\"}]}", 1); /* v1-only: nothing to check */
    expect_rule_validate("{\"match\":\"tcp dport 80\",\"action\":\"accept\"}", 1);

    /* ---------- the v1 renderer must never pass v2 statements through ---------- */
    expect_v1_renderer_rejects("{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":0}]}");
    expect_v1_renderer_rejects("{\"statements\":[{\"type\":\"tls_inspect\",\"mode\":\"bypass\"}]}");
    expect_v1_renderer_rejects("{\"statements\":[{\"type\":\"l7_match\",\"protocol\":\"http\","
                               "\"field\":\"host\",\"op\":\"==\",\"value\":\"a\"}]}");
    expect_v1_renderer_rejects("{\"statements\":[{\"type\":\"quarantine\",\"target\":\"host\","
                               "\"action\":\"drop\",\"set\":\"q\"}]}");

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
