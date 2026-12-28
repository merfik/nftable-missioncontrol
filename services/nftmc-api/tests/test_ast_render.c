/* SPDX-License-Identifier: MIT */
/* Unit tests for the pure AST -> nft renderers (no DB, no root). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"

static int failures = 0;
static int checks = 0;

static void expect_statement(const char *input, const char *expected) {
    char out[512];
    char *err = NULL;
    json_value_t *j = json_parse(input, strlen(input), &err);
    checks++;
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        free(err);
        return;
    }
    size_t written = 0;
    int rc = ast_render_statement(j, out, sizeof(out), &written);
    if (rc != AST_OK) {
        printf("FAIL: expected statement %s to render, rc=%d\n", input, rc);
        failures++;
    } else if (strcmp(out, expected) != 0) {
        printf("FAIL: %s\n  expected: %s\n  got:      %s\n", input, expected, out);
        failures++;
    } else if (written != strlen(out)) {
        printf("FAIL: written length mismatch for %s\n", input);
        failures++;
    }
    json_free(j);
}

static void expect_statement_fail(const char *input) {
    char out[512];
    char *err = NULL;
    json_value_t *j = json_parse(input, strlen(input), &err);
    checks++;
    if (!j) {
        printf("FAIL: cannot parse %s\n", input);
        failures++;
        free(err);
        return;
    }
    size_t written = 0;
    int rc = ast_render_statement(j, out, sizeof(out), &written);
    if (rc == AST_OK) {
        printf("FAIL: expected %s to be rejected, but rendered: %s\n", input, out);
        failures++;
    }
    json_free(j);
}

static void expect_rule(const char *input, const char *expected) {
    char out[512];
    checks++;
    if (ast_render_rule_json(input, out, sizeof(out)) != AST_OK || strcmp(out, expected) != 0) {
        printf("FAIL: rule %s\n  expected: %s\n  got:      %s\n", input, expected, out);
        failures++;
    }
}

static void expect_rule_fail(const char *input, int expected_code) {
    char out[512];
    checks++;
    int rc = ast_render_rule_json(input, out, sizeof(out));
    if (rc == AST_OK) {
        printf("FAIL: expected %s to fail, got: %s\n", input, out);
        failures++;
    } else if (expected_code != 0 && rc != expected_code) {
        printf("FAIL: %s expected code %d got %d\n", input, expected_code, rc);
        failures++;
    }
}

static void expect_true(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

/* ---------- chain/table rendering helper ---------- */

static int rules_cb(void *ctx, char *out, size_t cap, size_t *written) {
    const char *rules = ctx;
    size_t off = *written;
    int n = snprintf(out + off, cap - off, "%s", rules);
    if (n < 0 || (size_t)n >= cap - off) return AST_ERR_OVERFLOW;
    *written = off + (size_t)n;
    return AST_OK;
}

int main(void) {
    /* ---- all 32 statement types from the plan ---- */
    expect_statement("{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"==\",\"right\":22}", "tcp dport 22");
    expect_statement("{\"type\":\"action\",\"value\":\"accept\"}", "accept");
    expect_statement("{\"type\":\"counter\",\"packets\":1,\"bytes\":60}", "counter packets 1 bytes 60");
    expect_statement("{\"type\":\"log\",\"prefix\":\"dropped\"}", "log prefix \"dropped\"");
    expect_statement("{\"type\":\"limit\",\"rate\":\"5/minute\",\"burst\":10}", "limit rate 5/minute burst 10");
    expect_statement("{\"type\":\"queue\",\"num\":2}", "queue num 2");
    expect_statement("{\"type\":\"reject\",\"with\":\"icmp\",\"reject_type\":\"admin-prohibited\"}",
                     "reject with icmp type admin-prohibited");
    expect_statement("{\"type\":\"drop\"}", "drop");
    expect_statement("{\"type\":\"accept\"}", "accept");
    expect_statement("{\"type\":\"jump\",\"target\":\"other\"}", "jump other");
    expect_statement("{\"type\":\"goto\",\"target\":\"other\"}", "goto other");
    expect_statement("{\"type\":\"return\"}", "return");
    expect_statement("{\"type\":\"dnat\",\"to\":\"10.0.0.2:80\"}", "dnat to 10.0.0.2:80");
    expect_statement("{\"type\":\"snat\",\"to\":\"10.0.0.1\"}", "snat to 10.0.0.1");
    expect_statement("{\"type\":\"masquerade\"}", "masquerade");
    expect_statement("{\"type\":\"redirect\",\"to\":\":8080\"}", "redirect to :8080");
    expect_statement("{\"type\":\"set\",\"left\":\"meta mark\",\"op\":\"=\",\"right\":1}", "set meta mark = 1");
    expect_statement("{\"type\":\"map\",\"left\":\"meta mark\",\"op\":\"==\",\"right\":1}", "map meta mark 1");
    expect_statement("{\"type\":\"meter\",\"left\":\"ip saddr\",\"op\":\"==\",\"right\":1}", "meter ip saddr 1");
    expect_statement("{\"type\":\"ct\",\"key\":\"state\",\"op\":\"==\",\"right\":\"new\"}", "ct state new");
    expect_statement("{\"type\":\"meta\",\"key\":\"mark\",\"op\":\"==\",\"right\":1}", "meta mark 1");
    expect_statement("{\"type\":\"payload\",\"left\":\"ip saddr\",\"op\":\"==\",\"right\":\"1.2.3.4\"}", "ip saddr 1.2.3.4");
    expect_statement("{\"type\":\"fib\",\"key\":\"daddr\",\"op\":\"==\",\"right\":\"1.2.3.4\"}", "fib daddr 1.2.3.4");
    expect_statement("{\"type\":\"osf\",\"key\":\"name\",\"op\":\"==\",\"right\":\"Linux\"}", "osf name Linux");
    expect_statement("{\"type\":\"socket\",\"key\":\"transparent\",\"op\":\"==\",\"right\":1}", "socket transparent 1");
    expect_statement("{\"type\":\"tproxy\",\"to\":\"1.2.3.4:80\"}", "tproxy to 1.2.3.4:80");
    expect_statement("{\"type\":\"dup\",\"to\":\"1.2.3.4\"}", "dup to 1.2.3.4");
    expect_statement("{\"type\":\"fwd\",\"to\":\"1.2.3.4\"}", "fwd to 1.2.3.4");
    expect_statement("{\"type\":\"notrack\"}", "notrack");
    expect_statement("{\"type\":\"flow\",\"key\":\"add\",\"op\":\"==\",\"right\":1}", "flow add 1");
    expect_statement("{\"type\":\"reset\"}", "reset");
    expect_statement("{\"type\":\"synproxy\"}", "synproxy");

    /* ---- DPI steering mark reservation (ROADMAP-2.0 Phase 0) ----
     * User rules may not reference marks in the reserved band (>= 0x01000000);
     * marks below it, and non-mark fields, still render. docs/FIREWALL-MARKS.md */
    expect_statement_fail("{\"type\":\"meta\",\"key\":\"mark\",\"op\":\"==\",\"right\":16777216}");       /* 0x01000000 */
    expect_statement_fail("{\"type\":\"meta\",\"key\":\"mark\",\"op\":\"==\",\"right\":\"0x02000000\"}\"); /* hex string */
    expect_statement_fail("{\"type\":\"ct\",\"key\":\"mark\",\"op\":\"==\",\"right\":33554432}");         /* 0x02000000 */
    expect_statement_fail("{\"type\":\"set\",\"left\":\"meta mark\",\"op\":\"=\",\"right\":4278190080}\"); /* 0xFF000000 */
    expect_statement("{\"type\":\"meta\",\"key\":\"mark\",\"op\":\"==\",\"right\":16777215}", "meta mark 16777215"); /* 0x00FFFFFF ok */
    expect_statement("{\"type\":\"ct\",\"key\":\"state\",\"op\":\"==\",\"right\":16777216}", "ct state 16777216");   /* non-mark field ok */

    /* ---- rules: legacy, AST, comments, sets ---- */
    expect_rule("{\"match\":\"tcp dport 22\",\"action\":\"accept\"}", "tcp dport 22 accept");
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\",\"right\":\"10.0.0.0/8\"},{\"type\":\"accept\"}],\"comment\":\"lan\"}",
                "ip saddr 10.0.0.0/8 accept comment \"lan\"");
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"in\",\"right\":{\"set\":[\"22\",\"80\",\"443\"]}}]}",
                "tcp dport { 22, 80, 443 }");
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"!=\",\"right\":22}]}",
                "tcp dport != 22");
    expect_rule("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"in\",\"right\":22}]}",
                "tcp dport { 22 }");

    /* AST comment is skipped when nft_rules.comment wins */
    {
        char out[256];
        char *err = NULL;
        json_value_t *j = json_parse("{\"statements\":[{\"type\":\"accept\"}],\"comment\":\"ast\"}",
                                    strlen("{\"statements\":[{\"type\":\"accept\"}],\"comment\":\"ast\"}"), &err);
        free(err);
        checks++;
        if (!j || ast_render_rule_opts(j, 0, out, sizeof(out), NULL) != AST_OK || strcmp(out, "accept") != 0) {
            printf("FAIL: ast comment suppression\n");
            failures++;
        }
        json_free(j);
    }

    /* ---- buffer boundary truncation ---- */
    {
        char small[8];
        size_t written = 0;
        checks++;
        int rc = ast_render_rule_json("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":22}]}",
                                      small, sizeof(small));
        if (rc != AST_ERR_OVERFLOW) {
            printf("FAIL: expected AST_ERR_OVERFLOW, got %d\n", rc);
            failures++;
        }
        checks++;
        if (ast_render_statement(NULL, small, sizeof(small), &written) == AST_OK) {
            printf("FAIL: NULL statement accepted\n");
            failures++;
        }
    }

    /* ---- expr_raw injection vectors ---- */
    expect_true(nft_expr_raw_is_safe("tcp dport 22 accept"), "raw: plain rule");
    expect_true(nft_expr_raw_is_safe("ct state established,related accept"), "raw: comma list");
    expect_true(!nft_expr_raw_is_safe("tcp dport 22 accept; flush ruleset"), "raw: semicolon");
    expect_true(!nft_expr_raw_is_safe("accept\nflush ruleset"), "raw: newline");
    expect_true(!nft_expr_raw_is_safe("accept\rflush ruleset"), "raw: CR");
    expect_true(!nft_expr_raw_is_safe("accept } table inet evil { chain x { accept"), "raw: brace escape");
    expect_true(!nft_expr_raw_is_safe("include \"/etc/shadow\""), "raw: include + quotes");
    expect_true(!nft_expr_raw_is_safe("flush ruleset"), "raw: flush keyword");
    expect_true(!nft_expr_raw_is_safe("delete table inet filter"), "raw: delete keyword");
    expect_true(!nft_expr_raw_is_safe("add table inet evil"), "raw: add table");
    expect_true(!nft_expr_raw_is_safe(""), "raw: empty");
    expect_true(!nft_expr_raw_is_safe(NULL), "raw: NULL");
    expect_true(!nft_expr_raw_is_safe("accept \xff"), "raw: invalid UTF-8");

    /* ---- UTF-8 validation ---- */
    expect_true(nft_utf8_is_valid("hello"), "utf8: ascii");
    expect_true(nft_utf8_is_valid("h\xc3\xa9llo"), "utf8: 2-byte");
    expect_true(nft_utf8_is_valid("\xe2\x82\xac"), "utf8: euro");
    expect_true(nft_utf8_is_valid("\xf0\x9f\x98\x80"), "utf8: emoji");
    expect_true(!nft_utf8_is_valid("\xc0\xaf"), "utf8: overlong");
    expect_true(!nft_utf8_is_valid("\x80"), "utf8: lone continuation");
    expect_true(!nft_utf8_is_valid("\xed\xa0\x80"), "utf8: surrogate");
    expect_true(!nft_utf8_is_valid("\xf4\x90\x80\x80"), "utf8: > U+10FFFF");
    expect_true(!nft_utf8_is_valid("\xc3"), "utf8: truncated");

    /* ---- malformed AST inputs ---- */
    expect_rule_fail("not json", AST_ERR_INVALID);
    expect_rule_fail("[]", AST_ERR_INVALID);
    expect_rule_fail("{\"statements\":[]}", AST_ERR_INVALID);
    expect_rule_fail("{\"statements\":\"nope\"}", AST_ERR_INVALID);
    expect_rule_fail("{\"statements\":[{\"type\":\"nope\"}]}", AST_ERR_INVALID);
    expect_rule_fail("{\"statements\":[{\"type\":\"match\"}]}", AST_ERR_INVALID);
    expect_rule_fail("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport; flush\",\"right\":22}]}", AST_ERR_UNSAFE);
    expect_rule_fail("{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":\"22 } table inet evil {\"}]}", AST_ERR_UNSAFE);
    expect_rule_fail("{\"statements\":[{\"type\":\"jump\",\"target\":\"evil; flush\"}]}", AST_ERR_INVALID);
    expect_rule_fail("{\"match\":\"tcp dport { 22 }\",\"action\":\"accept\"}", AST_ERR_UNSAFE);

    /* ---- chain / table rendering ---- */
    {
        char out[512];
        nft_chain_spec_t chain = {
            .name = "input",
            .type = "filter",
            .hook = "input",
            .priority = "0",
            .policy = "accept",
            .render_rules = rules_cb,
            .ctx = "    tcp dport 22 accept\n",
        };
        checks++;
        if (nft_render_chain(&chain, out, sizeof(out), NULL) != AST_OK ||
            strcmp(out, "  chain input {\n"
                        "    type filter hook input priority 0; policy accept;\n"
                        "    tcp dport 22 accept\n"
                        "  }\n") != 0) {
            printf("FAIL: chain rendering:\n%s\n", out);
            failures++;
        }

        chain.hook = NULL;
        chain.render_rules = NULL;
        checks++;
        if (nft_render_chain(&chain, out, sizeof(out), NULL) != AST_OK ||
            strcmp(out, "  chain input {\n  }\n") != 0) {
            printf("FAIL: regular chain rendering:\n%s\n", out);
            failures++;
        }

        nft_chain_spec_t chains[1] = {{
            .name = "input", .type = "filter", .hook = "input",
            .priority = "0", .policy = "drop",
        }};
        nft_table_spec_t table = {.family = "inet", .name = "filter", .chains = chains, .chain_count = 1};
        checks++;
        if (nft_render_table(&table, out, sizeof(out), NULL) != AST_OK ||
            strcmp(out, "table inet filter {\n"
                        "  chain input {\n"
                        "    type filter hook input priority 0; policy drop;\n"
                        "  }\n"
                        "}\n") != 0) {
            printf("FAIL: table rendering:\n%s\n", out);
            failures++;
        }

        table.family = "evil; flush";
        checks++;
        if (nft_render_table(&table, out, sizeof(out), NULL) != AST_ERR_INVALID) {
            printf("FAIL: invalid family accepted\n");
            failures++;
        }

        char tiny[16];
        chain.hook = "input";
        checks++;
        if (nft_render_chain(&chain, tiny, sizeof(tiny), NULL) != AST_ERR_OVERFLOW) {
            printf("FAIL: expected chain overflow\n");
            failures++;
        }
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
