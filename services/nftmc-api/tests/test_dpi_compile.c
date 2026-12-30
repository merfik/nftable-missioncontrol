/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the Milestone 1 split compilation: steering text,
 * deterministic mark assignment, policy JSON serialization + checksum, and
 * an `nft -c -f` syntax check of the generated steering rules (skipped when
 * nft or passwordless sudo is unavailable). No DB, no root required. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ast.h"
#include "dpi.h"
#include "nftmc_sha256.h"

static int failures = 0;
static int checks = 0;

static void expect_true(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static json_value_t *parse(const char *s) {
    char *err = NULL;
    json_value_t *j = json_parse(s, strlen(s), &err);
    free(err);
    return j;
}

/* Compile one rule and compare the kernel text. */
static void expect_kernel_text(const char *rule_json, unsigned long long mark,
                               const char *family, const char *expected) {
    checks++;
    json_value_t *rule = parse(rule_json);
    if (!rule) {
        printf("FAIL: cannot parse rule %s\n", rule_json);
        failures++;
        return;
    }
    char out[1024];
    char err[256] = "";
    int rc = dpi_render_rule_split(rule, mark, 42, "tbl", "chn", 7, family, NULL,
                                   out, sizeof(out), err, sizeof(err));
    if (rc != AST_OK) {
        printf("FAIL: compile failed for %s: %s\n", rule_json, err);
        failures++;
    } else if (strcmp(out, expected) != 0) {
        printf("FAIL: %s\n  expected: %s\n  got:      %s\n", rule_json, expected, out);
        failures++;
    }
    json_free(rule);
}

static void expect_compile_fail(const char *rule_json, unsigned long long mark,
                                const char *family) {
    checks++;
    json_value_t *rule = parse(rule_json);
    if (!rule) {
        printf("FAIL: cannot parse rule %s\n", rule_json);
        failures++;
        return;
    }
    char out[1024];
    char err[256] = "";
    int rc = dpi_render_rule_split(rule, mark, 42, "tbl", "chn", 7, family, NULL,
                                   out, sizeof(out), err, sizeof(err));
    if (rc == AST_OK) {
        printf("FAIL: expected rejection for %s (got: %s)\n", rule_json, out);
        failures++;
    } else if (!err[0]) {
        printf("FAIL: rejection without a reason: %s\n", rule_json);
        failures++;
    }
    json_free(rule);
}

/* nft -c syntax check of a script exercising both steering forms. */
static void expect_nft_syntax(void) {
    checks++;
    if (access("/usr/sbin/nft", X_OK) != 0) {
        printf("SKIP: nft binary not present\n");
        return;
    }
    int as_root = (geteuid() == 0);
    if (!as_root && system("sudo -n true >/dev/null 2>&1") != 0) {
        printf("SKIP: no passwordless sudo for nft -c\n");
        return;
    }
    static const char script[] =
        "table inet nftmc_dpitest {\n"
        "\tchain dpi_pre {\n"
        "\t\ttype filter hook prerouting priority 0; policy accept;\n"
        "\t\ttcp dport 443 ct mark set 0x01000000 meta mark set 0x01000000"
        " queue num 2 bypass\n"
        "\t\ttcp dport 443 ct mark set 0x01000001 tproxy to :8444"
        " meta mark set 0x1\n"
        "\t\t# dpi policy-only rule id=99\n"
        "\t}\n"
        "}\n"
        "table ip nftmc_dpitest4 {\n"
        "\tset tls_bypass4 {\n\t\ttype ipv4_addr;\n\t}\n"
        "\tchain dpi_pre4 {\n"
        "\t\ttype filter hook prerouting priority 0; policy accept;\n"
        "\t\ttcp dport 443 ip daddr != @tls_bypass4"
        " ct mark set 0x01000002 tproxy to :8444 meta mark set 0x1\n"
        "\t}\n"
        "}\n";
    const char *path = "/tmp/nftmc-test-dpi-syntax.nft";
    FILE *f = fopen(path, "w");
    if (!f) {
        printf("FAIL: cannot write test script\n");
        failures++;
        return;
    }
    fputs(script, f);
    fclose(f);
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "%s/usr/sbin/nft -c -f %s >/dev/null 2>&1",
             as_root ? "" : "sudo -n ", path);
    int rc = system(cmd);
    if (rc != 0) {
        printf("FAIL: nft -c rejected the generated steering script (rc=%d)\n", rc);
        failures++;
    }
    unlink(path);
}

int main(void) {
    /* ---------- queue steering ---------- */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":443},"
        "{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":2}]}",
        NFTMC_DPI_MARK_MIN, "inet",
        "tcp dport 443 ct mark set 0x01000000 meta mark set 0x01000000"
        " queue num 2 bypass");

    /* ---------- tproxy: guard kernelised in a matching ip/ip6 table ---------- */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":443},"
        "{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444,\"bypass4\":true}]}",
        NFTMC_DPI_MARK_MIN + 1, "ip",
        "tcp dport 443 ip daddr != @tls_bypass4 "
        "ct mark set 0x01000001 tproxy to :8444 meta mark set 0x1");
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8443,"
        "\"bypass6\":true}]}",
        NFTMC_DPI_MARK_MIN + 2, "ip6",
        "ip6 daddr != @tls_bypass6 ct mark set 0x01000002 tproxy to :8443 "
        "meta mark set 0x1");

    /* ---------- tproxy in inet: bare steering (guards are userspace-only) ---------- */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444,"
        "\"bypass4\":true,\"bypass6\":true}]}",
        NFTMC_DPI_MARK_MIN + 3, "inet",
        "ct mark set 0x01000003 tproxy to :8444 meta mark set 0x1");

    /* ---------- tproxy without bypass ---------- */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":1234}]}",
        NFTMC_DPI_MARK_MIN + 4, "inet",
        "ct mark set 0x01000004 tproxy to :1234 meta mark set 0x1");

    /* ---------- guards no table family can express: rejected ---------- */
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444,"
        "\"bypass4\":true,\"bypass6\":true}]}",
        NFTMC_DPI_MARK_MIN, "ip");
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444,"
        "\"bypass4\":true}]}",
        NFTMC_DPI_MARK_MIN, "ip6");
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444,"
        "\"bypass6\":true}]}",
        NFTMC_DPI_MARK_MIN, "ip");

    /* ---------- userspace-only rule ---------- */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"l7_match\",\"protocol\":\"http\","
        "\"field\":\"host\",\"op\":\"==\",\"value\":\"evil.example\"}]}",
        NFTMC_DPI_MARK_MIN + 5, "inet",
        "# dpi policy-only rule id=42");

    /* ---------- mixed: kernel + userspace statements ---------- */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":443},"
        "{\"type\":\"tls_inspect\",\"mode\":\"inspect\",\"sni\":\"*.example.com\"},"
        "{\"type\":\"accept\"}]}",
        NFTMC_DPI_MARK_MIN + 6, "inet",
        "tcp dport 443 accept");

    /* ---------- terminal queue semantics ---------- */
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":80},"
        "{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":2},{\"type\":\"accept\"}]}",
        NFTMC_DPI_MARK_MIN, "inet");
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":2},"
        "{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444}]}",
        NFTMC_DPI_MARK_MIN, "inet");
    /* tproxy is not terminal: statements may follow it */
    expect_kernel_text(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444},"
        "{\"type\":\"accept\"}]}",
        NFTMC_DPI_MARK_MIN + 7, "inet",
        "ct mark set 0x01000007 tproxy to :8444 meta mark set 0x1 accept");
    {
        /* userspace-only statement after terminal queue steering: allowed,
         * the policy still describes the queued flow */
        dpi_policy_t pt;
        dpi_policy_init(&pt, 1);
        json_value_t *r = parse(
            "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":1},"
            "{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
            "\"op\":\"==\",\"value\":\"x\"}]}");
        char out[1024];
        char err[256];
        int rc = dpi_render_rule_split(r, NFTMC_DPI_MARK_MIN, 7, "tbl", "chn",
                                       7, "inet", &pt, out, sizeof(out), err,
                                       sizeof(err));
        checks++;
        if (rc != AST_OK ||
            strcmp(out, "ct mark set 0x01000000 meta mark set 0x01000000"
                   " queue num 1 bypass") != 0) {
            printf("FAIL: queue + userspace stmt: rc=%d out=%s err=%s\n",
                   rc, out, err);
            failures++;
        }
        json_value_t *e0 = pt.rules->data.array.items[0];
        json_value_t *stv = json_object_get(e0, "statements");
        expect_true(stv && stv->type == JSON_ARRAY && stv->data.array.count == 2,
                    "queue rule policy keeps both statements");
        json_free(r);
        dpi_policy_free(&pt);
    }

    /* ---------- rejections ---------- */
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":99999}]}",
        NFTMC_DPI_MARK_MIN, "inet");
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":0}]}",
        0, "inet"); /* mark band exhausted guard */
    expect_compile_fail(
        "{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"right\":80}]}",
        NFTMC_DPI_MARK_MIN, "inet"); /* no v2 statement */

    /* ---------- policy entries + deterministic marks ---------- */
    {
        dpi_policy_t p1, p2;
        dpi_policy_init(&p1, 1);

        checks++;
        unsigned long long m0 = dpi_policy_take_mark(&p1);
        unsigned long long m1 = dpi_policy_take_mark(&p1);
        unsigned long long m2 = dpi_policy_take_mark(&p1);
        if (m0 != NFTMC_DPI_MARK_MIN || m1 != NFTMC_DPI_MARK_MIN + 1 ||
            m2 != NFTMC_DPI_MARK_MIN + 2) {
            printf("FAIL: marks not sequential from the reserved band\n");
            failures++;
        }

        static const char *rules[] = {
            "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"queue\",\"queue_num\":0}]}",
            "{\"statements\":[{\"type\":\"dpi\",\"mode\":\"tproxy\",\"port\":8444}]}",
            "{\"statements\":[{\"type\":\"quarantine\",\"target\":\"host\","
             "\"action\":\"drop\",\"set\":\"quarantine_hosts\"}]}",
        };
        char out[1024];
        char err[256];
        for (int i = 0; i < 3; i++) {
            json_value_t *r = parse(rules[i]);
            unsigned long long mark =
                (i == 0) ? m0 : (i == 1) ? m1 : m2;
            int rc = dpi_render_rule_split(r, mark, 100 + i, "tbl", "chn", 7,
                                           "inet", &p1, out, sizeof(out), err,
                                           sizeof(err));
            if (rc != AST_OK) {
                printf("FAIL: policy rule %d failed: %s\n", i, err);
                failures++;
            }
            json_free(r);
        }
        expect_true(!dpi_policy_is_empty(&p1), "policy collected 3 entries");

        char *j1 = NULL, *s1 = NULL, *j2 = NULL, *s2 = NULL;
        expect_true(dpi_policy_finalize(&p1, NULL, 0, &j1, &s1) == 0, "finalize p1");
        /* second, independent pass -> identical bytes (determinism) */
        dpi_policy_init(&p2, 1);
        for (int i = 0; i < 3; i++) {
            json_value_t *r = parse(rules[i]);
            unsigned long long mark = NFTMC_DPI_MARK_MIN + (unsigned)i;
            int rc = dpi_render_rule_split(r, mark, 100 + i, "tbl", "chn", 7,
                                           "inet", &p2, out, sizeof(out), err,
                                           sizeof(err));
            if (rc != AST_OK) {
                printf("FAIL: policy2 rule %d failed: %s\n", i, err);
                failures++;
            }
            json_free(r);
        }
        expect_true(dpi_policy_finalize(&p2, NULL, 0, &j2, &s2) == 0, "finalize p2");
        expect_true(j1 && j2 && strcmp(j1, j2) == 0, "policy JSON deterministic");
        expect_true(s1 && s2 && strcmp(s1, s2) == 0, "checksum deterministic");

        /* checksum = SHA-256 over the version,tenant_id,count,rules projection */
        json_value_t *doc = parse(j1);
        expect_true(doc != NULL, "policy JSON parses");
        if (doc) {
            json_value_t *proj = json_object();
            json_object_set(proj, "version",
                            json_number(json_get_number(doc, "version", -1)));
            json_object_set(proj, "tenant_id",
                            json_number(json_get_number(doc, "tenant_id", -1)));
            json_object_set(proj, "count",
                            json_number(json_get_number(doc, "count", -1)));
            json_value_t *rules_v = json_object_get(doc, "rules");
            json_object_set(proj, "rules", rules_v ? json_clone(rules_v) : json_array());
            json_value_t *profiles_v = json_object_get(doc, "app_profiles");
            json_object_set(proj, "app_profiles",
                            profiles_v ? json_clone(profiles_v) : json_array());
            char *base = json_stringify(proj, 0);
            char sha[65];
            nftmc_sha256_hex(base, strlen(base), sha, sizeof(sha));
            const char *stored = json_get_string(doc, "checksum", "");
            expect_true(strcmp(sha, stored) == 0, "checksum matches the projection");
            json_value_t *rv = json_object_get(doc, "rules");
            expect_true(rv && rv->type == JSON_ARRAY && rv->data.array.count == 3,
                        "policy has 3 rule entries");
            if (rv && rv->data.array.count == 3) {
                json_value_t *e0 = rv->data.array.items[0];
                expect_true(strcmp(json_get_string(e0, "mark", ""), "0x01000000") == 0,
                            "entry 0 mark");
                expect_true(json_get_number(e0, "rule_id", -1) == 100,
                            "entry 0 rule_id");
                json_value_t *st = json_object_get(e0, "statements");
                expect_true(st && st->type == JSON_ARRAY &&
                                st->data.array.count == 1 &&
                                strcmp(json_get_string(st->data.array.items[0], "type", ""),
                                       "dpi") == 0,
                            "entry 0 carries its v2 statement");
            }
            free(base);
            json_free(proj);
            json_free(doc);
        }

        /* empty policy still finalizes deterministically */
        dpi_policy_t pe;
        dpi_policy_init(&pe, 1);
        expect_true(dpi_policy_is_empty(&pe), "fresh policy is empty");
        char *je = NULL, *se = NULL;
        expect_true(dpi_policy_finalize(&pe, NULL, 0, &je, &se) == 0, "finalize empty policy");
        if (je) {
            json_value_t *d = parse(je);
            expect_true(d && json_get_number(d, "count", -1) == 0,
                        "empty policy count 0");
            json_free(d);
        }
        free(je); free(se);

        dpi_policy_free(&p1);
        dpi_policy_free(&p2);
        dpi_policy_free(&pe);
        free(j1); free(s1); free(j2); free(s2);
    }

    /* ---------- generated steering passes nft -c ---------- */
    expect_nft_syntax();

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
