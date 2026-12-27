/* SPDX-License-Identifier: MIT */
/* Golden and validation tests for named set rendering. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static void expect_set(const nft_set_spec_t *spec, const char *expected) {
    char out[4096] = "";
    size_t written = 0;
    int rc = nft_render_set(spec, out, sizeof(out), &written);
    checks++;
    if (rc != AST_OK) {
        printf("FAIL: set render rc=%d for %s\n", rc,
               spec && spec->name ? spec->name : "(null)");
        failures++;
    } else if (strcmp(out, expected) != 0) {
        printf("FAIL: set %s golden mismatch\n--- expected ---\n%s--- got ---\n%s",
               spec->name, expected, out);
        failures++;
    } else if (written != strlen(out)) {
        printf("FAIL: set %s written=%zu expected=%zu\n", spec->name, written,
               strlen(out));
        failures++;
    }
}

static void expect_set_fail(const nft_set_spec_t *spec, int expected_rc) {
    char out[2048];
    size_t written = 0;
    int rc = nft_render_set(spec, out, sizeof(out), &written);
    checks++;
    if (rc == AST_OK) {
        printf("FAIL: expected set %s to fail, got:\n%s\n",
               spec && spec->name ? spec->name : "(null)", out);
        failures++;
    } else if (expected_rc != 0 && rc != expected_rc) {
        printf("FAIL: set %s expected rc=%d got %d\n",
               spec && spec->name ? spec->name : "(null)", expected_rc, rc);
        failures++;
    }
}

int main(void) {
    /* ---- golden: ipv4_addr, interval, unsorted + non-canonical input ---- */
    {
        const nft_set_element_spec_t elems[] = {
            {"10.0.2.1", 0},
            {"10.0.0.77/24", 0},
            {"10.0.1.10-10.0.1.20", 0},
        };
        nft_set_spec_t s = {
            .name = "blocked4", .type = "ipv4_addr", .flags = "interval",
            .elements = elems, .element_count = 3,
        };
        expect_set(&s,
            "  set blocked4 {\n"
            "    type ipv4_addr\n"
            "    flags interval\n"
            "    elements = {\n"
            "      10.0.0.0/24,\n"
            "      10.0.1.10-10.0.1.20,\n"
            "      10.0.2.1\n"
            "    }\n"
            "  }\n");
    }

    /* ---- golden: ipv6_addr, interval, canonicalized ---- */
    {
        const nft_set_element_spec_t elems[] = {
            {"2001:DB8:0:0::/64", 0},
            {"2001:db8:2::/48", 0},
            {"2001:DB8:1::1", 0},
        };
        nft_set_spec_t s = {
            .name = "blocked6", .type = "ipv6_addr", .flags = "interval",
            .elements = elems, .element_count = 3,
        };
        expect_set(&s,
            "  set blocked6 {\n"
            "    type ipv6_addr\n"
            "    flags interval\n"
            "    elements = {\n"
            "      2001:db8:1::1,\n"
            "      2001:db8:2::/48,\n"
            "      2001:db8::/64\n"
            "    }\n"
            "  }\n");
    }

    /* ---- golden: inet_service, interval + timeout, per-element TTLs ---- */
    {
        const nft_set_element_spec_t elems[] = {
            {"443", 0},
            {"80", 300},
            {"1000-2000", 60},
        };
        nft_set_spec_t s = {
            .name = "ports", .type = "inet_service",
            .flags = "timeout, interval", .timeout = 3600,
            .elements = elems, .element_count = 3,
        };
        expect_set(&s,
            "  set ports {\n"
            "    type inet_service\n"
            "    flags interval,timeout\n"
            "    timeout 3600s\n"
            "    elements = {\n"
            "      1000-2000 timeout 60s,\n"
            "      443,\n"
            "      80 timeout 300s\n"
            "    }\n"
            "  }\n");
    }

    /* ---- golden: inet_proto ---- */
    {
        const nft_set_element_spec_t elems[] = {
            {"udp", 0}, {"TCP", 0}, {"icmp", 0},
        };
        nft_set_spec_t s = {
            .name = "protos", .type = "inet_proto",
            .elements = elems, .element_count = 3,
        };
        expect_set(&s,
            "  set protos {\n"
            "    type inet_proto\n"
            "    elements = {\n"
            "      icmp,\n"
            "      tcp,\n"
            "      udp\n"
            "    }\n"
            "  }\n");
    }

    /* ---- golden: ether_addr ---- */
    {
        const nft_set_element_spec_t elems[] = {
            {"AA:BB:CC:DD:EE:FF", 0},
            {"00:11:22:33:44:55", 0},
        };
        nft_set_spec_t s = {
            .name = "macs", .type = "ether_addr",
            .elements = elems, .element_count = 2,
        };
        expect_set(&s,
            "  set macs {\n"
            "    type ether_addr\n"
            "    elements = {\n"
            "      00:11:22:33:44:55,\n"
            "      aa:bb:cc:dd:ee:ff\n"
            "    }\n"
            "  }\n");
    }

    /* ---- golden: empty set, no elements block ---- */
    {
        nft_set_spec_t s = {
            .name = "allow6", .type = "ipv6_addr", .flags = "timeout",
            .timeout = 90,
        };
        expect_set(&s,
            "  set allow6 {\n"
            "    type ipv6_addr\n"
            "    flags timeout\n"
            "    timeout 90s\n"
            "  }\n");
    }

    /* ---- golden: table renders sets before chains ---- */
    {
        const nft_set_element_spec_t elems[] = {
            {"10.0.0.0/24", 0},
        };
        const nft_set_spec_t sets[] = {{
            .name = "blocked4", .type = "ipv4_addr", .flags = "interval",
            .elements = elems, .element_count = 1,
        }};
        const nft_chain_spec_t chains[] = {{
            .name = "input", .type = "filter", .hook = "input",
            .priority = "0", .policy = "accept",
        }};
        nft_table_spec_t table = {
            .family = "inet", .name = "filter",
            .sets = sets, .set_count = 1,
            .chains = chains, .chain_count = 1,
        };
        char out[2048] = "";
        size_t written = 0;
        int rc = nft_render_table(&table, out, sizeof(out), &written);
        const char *expected =
            "table inet filter {\n"
            "  set blocked4 {\n"
            "    type ipv4_addr\n"
            "    flags interval\n"
            "    elements = {\n"
            "      10.0.0.0/24\n"
            "    }\n"
            "  }\n"
            "  chain input {\n"
            "    type filter hook input priority 0; policy accept;\n"
            "  }\n"
            "}\n";
        check(rc == AST_OK && strcmp(out, expected) == 0 &&
              written == strlen(out), "table sets-before-chains golden");
        if (rc != AST_OK || strcmp(out, expected) != 0)
            printf("--- got ---\n%s\n", out);

        /* invalid set in table fails the whole table */
        nft_set_spec_t bad = {.name = "set", .type = "ipv4_addr"};
        table.sets = &bad;
        check(nft_render_table(&table, out, sizeof(out), NULL) == AST_ERR_INVALID,
              "table rejects invalid set name");
    }

    /* ---- invalid definitions ---- */
    {
        const nft_set_element_spec_t dup[] = {{"10.0.0.1", 0}, {"10.0.0.1", 0}};
        const nft_set_element_spec_t dup_cidr[] = {
            {"10.0.0.1/24", 0}, {"10.0.0.0/24", 0},
        };
        const nft_set_element_spec_t cidr[] = {{"10.0.0.0/24", 0}};
        const nft_set_element_spec_t ttl[] = {{"10.0.0.1", 300}};
        const nft_set_element_spec_t badval[] = {{"10.0.0.1; drop", 0}};

        nft_set_spec_t base = {.name = "ok", .type = "ipv4_addr"};
        nft_set_spec_t s = base;
        s.name = "set";
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.name = "bad name";
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.type = "bogus";
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.flags = "constant";
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.timeout = 0;
        s.elements = ttl;
        s.element_count = 1;
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.timeout = -5;
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.timeout = 99999999;
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.flags = "interval";
        s.elements = dup;
        s.element_count = 2;
        expect_set_fail(&s, AST_ERR_INVALID);
        s.elements = dup_cidr;
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.elements = cidr;
        s.element_count = 1;
        expect_set_fail(&s, AST_ERR_INVALID); /* CIDR needs interval flag */
        s = base;
        s.flags = "timeout";
        s.elements = (const nft_set_element_spec_t[]){{"10.0.0.1", -1}};
        s.element_count = 1;
        expect_set_fail(&s, AST_ERR_INVALID);
        s.elements = (const nft_set_element_spec_t[]){{"10.0.0.1", 99999999}};
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.elements = badval;
        s.element_count = 1;
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.elements = NULL;
        s.element_count = 1;
        expect_set_fail(&s, AST_ERR_INVALID);
        s = base;
        s.element_count = 70000;
        expect_set_fail(&s, AST_ERR_INVALID);
        expect_set_fail(NULL, AST_ERR_INVALID);

        /* elements array with a NULL value entry */
        const nft_set_element_spec_t nullval[] = {{NULL, 0}};
        s = base;
        s.elements = nullval;
        s.element_count = 1;
        expect_set_fail(&s, AST_ERR_INVALID);
    }

    /* ---- truncation returns overflow ---- */
    {
        const nft_set_element_spec_t elems[] = {{"10.0.0.1", 0}};
        nft_set_spec_t s = {
            .name = "blocked4", .type = "ipv4_addr", .flags = "interval",
            .elements = elems, .element_count = 1,
        };
        char small[24];
        size_t written = 0;
        check(nft_render_set(&s, small, sizeof(small), &written) == AST_ERR_OVERFLOW,
              "small buffer returns AST_ERR_OVERFLOW");
        check(nft_render_set(&s, small, 0, NULL) == AST_ERR_INVALID,
              "zero cap returns AST_ERR_INVALID");
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
