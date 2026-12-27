/* SPDX-License-Identifier: MIT */
/* Unit tests for policy validation, checksums and export diffs. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "policy.h"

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
    if (!v) printf("parse failed: %s\n", err ? err : "?");
    free(err);
    return v;
}

int main(void) {
    /* Name validation */
    check(policy_name_valid("edge-nodes") == 1, "accept simple name");
    check(policy_name_valid("Edge Nodes 1") == 1, "accept spaces inside");
    check(policy_name_valid("") == 0, "reject empty name");
    check(policy_name_valid(" leading") == 0, "reject leading space");
    check(policy_name_valid("trailing ") == 0, "reject trailing space");
    check(policy_name_valid("bad/name") == 0, "reject slash");
    char longname[80];
    memset(longname, 'a', sizeof(longname));
    longname[64] = '\0';
    check(policy_name_valid(longname) == 0, "reject name over 63 chars");
    longname[63] = '\0';
    check(policy_name_valid(longname) == 1, "accept 63 char name");

    /* SHA-256 */
    char hex[65];
    check(policy_sha256_hex("abc", 3, hex, sizeof(hex)) == 0 &&
          strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "sha256 abc vector");
    check(policy_sha256_hex("abc", 3, hex, 10) != 0, "sha256 rejects small buffer");

    /* Template validation */
    char err[256];
    json_value_t *doc = parse("{\"version\":1,\"tables\":[]}");
    check(policy_template_validate("firewall_baseline", doc, err, sizeof(err)) == 0,
          "valid firewall baseline");
    json_value_t *other = parse("{\"version\":1,\"tables\":[]}");
    check(policy_template_validate("nginx_config", other, err, sizeof(err)) != 0,
          "unsupported kind rejected");
    check(policy_template_validate("firewall_baseline", NULL, err, sizeof(err)) != 0,
          "NULL payload rejected");

    json_value_t *badopt = parse("{\"version\":1,\"tables\":[],\"replace\":\"yes\"}");
    check(policy_template_validate("firewall_baseline", badopt, err, sizeof(err)) != 0,
          "non-boolean replace rejected");
    json_value_t *badtree = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"chains\":[{\"name\":\"input\",\"type\":\"bogus\"}]}]}");
    check(policy_template_validate("firewall_baseline", badtree, err, sizeof(err)) != 0,
          "invalid chain type rejected");
    json_value_t *setdoc = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
        "\"elements\":[{\"value\":\"192.0.2.0/24\"}]}],"
        "\"chains\":[{\"name\":\"input\",\"type\":\"filter\",\"hook\":\"input\","
        "\"rules\":[{\"expr\":{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\","
        "\"op\":\"in\",\"right\":{\"@set\":\"blocked4\"}},{\"type\":\"drop\"}]}}]}]}]}");
    check(policy_template_validate("firewall_baseline", setdoc, err, sizeof(err)) == 0,
          "baseline with named set accepted");
    json_value_t *badsetdoc = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
        "\"elements\":[{\"value\":\"192.0.2.0/24\"},{\"value\":\"192.0.2.0/24\"}]}]}]}");
    check(policy_template_validate("firewall_baseline", badsetdoc, err, sizeof(err)) != 0,
          "baseline with duplicate set elements rejected");

    json_value_t *apply_doc = parse("{\"apply\":true}");
    check(policy_template_validate("firewall_apply", apply_doc, err, sizeof(err)) == 0,
          "valid apply-only policy");
    json_value_t *apply_off = parse("{\"apply\":false}");
    check(policy_template_validate("firewall_apply", apply_off, err, sizeof(err)) != 0,
          "apply-only policy requires apply");
    json_value_t *apply_bad = parse("{\"apply\":\"yes\"}");
    check(policy_template_validate("firewall_apply", apply_bad, err, sizeof(err)) != 0,
          "apply-only rejects non-boolean apply");

    /* Export diffs */
    const char *base =
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"chains\":[{\"name\":\"input\",\"rules\":["
        "{\"expr\":{\"a\":1}},{\"expr\":{\"a\":2}}]}]}]}";
    json_value_t *cur = parse(base);
    json_value_t *same = parse(base);
    policy_diff_t d;
    check(policy_diff_documents(cur, same, &d) == 0 &&
          d.tables_added == 0 && d.tables_removed == 0 &&
          d.chains_added == 0 && d.chains_removed == 0 &&
          d.rules_added == 0 && d.rules_removed == 0 && d.rules_changed == 0,
          "identical documents have no diff");

    json_value_t *changed = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"chains\":[{\"name\":\"input\",\"rules\":["
        "{\"expr\":{\"a\":1}},{\"expr\":{\"a\":3}}]}]}]}");
    check(policy_diff_documents(cur, changed, &d) == 0 && d.rules_changed == 1 &&
          d.rules_added == 0 && d.rules_removed == 0, "changed rule counted");

    json_value_t *extra = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"chains\":[{\"name\":\"input\",\"rules\":["
        "{\"expr\":{\"a\":1}},{\"expr\":{\"a\":2}},{\"expr\":{\"a\":3}}]}]}]}");
    check(policy_diff_documents(cur, extra, &d) == 0 && d.rules_added == 1,
          "added rule counted");

    json_value_t *dropped_chain = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"chains\":[]}]}");
    check(policy_diff_documents(cur, dropped_chain, &d) == 0 &&
          d.chains_removed == 1 && d.rules_removed == 2,
          "removed chain counts its rules");

    json_value_t *added_table = parse(
        "{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
        "\"chains\":[{\"name\":\"input\",\"rules\":["
        "{\"expr\":{\"a\":1}},{\"expr\":{\"a\":2}}]}]},"
        "{\"family\":\"ip\",\"name\":\"nat\",\"chains\":["
        "{\"name\":\"postrouting\",\"rules\":[{},{}]}]}]}");
    check(policy_diff_documents(cur, added_table, &d) == 0 &&
          d.tables_added == 1 && d.chains_added == 1 && d.rules_added == 2,
          "added table counts chains and rules");

    check(policy_diff_documents(cur, NULL, &d) != 0, "NULL desired document rejected");

    json_free(doc);
    json_free(other);
    json_free(badopt);
    json_free(badtree);
    json_free(apply_doc);
    json_free(apply_off);
    json_free(apply_bad);
    json_free(cur);
    json_free(same);
    json_free(changed);
    json_free(extra);
    json_free(dropped_chain);
    json_free(added_table);

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
