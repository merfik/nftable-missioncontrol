/* SPDX-License-Identifier: MIT */
/* Unit tests for the shared dpi_policy.json contract (checksum projection,
 * verification, schema validation) and emitter/consumer parity with the
 * control plane's dpi_policy_finalize(). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ast.h"
#include "dpi.h"
#include "nftmc_dpi_policy.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static json_value_t *make_doc(void) {
    json_value_t *doc = json_object();
    json_object_set(doc, "version", json_number(1));
    json_object_set(doc, "tenant_id", json_number(1));
    json_value_t *rules = json_array();
    json_value_t *rule = json_object();
    json_object_set(rule, "mark", json_string("0x01000000"));
    json_object_set(rule, "rule_id", json_number(42));
    json_object_set(rule, "table", json_string("filter"));
    json_object_set(rule, "chain", json_string("pre"));
    json_object_set(rule, "chain_id", json_number(1));
    json_value_t *stmts = json_array();
    json_value_t *st = json_object();
    json_object_set(st, "type", json_string("dpi"));
    json_object_set(st, "mode", json_string("queue"));
    json_object_set(st, "queue_num", json_number(2));
    json_array_push(stmts, st);
    json_object_set(rule, "statements", stmts);
    json_array_push(rules, rule);
    json_object_set(doc, "rules", rules);
    json_object_set(doc, "count", json_number(1));
    json_object_set(doc, "app_profiles", json_array());
    return doc;
}

static void seal(json_value_t *doc) {
    char sha[65];
    check(dpi_policy_checksum(doc, sha, sizeof(sha)) == 0, "checksum computed");
    json_object_set(doc, "checksum", json_string(sha));
}

int main(void) {
    /* ---------- mark band ---------- */
    check(!nftmc_mark_dpi_reserved(0x00000000ull), "0 is user band");
    check(!nftmc_mark_dpi_reserved(0x00FFFFFFull), "0x00FFFFFF is user band");
    check(nftmc_mark_dpi_reserved(0x01000000ull), "0x01000000 is reserved");
    check(nftmc_mark_dpi_reserved(0xFFFFFFFFull), "0xFFFFFFFF is reserved");

    /* ---------- projection ---------- */
    {
        json_value_t *doc = make_doc();
        json_value_t *p1 = dpi_policy_projection(doc);
        json_value_t *p2 = dpi_policy_projection(doc);
        check(p1 && p2, "projection built");
        if (p1 && p2) {
            char *s1 = json_stringify(p1, 0);
            char *s2 = json_stringify(p2, 0);
            check(s1 && s2 && strcmp(s1, s2) == 0, "projection deterministic");
            check(strstr(s1, "checksum") == NULL, "projection excludes checksum");
            /* canonical key order: version, tenant_id, count, rules */
            check(strncmp(s1, "{\"version\":1,\"tenant_id\":1,\"count\":1,", 37) == 0,
                  "projection key order");
            free(s1);
            free(s2);
        }
        json_free(p1);
        json_free(p2);
        json_free(doc);
    }

    /* ---------- verify round-trip + tamper detection ---------- */
    {
        json_value_t *doc = make_doc();
        seal(doc);
        char err[256];
        check(dpi_policy_verify(doc, err, sizeof(err)) == 0, "sealed doc verifies");

        json_value_t *rules = json_object_get(doc, "rules");
        json_value_t *rule = rules->data.array.items[0];
        json_object_set(rule, "mark", json_string("0x01000001")); /* tamper */
        check(dpi_policy_verify(doc, err, sizeof(err)) != 0, "tampered doc rejected");
        check(strstr(err, "mismatch") != NULL, "tamper message");

        json_object_set(doc, "checksum", json_string(""));
        check(dpi_policy_verify(doc, err, sizeof(err)) != 0, "empty checksum rejected");
        json_free(doc);
    }

    /* ---------- missing projection keys ---------- */
    {
        json_value_t *doc = make_doc();
        json_value_t *proj = dpi_policy_projection(doc);
        check(proj != NULL, "projection ok on a complete doc");
        json_free(proj);
        /* rebuild without the rules key */
        json_value_t *partial = json_object();
        json_object_set(partial, "version", json_number(1));
        json_object_set(partial, "tenant_id", json_number(1));
        json_object_set(partial, "count", json_number(0));
        check(dpi_policy_projection(partial) == NULL, "projection needs all four keys");
        char sha[65];
        check(dpi_policy_checksum(partial, sha, sizeof(sha)) != 0,
              "checksum fails without projection keys");
        json_free(partial);
        json_free(doc);
    }

    /* ---------- schema validation ---------- */
    {
        json_value_t *doc = make_doc();
        seal(doc);
        char err[256];
        check(dpi_policy_validate_schema(doc, err, sizeof(err)) == 0, "schema ok");

        json_object_set(doc, "version", json_number(2));
        check(dpi_policy_validate_schema(doc, err, sizeof(err)) != 0, "version 2 rejected");
        json_object_set(doc, "version", json_number(1));

        json_object_set(doc, "count", json_number(5));
        check(dpi_policy_validate_schema(doc, err, sizeof(err)) != 0,
              "count/rules disagreement rejected");
        json_object_set(doc, "count", json_number(1));

        json_value_t *rule = json_object_get(doc, "rules")->data.array.items[0];
        json_object_set(rule, "mark", json_string("0x00FFFFFF")); /* user band */
        check(dpi_policy_validate_schema(doc, err, sizeof(err)) != 0,
              "mark outside reserved band rejected");
        json_object_set(rule, "mark", json_string("42")); /* not hex string */
        check(dpi_policy_validate_schema(doc, err, sizeof(err)) != 0,
              "non-hex mark rejected");
        json_object_set(rule, "mark", json_string("0x01000000"));

        json_value_t *st0 = json_object_get(rule, "statements")->data.array.items[0];
        json_object_set(st0, "bogus", json_number(1));
        check(dpi_policy_validate_schema(doc, err, sizeof(err)) == 0,
              "extra statement fields tolerated (validator is structural)");
        json_free(doc);
    }

    /* ---------- emitter/consumer parity ---------- */
    {
        dpi_policy_t p;
        dpi_policy_init(&p, 1);
        json_value_t *st = json_object();
        json_object_set(st, "type", json_string("dpi"));
        json_object_set(st, "mode", json_string("tproxy"));
        json_object_set(st, "port", json_number(8444));
        json_value_t *entry = json_object();
        json_object_set(entry, "mark", json_string("0x01000000"));
        json_object_set(entry, "rule_id", json_number(7));
        json_object_set(entry, "table", json_string("filter"));
        json_object_set(entry, "chain", json_string("pre"));
        json_object_set(entry, "chain_id", json_number(3));
        json_value_t *arr = json_array();
        json_array_push(arr, st);
        json_object_set(entry, "statements", arr);
        check(dpi_policy_add_entry(&p, entry) == 0, "entry added");

        char *j = NULL, *sha = NULL;
        check(dpi_policy_finalize(&p, NULL, 0, &j, &sha) == 0, "finalize");
        if (j) {
            char *perr = NULL;
            json_value_t *doc = json_parse(j, strlen(j), &perr);
            free(perr);
            check(doc != NULL, "finalized doc parses");
            if (doc) {
                char err[256];
                check(dpi_policy_verify(doc, err, sizeof(err)) == 0,
                      "emitted doc verifies with the shared checker");
                check(dpi_policy_validate_schema(doc, err, sizeof(err)) == 0,
                      "emitted doc passes the shared schema");
                json_free(doc);
            }
        }
        free(j);
        free(sha);
        dpi_policy_free(&p);
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
