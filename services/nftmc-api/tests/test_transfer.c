/* SPDX-License-Identifier: MIT */
/* Unit tests for import document validation. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "transfer.h"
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

static void expect_valid(const char *doc_json) {
    char *perr = NULL;
    json_value_t *doc = json_parse(doc_json, strlen(doc_json), &perr);
    free(perr);
    char err[256];
    int rc = doc ? transfer_validate_document(doc, err, sizeof(err)) : -1;
    check(rc == 0, doc_json);
    if (rc != 0) printf("  error: %s\n", err);
    json_free(doc);
}

static void expect_invalid(const char *doc_json) {
    char *perr = NULL;
    json_value_t *doc = json_parse(doc_json, strlen(doc_json), &perr);
    free(perr);
    char err[256];
    int rc = doc ? transfer_validate_document(doc, err, sizeof(err)) : -1;
    check(rc != 0, doc_json);
    json_free(doc);
}

int main(void) {
    expect_valid("{\"version\":1,\"tables\":[]}");
    expect_valid("{\"version\":1,\"replace\":true,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"input\",\"type\":\"filter\",\"hook\":\"input\",\"priority\":0,\"policy\":\"accept\",\"rules\":[{\"index\":1,\"expr\":{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport\",\"op\":\"==\",\"right\":22},{\"type\":\"accept\"}]},\"comment\":\"ssh\"}]}]}]}");
    expect_valid("{\"version\":1,\"tables\":[{\"family\":\"ip\",\"name\":\"nat\",\"chains\":[{\"name\":\"post\",\"type\":\"nat\",\"hook\":\"postrouting\",\"priority\":100,\"policy\":\"accept\",\"rules\":[{\"expr_raw\":\"masquerade\"}]}]}]}");

    /* document level */
    expect_invalid("[]");
    expect_invalid("{\"tables\":[]}");
    expect_invalid("{\"version\":2,\"tables\":[]}");
    expect_invalid("{\"version\":1,\"tables\":{}}");
    expect_invalid("{\"version\":1,\"tables\":[1]}");

    /* table level */
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"evil; flush\",\"name\":\"filter\"}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"bad name\"}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":{}}]}");

    /* chain level */
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"bad;name\"}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"type\":\"evil\"}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"hook\":\"evil\"}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"policy\":\"evil\"}]}]}");

    /* rule level */
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"rules\":[{}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"rules\":[{\"expr\":{\"statements\":[{\"type\":\"bogus\"}]}}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"rules\":[{\"expr\":{\"statements\":[{\"type\":\"match\",\"left\":\"tcp dport; flush\",\"right\":22}]}}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"rules\":[{\"expr_raw\":\"accept; flush ruleset\"}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\",\"chains\":[{\"name\":\"inp\",\"rules\":[{\"expr_raw\":\"accept } table inet evil {\"}]}]}]}");

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
