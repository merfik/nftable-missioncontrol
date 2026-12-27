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
    expect_valid("{\"version\":2,\"tables\":[]}");
    expect_valid("{\"version\":2,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                 "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\","
                 "\"flags\":\"interval\",\"timeout\":null,"
                 "\"elements\":[{\"value\":\"10.0.0.0/24\",\"timeout\":null}]}]}]}");
    expect_invalid("{\"version\":3,\"tables\":[]}");
    expect_invalid("{\"version\":0,\"tables\":[]}");
    expect_invalid("{\"version\":1,\"tables\":{}}");
    expect_invalid("{\"version\":1,\"tables\":[1]}");

    /* named sets in export/import documents */
    expect_valid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                 "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
                 "\"timeout\":null,\"elements\":[{\"value\":\"10.0.0.0/24\",\"timeout\":null}]},"
                 "{\"name\":\"allowed_ports\",\"type\":\"inet_service\",\"flags\":\"timeout\","
                 "\"timeout\":3600,\"elements\":[{\"value\":\"22\",\"timeout\":300},"
                 "{\"value\":\"80\",\"timeout\":null}]}],\"chains\":[{\"name\":\"input\","
                 "\"type\":\"filter\",\"hook\":\"input\",\"priority\":0,\"policy\":\"accept\","
                 "\"rules\":[{\"expr\":{\"statements\":[{\"type\":\"match\",\"left\":\"ip saddr\","
                 "\"op\":\"in\",\"right\":{\"@set\":\"blocked4\"}},{\"type\":\"accept\"}]}}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":{}}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[1]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\"},"
                   "{\"name\":\"blocked4\",\"type\":\"ipv4_addr\"}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[{\"name\":\"set\",\"type\":\"ipv4_addr\"}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr; drop\"}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\","
                   "\"elements\":[{\"value\":\"10.0.0.1; drop\"}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"interval\","
                   "\"elements\":[{\"value\":\"10.0.0.0/24\"},{\"value\":\"10.0.0.0/24\"}]}]}]}");
    expect_invalid("{\"version\":1,\"tables\":[{\"family\":\"inet\",\"name\":\"filter\","
                   "\"sets\":[{\"name\":\"blocked4\",\"type\":\"ipv4_addr\",\"flags\":\"\","
                   "\"elements\":[{\"value\":\"10.0.0.1\",\"timeout\":60}]}]}]}");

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
