/* SPDX-License-Identifier: MIT */
/* Unit tests for shared config and HTTP route matching helpers. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "nftmc_config.h"
#include "nftmc_http.h"
#include "nftmc_json.h"
#include "nftmc_password.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    /* NULL config must fall back to defaults, not crash. */
    check(strcmp(config_get_string(NULL, "socket", "/run/nftmc/nftmc.sock"), "/run/nftmc/nftmc.sock") == 0,
          "config_get_string(NULL)");
    check(config_get_int(NULL, "db_pool", 4) == 4, "config_get_int(NULL)");
    check(config_get_bool(NULL, "flag", 1) == 1, "config_get_bool(NULL)");

    /* Loading a real config file. */
    char path[] = "/tmp/nftmc_test_confXXXXXX";
    int fd = mkstemp(path);
    check(fd >= 0, "mkstemp");
    if (fd >= 0) {
        const char *content =
            "# comment\n"
            "socket = /tmp/test.sock\n"
            "db_pool = 7\n"
            "enabled = true\n"
            "empty =\n";
        ssize_t n = write(fd, content, strlen(content));
        check(n == (ssize_t)strlen(content), "write config");
        close(fd);
        config_t *cfg = config_load(path);
        check(cfg != NULL, "config_load");
        check(strcmp(config_get_string(cfg, "socket", "x"), "/tmp/test.sock") == 0, "config socket");
        check(config_get_int(cfg, "db_pool", 0) == 7, "config db_pool");
        check(config_get_bool(cfg, "enabled", 0) == 1, "config enabled");
        check(strcmp(config_get_string(cfg, "missing", "def"), "def") == 0, "config missing key");
        config_free(cfg);
        unlink(path);
    }

    /* JSON string escape decoding */
    {
        char *err = NULL;
        const char *input = "{\"s\":\"a\\nb\\t\\\"c\\\\d\",\"u\":\"\\u00e9\",\"e\":\"\\ud83d\\ude00\"}";
        json_value_t *v = json_parse(input, strlen(input), &err);
        check(v != NULL, "json parse escapes");
        if (v) {
            check(strcmp(json_get_string(v, "s", ""), "a\nb\t\"c\\d") == 0, "json escape decoding");
            check(strcmp(json_get_string(v, "u", ""), "\xc3\xa9") == 0, "json unicode escape");
            check(strcmp(json_get_string(v, "e", ""), "\xf0\x9f\x98\x80") == 0, "json surrogate pair");
            json_free(v);
        }
        free(err);
    }
    {
        char *err = NULL;
        json_value_t *v = json_parse("\"bad\\qescape\"", 13, &err);
        check(v == NULL && err != NULL, "json invalid escape rejected");
        free(err);
    }

    /* JSON number serialization: integers must stay plain decimal digits,
       never exponential notation (e.g. 200 -> "2e+02"); non-integers and
       out-of-range magnitudes keep full round-trip precision. */
    {
        struct { double n; const char *expected; } cases[] = {
            {0.0, "0"},
            {1.0, "1"},
            {200.0, "200"},
            {1000.0, "1000"},
            {100000.0, "100000"},
            {-5.0, "-5"},
            {1234567890.0, "1234567890"},
            {0.1, "0.1"},
            {3.141592653589793, "3.141592653589793"},
            {1e-7, "1e-07"},
            {1e17, "100000000000000000"},
            {1e19, "1e+19"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            json_value_t *n = json_number(cases[i].n);
            char *out = json_stringify(n, 0);
            check(out != NULL && strcmp(out, cases[i].expected) == 0,
                  "json number plain/roundtrip serialization");
            free(out);
            json_free(n);
        }
        char *err = NULL;
        const char *input = "{\"success\":true,\"http_status\":2e+02,\"latency_ms\":14}";
        json_value_t *v = json_parse(input, strlen(input), &err);
        char *out = v ? json_stringify(v, 0) : NULL;
        check(out != NULL &&
              strcmp(out, "{\"success\":true,\"http_status\":200,\"latency_ms\":14}") == 0,
              "json response normalizes integer http_status");
        free(out);
        json_free(v);
        free(err);
    }

    /* JSON deep clone: nested mutations must not leak back to the source. */
    {
        char *err = NULL;
        const char *input = "{\"a\":[1,true,null,\"x\",{\"b\":2}],\"c\":{\"d\":false}}";
        json_value_t *src = json_parse(input, strlen(input), &err);
        json_value_t *copy = src ? json_clone(src) : NULL;
        check(src != NULL && copy != NULL, "json clone parses");
        if (src && copy) {
            json_value_t *arr = json_object_get(copy, "a");
            json_value_t *nested = arr ? json_array_get(arr, 4) : NULL;
            json_value_t *cobj = json_object_get(copy, "c");
            check(nested && json_object_set(nested, "b", json_number(9)) == 0,
                  "json clone mutate nested");
            check(cobj && json_object_set(cobj, "d", json_bool(1)) == 0,
                  "json clone mutate object");
            char *orig_out = json_stringify(src, 0);
            char *copy_out = json_stringify(copy, 0);
            check(orig_out && strcmp(orig_out, input) == 0, "json clone source unchanged");
            check(copy_out && strstr(copy_out, "\"b\":9") != NULL &&
                  strstr(copy_out, "\"d\":true") != NULL, "json clone copy updated");
            free(orig_out);
            free(copy_out);
        }
        json_free(src);
        json_free(copy);
        free(err);
        check(json_clone(NULL) == NULL, "json clone NULL");
    }

    /* Password hashing */
    {
        char hash[256];
        check(nftmc_password_hash("correct horse", hash, sizeof(hash)) == 0, "password hash");
        check(strncmp(hash, "pbkdf2-sha256$", 14) == 0, "password hash format");
        check(nftmc_password_verify("correct horse", hash) == 0, "password verify ok");
        check(nftmc_password_verify("wrong horse", hash) != 0, "password verify wrong");
        char hash2[256];
        check(nftmc_password_hash("correct horse", hash2, sizeof(hash2)) == 0, "password hash 2");
        check(strcmp(hash, hash2) != 0, "password hashes use random salt");
        check(nftmc_password_verify("x", "not-a-hash") != 0, "malformed hash rejected");
        check(nftmc_password_verify("x", "pbkdf2-sha256$0$aa$bb") != 0, "bad iterations rejected");
    }

    /* Route matching */
    char *params[16] = {0};
    int count = 0;

    check(http_match_route("/api/v1/firewall/tables/{id}", "/api/v1/firewall/tables/42", params, &count) == 1,
          "route match basic");
    check(count == 1 && params[0] && strcmp(params[0], "42") == 0, "route param value");
    for (int i = 0; i < count; i++) free(params[i]);

    count = 0;
    check(http_match_route("/api/v1/firewall/tables/{id}", "/api/v1/firewall/tables/42/chains", params, &count) == 0,
          "route must not match extra segment");
    for (int i = 0; i < count; i++) free(params[i]);

    count = 0;
    check(http_match_route("/api/v1/firewall/tables/{table_id}/chains", "/api/v1/firewall/tables/7/chains", params, &count) == 1,
          "route match middle param");
    check(count == 1 && params[0] && strcmp(params[0], "7") == 0, "route middle param value");
    for (int i = 0; i < count; i++) free(params[i]);

    /* Trailing wildcard captures the remaining path, including slashes. */
    count = 0;
    check(http_match_route("/api/v1/cluster/servers/{id}/proxy/*",
                           "/api/v1/cluster/servers/2/proxy/firewall/tables/3",
                           params, &count) == 1, "route wildcard matches");
    check(count == 2 && params[0] && strcmp(params[0], "2") == 0 &&
          params[1] && strcmp(params[1], "firewall/tables/3") == 0,
          "route wildcard remainder captured");
    for (int i = 0; i < count; i++) free(params[i]);

    count = 0;
    check(http_match_route("/api/v1/cluster/servers/{id}/proxy/*",
                           "/api/v1/cluster/servers/2/proxy/",
                           params, &count) == 1 && count == 2 && strcmp(params[1], "") == 0,
          "route wildcard matches empty remainder");
    for (int i = 0; i < count; i++) free(params[i]);

    count = 0;
    check(http_match_route("/api/v1/cluster/servers/{id}/proxy/*",
                           "/api/v1/cluster/servers/2/terminal",
                           params, &count) == 0, "route wildcard needs its prefix");
    for (int i = 0; i < count; i++) free(params[i]);

    /* Query parameters */
    check(strcmp(http_get_query_param("limit=50", "limit"), "50") == 0, "query param bare");
    check(strcmp(http_get_query_param("/api/v1/audit?limit=7&x=1", "limit"), "7") == 0, "query param from path");
    check(strcmp(http_get_query_param("x=1&limit=9", "limit"), "9") == 0, "query param second");
    check(strcmp(http_get_query_param("lim=2&limit=3", "limit"), "3") == 0, "query param no prefix match");
    check(http_get_query_param("limit=5", "missing") == NULL, "query param missing");
    check(http_get_query_param(NULL, "limit") == NULL, "query param NULL path");
    check(strcmp(http_get_query_param("host=fe80%3A%3A1", "host"), "fe80::1") == 0, "query param percent-decoded");
    check(strcmp(http_get_query_param("q=a%20b", "q"), "a b") == 0, "query param space decoded");

    /* List pagination/search options and result filtering */
    {
        nftmc_list_opts_t opts;
        check(nftmc_list_opts_parse("limit=50&offset=10&q=Admin", &opts) == 0,
              "list opts parse");
        check(opts.limit == 50 && opts.offset == 10 && opts.has_q &&
              strcmp(opts.q, "Admin") == 0, "list opts values");
        check(nftmc_list_opts_parse("limit=abc&offset=-4", &opts) == 0 &&
              opts.limit == 100 && opts.offset == 0 && !opts.has_q,
              "list opts invalid values fall back to defaults");
        check(nftmc_list_opts_parse("limit=9999&offset=99999999", &opts) == 0 &&
              opts.limit == 1000 && opts.offset == 1000000,
              "list opts clamp ranges");
        check(nftmc_list_opts_parse(NULL, &opts) == 0 &&
              opts.limit == 100 && opts.offset == 0 && !opts.has_q,
              "list opts defaults");
    }
    {
        json_value_t *arr = json_array();
        check(arr != NULL, "list filter array alloc");
        if (arr) {
            for (int i = 0; i < 130; i++) {
                json_value_t *obj = json_object();
                json_object_set(obj, "name", json_string(i == 120 ? "Needle" : "other"));
                json_array_push(arr, obj);
            }
            nftmc_list_opts_t opts;
            check(nftmc_list_opts_parse("q=needle", &opts) == 0, "list filter parse");
            check(nftmc_list_result_apply(arr, &opts) == 0, "list filter apply");
            check(arr->data.array.count == 1 &&
                  strcmp(json_get_string(arr->data.array.items[0], "name", ""), "Needle") == 0,
                  "list search finds item past default limit");
            json_free(arr);
        }
    }
    {
        json_value_t *arr = json_array();
        check(arr != NULL, "list slice array alloc");
        if (arr) {
            for (int i = 0; i < 5; i++) {
                json_value_t *obj = json_object();
                json_object_set(obj, "n", json_number(i));
                json_array_push(arr, obj);
            }
            nftmc_list_opts_t opts;
            check(nftmc_list_opts_parse("offset=2&limit=2", &opts) == 0, "list slice parse");
            check(nftmc_list_result_apply(arr, &opts) == 0, "list slice apply");
            check(arr->data.array.count == 2 &&
                  json_get_number(arr->data.array.items[0], "n", -1) == 2 &&
                  json_get_number(arr->data.array.items[1], "n", -1) == 3,
                  "list slice returns requested window");
            json_free(arr);
        }
    }

    count = 0;
    check(http_match_route("/api/v1/health", "/api/v1/health", params, &count) == 1, "route exact match");
    check(http_match_route("/api/v1/health", "/api/v1/health/", params, &count) == 1, "route trailing slash");
    check(http_match_route("/api/v1/health", "/api/v1/other", params, &count) == 0, "route different path");

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
