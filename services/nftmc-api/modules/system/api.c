/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "system.h"
#include "nftmc_json.h"
#include "nftmc_exec.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define SYS_CAPTURE_TIMEOUT_MS 5000
#define SYS_CAPTURE_CAP 65536

static int handle_sys_services(http_request_t *req, http_response_t *res, void *ud) {
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    (void)req; (void)ud;
    char *argv[] = { "systemctl", "list-units", "--type=service", "--no-pager",
                     "--no-legend", "--output=json", NULL };
    char *out = NULL;
    int code = -1;
    json_value_t *j = NULL;
    if (nftmc_run_capture(argv, SYS_CAPTURE_TIMEOUT_MS, SYS_CAPTURE_CAP, &out, &code) == 0 && out) {
        char *err = NULL;
        j = json_parse(out, strlen(out), &err);
        if (err) { free(err); j = NULL; }
    }
    free(out);
    if (!j || j->type != JSON_ARRAY) {
        if (j) json_free(j);
        j = json_array();
    }
    if (nftmc_list_result_apply(j, &opts) != 0) {
        json_free(j);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, j);
}

static int handle_sys_logs(http_request_t *req, http_response_t *res, void *ud) {
    nftmc_list_opts_t opts;
    if (nftmc_list_opts_parse(req->query, &opts) != 0)
        return http_response_text(res, 400, "Invalid pagination options");
    (void)req; (void)ud;
    char *argv[] = { "journalctl", "-n", "100", "--no-pager", "--output=json", NULL };
    char *out = NULL;
    int code = -1;
    if (nftmc_run_capture(argv, SYS_CAPTURE_TIMEOUT_MS, SYS_CAPTURE_CAP, &out, &code) != 0 || !out) {
        free(out);
        return http_response_json(res, 200, json_array());
    }

    /* Try plain JSON first (older journalctl), then NDJSON line by line. */
    char *err = NULL;
    json_value_t *j = json_parse(out, strlen(out), &err);
    if (!err && j && j->type == JSON_ARRAY) {
        free(out);
        if (err) free(err);
        if (nftmc_list_result_apply(j, &opts) != 0) {
            json_free(j);
            return http_response_text(res, 500, "Pagination failed");
        }
        return http_response_json(res, 200, j);
    }
    if (err) free(err);
    if (j) json_free(j);

    json_value_t *arr = json_array();
    char *pbuf = out;
    while (pbuf && *pbuf) {
        char *nl = strchr(pbuf, '\n');
        size_t ln;
        if (nl) { ln = (size_t)(nl - pbuf); }
        else { ln = strlen(pbuf); }
        if (ln > 0) {
            char *err2 = NULL;
            json_value_t *item = json_parse(pbuf, ln, &err2);
            if (!err2 && item && item->type != JSON_NULL) {
                json_array_push(arr, item);
            } else {
                if (item) json_free(item);
            }
            if (err2) free(err2);
        }
        if (!nl) break;
        pbuf = nl + 1;
    }
    free(out);
    if (nftmc_list_result_apply(arr, &opts) != 0) {
        json_free(arr);
        return http_response_text(res, 500, "Pagination failed");
    }
    return http_response_json(res, 200, arr);
}

int system_register_routes(http_server_t *srv, db_pool_t *pool) {
    (void)pool;
    http_server_add_route(srv, "GET", "/api/v1/system/services", handle_sys_services, pool);
    http_server_add_route(srv, "GET", "/api/v1/system/logs", handle_sys_logs, pool);
    return 0;
}

int system_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void system_shutdown(void) {
}
