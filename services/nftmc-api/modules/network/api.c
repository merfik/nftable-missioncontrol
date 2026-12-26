/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "network.h"
#include "nftmc_json.h"
#include "nftmc_exec.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define NET_CAPTURE_TIMEOUT_MS 5000
#define NET_CAPTURE_CAP 65536

/* Run a fixed command without a shell, bounded by a hard timeout, and parse
   its JSON array output. Errors degrade to an empty array (as before). */
static int json_command_response(http_response_t *res, char *const argv[]) {
    char *out = NULL;
    int code = -1;
    json_value_t *j = NULL;
    if (nftmc_run_capture(argv, NET_CAPTURE_TIMEOUT_MS, NET_CAPTURE_CAP, &out, &code) == 0 && out) {
        char *err = NULL;
        j = json_parse(out, strlen(out), &err);
        if (err) { free(err); j = NULL; }
    }
    free(out);
    if (!j || j->type != JSON_ARRAY) {
        if (j) json_free(j);
        j = json_array();
    }
    return http_response_json(res, 200, j);
}

static int handle_net_ifaces(http_request_t *req, http_response_t *res, void *ud) {
    (void)req; (void)ud;
    char *argv[] = { "ip", "-j", "addr", "show", NULL };
    return json_command_response(res, argv);
}

static int handle_net_routes(http_request_t *req, http_response_t *res, void *ud) {
    (void)req; (void)ud;
    char *argv[] = { "ip", "-j", "route", "show", NULL };
    return json_command_response(res, argv);
}

int network_register_routes(http_server_t *srv, db_pool_t *pool) {
    (void)pool;
    http_server_add_route(srv, "GET", "/api/v1/network/interfaces", handle_net_ifaces, pool);
    http_server_add_route(srv, "GET", "/api/v1/network/routes", handle_net_routes, pool);
    return 0;
}

int network_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void network_shutdown(void) {
}
