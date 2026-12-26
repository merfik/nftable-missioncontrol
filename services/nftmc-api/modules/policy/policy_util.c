/* SPDX-License-Identifier: MIT */
#include "policy_internal.h"
#include <limits.h>
#include <stdlib.h>

int policy_tenant_id(http_request_t *req) {
    if (req && req->session) {
        const char *t = json_get_string(req->session, "tenant_id", NULL);
        if (t) return atoi(t);
    }
    return 1;
}

int policy_user_id(http_request_t *req) {
    if (req && req->session) {
        return atoi(json_get_string(req->session, "user_id", "0"));
    }
    return 0;
}

int policy_parse_id(const char *s, int *out) {
    if (!s || !*s || !out) return -1;
    long v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (*p - '0');
        if (v > INT_MAX) return -1;
    }
    if (v <= 0) return -1;
    *out = (int)v;
    return 0;
}

int policy_response_id(http_response_t *res, int status, int id) {
    json_value_t *obj = json_object();
    json_object_set(obj, "id", json_number(id));
    return http_response_json(res, status, obj);
}
