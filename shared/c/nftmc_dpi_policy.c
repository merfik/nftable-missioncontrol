/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nftmc_dpi_policy.h"
#include "nftmc_sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * dpi_policy.json contract helpers — see nftmc_dpi_policy.h. The control
 * plane emits the artifact (firewall/dpi.c dpi_policy_finalize) and the
 * nftmc-dpi daemon validates + installs it; both go through here so the
 * checksum algorithm and the schema exist exactly once.
 */

static const char *const PROJECTION_KEYS[] = {
    "version", "tenant_id", "count", "rules", "app_profiles", NULL
};

json_value_t *dpi_policy_projection(const json_value_t *doc) {
    if (!doc || doc->type != JSON_OBJECT) return NULL;
    json_value_t *proj = json_object();
    if (!proj) return NULL;
    for (int i = 0; PROJECTION_KEYS[i]; i++) {
        json_value_t *v = json_object_get((json_value_t *)doc, PROJECTION_KEYS[i]);
        if (!v) {
            json_free(proj);
            return NULL;
        }
        if (json_object_set(proj, PROJECTION_KEYS[i], json_clone(v)) != 0) {
            json_free(proj);
            return NULL;
        }
    }
    return proj;
}

char *dpi_policy_projection_json(const json_value_t *doc) {
    json_value_t *proj = dpi_policy_projection(doc);
    if (!proj) return NULL;
    char *s = json_stringify(proj, 0);
    json_free(proj);
    return s;
}

int dpi_policy_checksum(const json_value_t *doc, char *out, size_t outcap) {
    if (!out || outcap < 65) return -1;
    char *base = dpi_policy_projection_json(doc);
    if (!base) return -1;
    int rc = nftmc_sha256_hex(base, strlen(base), out, outcap);
    free(base);
    return rc;
}

int dpi_policy_verify(const json_value_t *doc, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!doc || doc->type != JSON_OBJECT) {
        if (err && errcap) snprintf(err, errcap, "policy document is not a JSON object");
        return -1;
    }
    const char *stored = json_get_string((json_value_t *)doc, "checksum", NULL);
    if (!stored || !*stored) {
        if (err && errcap) snprintf(err, errcap, "policy document has no checksum");
        return -1;
    }
    char calc[65];
    if (dpi_policy_checksum(doc, calc, sizeof(calc)) != 0) {
        if (err && errcap)
            snprintf(err, errcap,
                     "policy document lacks the projection keys (version, "
                     "tenant_id, count, rules)");
        return -1;
    }
    if (strcmp(calc, stored) != 0) {
        if (err && errcap) snprintf(err, errcap, "policy checksum mismatch");
        return -1;
    }
    return 0;
}

/* Parse a "0x........" steering mark; returns -1 when malformed. */
static int parse_mark(const char *s, unsigned long long *out) {
    if (!s || strncmp(s, "0x", 2) != 0) return -1;
    const char *p = s + 2;
    unsigned long long v = 0;
    int digits = 0;
    for (; *p; p++) {
        unsigned d;
        if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A' + 10);
        else return -1;
        v = (v << 4) | d;
        digits++;
        if (digits > 8) return -1;
    }
    if (digits == 0) return -1;
    *out = v;
    return 0;
}

int dpi_policy_validate_schema(const json_value_t *doc, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!doc || doc->type != JSON_OBJECT) {
        if (err && errcap) snprintf(err, errcap, "policy document is not a JSON object");
        return -1;
    }
    json_value_t *version = json_object_get((json_value_t *)doc, "version");
    if (!version || version->type != JSON_NUMBER || version->data.number != 1) {
        if (err && errcap) snprintf(err, errcap, "unsupported policy version");
        return -1;
    }
    json_value_t *count_v = json_object_get((json_value_t *)doc, "count");
    json_value_t *rules = json_object_get((json_value_t *)doc, "rules");
    if (!count_v || count_v->type != JSON_NUMBER || !rules ||
        rules->type != JSON_ARRAY) {
        if (err && errcap) snprintf(err, errcap, "policy needs a numeric count and a rules array");
        return -1;
    }
    if ((size_t)count_v->data.number != rules->data.array.count) {
        if (err && errcap) snprintf(err, errcap, "policy count disagrees with the rules array");
        return -1;
    }
    for (size_t i = 0; i < rules->data.array.count; i++) {
        json_value_t *rule = rules->data.array.items[i];
        if (!rule || rule->type != JSON_OBJECT) {
            if (err && errcap) snprintf(err, errcap, "rules[%zu] is not an object", i);
            return -1;
        }
        const char *mark = json_get_string(rule, "mark", NULL);
        unsigned long long mv = 0;
        if (!mark || parse_mark(mark, &mv) != 0) {
            if (err && errcap)
                snprintf(err, errcap, "rules[%zu]: mark must be a 0x........ hex string", i);
            return -1;
        }
        if (!nftmc_mark_dpi_reserved(mv)) {
            if (err && errcap)
                snprintf(err, errcap, "rules[%zu]: mark 0x%llx outside the reserved DPI band",
                         i, mv);
            return -1;
        }
        json_value_t *rule_id = json_object_get(rule, "rule_id");
        if (!rule_id || rule_id->type != JSON_NUMBER) {
            if (err && errcap) snprintf(err, errcap, "rules[%zu]: rule_id must be a number", i);
            return -1;
        }
        json_value_t *stmts = json_object_get(rule, "statements");
        if (!stmts || stmts->type != JSON_ARRAY) {
            if (err && errcap) snprintf(err, errcap, "rules[%zu]: statements must be an array", i);
            return -1;
        }
        for (size_t s = 0; s < stmts->data.array.count; s++) {
            json_value_t *st = stmts->data.array.items[s];
            if (!st || st->type != JSON_OBJECT ||
                !json_get_string(st, "type", NULL)) {
                if (err && errcap)
                    snprintf(err, errcap, "rules[%zu].statements[%zu] must be an object with a type",
                             i, s);
                return -1;
            }
        }
    }

    /* app_profiles (optional): [ {"app_proto":"http","action":"allow"} ] */
    json_value_t *profiles = json_object_get((json_value_t *)doc, "app_profiles");
    if (profiles) {
        if (profiles->type != JSON_ARRAY) {
            if (err && errcap)
                snprintf(err, errcap, "app_profiles must be an array");
            return -1;
        }
        static const char *const actions[] = {"allow","drop","reject",NULL};
        for (size_t i = 0; i < profiles->data.array.count; i++) {
            json_value_t *pf = profiles->data.array.items[i];
            if (!pf || pf->type != JSON_OBJECT) {
                if (err && errcap)
                    snprintf(err, errcap, "app_profiles[%zu] is not an object", i);
                return -1;
            }
            const char *ap = json_get_string(pf, "app_proto", NULL);
            if (!ap || !*ap) {
                if (err && errcap)
                    snprintf(err, errcap, "app_profiles[%zu]: app_proto must be a string", i);
                return -1;
            }
            if (strlen(ap) > 63) {
                if (err && errcap)
                    snprintf(err, errcap, "app_profiles[%zu]: app_proto too long (max 63)",
                             i);
                return -1;
            }
            const char *act = json_get_string(pf, "action", NULL);
            if (!act) {
                if (err && errcap)
                    snprintf(err, errcap, "app_profiles[%zu]: missing action", i);
                return -1;
            }
            int ok = 0;
            for (int a = 0; actions[a]; a++) {
                if (strcmp(act, actions[a]) == 0) { ok = 1; break; }
            }
            if (!ok) {
                if (err && errcap)
                    snprintf(err, errcap, "app_profiles[%zu]: action must be allow|drop|reject", i);
                return -1;
            }
        }
    }
    return 0;
}
