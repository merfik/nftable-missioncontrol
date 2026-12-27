/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "policy.h"
#include "transfer.h"
#include "sets.h"
#include "nftmc_sha256.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int policy_name_valid(const char *name) {
    if (!name) return 0;
    size_t len = strlen(name);
    if (len == 0 || len > 63) return 0;
    if (name[0] == ' ' || name[len - 1] == ' ') return 0;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == ' ' || c == '.' || c == '_' || c == '-')) return 0;
    }
    return 1;
}

int policy_sha256_hex(const char *data, size_t len, char *out, size_t cap) {
    return nftmc_sha256_hex(data, len, out, cap);
}

int policy_template_validate(const char *kind, json_value_t *payload,
                             char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!payload || payload->type != JSON_OBJECT) {
        if (err && errcap) snprintf(err, errcap, "payload must be a JSON object");
        return -1;
    }
    if (!kind) {
        if (err && errcap) snprintf(err, errcap, "unsupported template kind");
        return -1;
    }
    if (strcmp(kind, "firewall_baseline") == 0) {
        if (transfer_validate_document(payload, err, errcap) != 0) return -1;
        json_value_t *v = json_object_get(payload, "replace");
        if (v && v->type != JSON_BOOL) {
            if (err && errcap) snprintf(err, errcap, "replace must be a boolean");
            return -1;
        }
        v = json_object_get(payload, "apply");
        if (v && v->type != JSON_BOOL) {
            if (err && errcap) snprintf(err, errcap, "apply must be a boolean");
            return -1;
        }
        return 0;
    }
    if (strcmp(kind, "firewall_apply") == 0) {
        /* Apply the node's current database ruleset without importing one. */
        json_value_t *v = json_object_get(payload, "apply");
        if (v && v->type != JSON_BOOL) {
            if (err && errcap) snprintf(err, errcap, "apply must be a boolean");
            return -1;
        }
        if (!json_get_bool(payload, "apply", 1)) {
            if (err && errcap) snprintf(err, errcap, "apply must be true for firewall_apply");
            return -1;
        }
        return 0;
    }
    if (err && errcap) snprintf(err, errcap, "unsupported template kind");
    return -1;
}

/* ---------- export document diff ---------- */

static json_value_t *find_table(json_value_t *tables, const char *family,
                                const char *name) {
    if (!tables || tables->type != JSON_ARRAY) return NULL;
    for (size_t i = 0; i < tables->data.array.count; i++) {
        json_value_t *t = tables->data.array.items[i];
        if (!t || t->type != JSON_OBJECT) continue;
        const char *f = json_get_string(t, "family", "");
        const char *n = json_get_string(t, "name", "");
        if (strcmp(f, family) == 0 && strcmp(n, name) == 0) return t;
    }
    return NULL;
}

static json_value_t *find_chain(json_value_t *chains, const char *name) {
    if (!chains || chains->type != JSON_ARRAY) return NULL;
    for (size_t i = 0; i < chains->data.array.count; i++) {
        json_value_t *c = chains->data.array.items[i];
        if (!c || c->type != JSON_OBJECT) continue;
        const char *n = json_get_string(c, "name", "");
        if (strcmp(n, name) == 0) return c;
    }
    return NULL;
}

static json_value_t *find_set(json_value_t *sets, const char *name) {
    if (!sets || sets->type != JSON_ARRAY) return NULL;
    for (size_t i = 0; i < sets->data.array.count; i++) {
        json_value_t *s = sets->data.array.items[i];
        if (!s || s->type != JSON_OBJECT) continue;
        const char *n = json_get_string(s, "name", "");
        if (strcmp(n, name) == 0) return s;
    }
    return NULL;
}

static int array_count(json_value_t *obj, const char *key) {
    json_value_t *a = obj ? json_object_get(obj, key) : NULL;
    return (a && a->type == JSON_ARRAY) ? (int)a->data.array.count : 0;
}

static int rule_same(json_value_t *a, json_value_t *b) {
    if (!a || !b || a->type != JSON_OBJECT || b->type != JSON_OBJECT) return a == b;
    const char *ra = json_get_string(a, "expr_raw", NULL);
    const char *rb = json_get_string(b, "expr_raw", NULL);
    if ((ra && *ra) || (rb && *rb)) return ra && rb && strcmp(ra, rb) == 0;
    json_value_t *ea = json_object_get(a, "expr");
    json_value_t *eb = json_object_get(b, "expr");
    char *sa = ea ? json_stringify(ea, 0) : strdup("null");
    char *sb = eb ? json_stringify(eb, 0) : strdup("null");
    int same = sa && sb && strcmp(sa, sb) == 0;
    free(sa);
    free(sb);
    return same;
}

static void diff_chain_rules(json_value_t *cur, json_value_t *des,
                             policy_diff_t *d) {
    json_value_t *ca = json_object_get(cur, "rules");
    json_value_t *da = json_object_get(des, "rules");
    size_t cc = (ca && ca->type == JSON_ARRAY) ? ca->data.array.count : 0;
    size_t dc = (da && da->type == JSON_ARRAY) ? da->data.array.count : 0;
    size_t min = cc < dc ? cc : dc;
    for (size_t i = 0; i < min; i++) {
        if (!rule_same(ca->data.array.items[i], da->data.array.items[i]))
            d->rules_changed++;
    }
    if (dc > cc) d->rules_added += (int)(dc - cc);
    if (cc > dc) d->rules_removed += (int)(cc - dc);
}

static void count_chain_all(json_value_t *chain, policy_diff_t *d, int removed) {
    if (removed) {
        d->chains_removed++;
        d->rules_removed += array_count(chain, "rules");
    } else {
        d->chains_added++;
        d->rules_added += array_count(chain, "rules");
    }
}

static void count_set_all(json_value_t *set, policy_diff_t *d, int removed) {
    int elems = array_count(set, "elements");
    if (removed) {
        d->sets_removed++;
        d->set_elements_removed += elems;
    } else {
        d->sets_added++;
        d->set_elements_added += elems;
    }
}

static void count_table_all(json_value_t *table, policy_diff_t *d, int removed) {
    if (removed) d->tables_removed++;
    else d->tables_added++;
    json_value_t *sets = json_object_get(table, "sets");
    if (sets && sets->type == JSON_ARRAY) {
        for (size_t i = 0; i < sets->data.array.count; i++)
            count_set_all(sets->data.array.items[i], d, removed);
    }
    json_value_t *chains = json_object_get(table, "chains");
    if (!chains || chains->type != JSON_ARRAY) return;
    for (size_t i = 0; i < chains->data.array.count; i++)
        count_chain_all(chains->data.array.items[i], d, removed);
}

typedef struct {
    int valid;
    const char *type;
    char flags[NFT_SET_MAX_FLAGS_LEN + 1];
    int timeout;
    json_value_t *elements;
} set_norm_t;

static void set_norm_release(set_norm_t *n) {
    json_free(n->elements);
    n->elements = NULL;
}

static void set_normalize(json_value_t *def, set_norm_t *out) {
    memset(out, 0, sizeof(*out));
    out->type = json_get_string(def, "type", "");
    if (nft_set_validate_definition(def, &out->elements, out->flags,
                                    sizeof(out->flags), &out->timeout,
                                    NULL, 0) == 0)
        out->valid = 1;
}

/*
 * Compare two named set definitions. Definitions are normalized (canonical
 * flags, timeout, element values sorted) so flag order and element order do
 * not cause false changes. A definition change counts as one changed set
 * even when its elements are identical.
 */
static void diff_set(json_value_t *cur, json_value_t *des, policy_diff_t *d) {
    set_norm_t cn, dn;
    set_normalize(cur, &cn);
    set_normalize(des, &dn);
    if (cn.valid && dn.valid) {
        int def_changed = strcmp(cn.type, dn.type) != 0 ||
                          strcmp(cn.flags, dn.flags) != 0 ||
                          cn.timeout != dn.timeout;
        nft_elem_diff_t ed = {0};
        if (nft_set_diff_elements(cn.elements, dn.elements, &ed) != 0) {
            memset(&ed, 0, sizeof(ed));
            def_changed = 1;
        }
        if (def_changed || ed.added || ed.removed || ed.changed) {
            d->sets_changed++;
            d->set_elements_added += ed.added;
            d->set_elements_removed += ed.removed;
            d->set_elements_changed += ed.changed;
        }
    } else {
        /* Invalid definitions should not reach here (documents are validated
           before diffing), but compare raw JSON so preview never crashes. */
        char *cs = json_stringify(cur, 0);
        char *ds = json_stringify(des, 0);
        int same = cs && ds && strcmp(cs, ds) == 0;
        free(cs);
        free(ds);
        if (!same) {
            d->sets_changed++;
            int cc = array_count(cur, "elements");
            int dc = array_count(des, "elements");
            if (dc > cc) d->set_elements_added += dc - cc;
            if (cc > dc) d->set_elements_removed += cc - dc;
            int min = cc < dc ? cc : dc;
            d->set_elements_changed += min;
        }
    }
    set_norm_release(&cn);
    set_norm_release(&dn);
}

static void diff_table_sets(json_value_t *cur_table, json_value_t *des_table,
                            policy_diff_t *d) {
    json_value_t *csets = json_object_get(cur_table, "sets");
    json_value_t *dsets = json_object_get(des_table, "sets");
    for (size_t i = 0; dsets && dsets->type == JSON_ARRAY &&
         i < dsets->data.array.count; i++) {
        json_value_t *ds = dsets->data.array.items[i];
        if (!ds || ds->type != JSON_OBJECT) continue;
        json_value_t *cs = find_set(csets, json_get_string(ds, "name", ""));
        if (!cs) count_set_all(ds, d, 0);
        else diff_set(cs, ds, d);
    }
    for (size_t i = 0; csets && csets->type == JSON_ARRAY &&
         i < csets->data.array.count; i++) {
        json_value_t *cs = csets->data.array.items[i];
        if (!cs || cs->type != JSON_OBJECT) continue;
        if (!find_set(dsets, json_get_string(cs, "name", "")))
            count_set_all(cs, d, 1);
    }
}

int policy_diff_documents(json_value_t *current, json_value_t *desired,
                          policy_diff_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!desired || desired->type != JSON_OBJECT) return -1;
    json_value_t *des_tables = json_object_get(desired, "tables");
    if (!des_tables || des_tables->type != JSON_ARRAY) return -1;
    json_value_t *cur_tables = NULL;
    if (current && current->type == JSON_OBJECT)
        cur_tables = json_object_get(current, "tables");

    for (size_t i = 0; i < des_tables->data.array.count; i++) {
        json_value_t *dt = des_tables->data.array.items[i];
        if (!dt || dt->type != JSON_OBJECT) continue;
        const char *family = json_get_string(dt, "family", "inet");
        const char *name = json_get_string(dt, "name", "");
        json_value_t *ct = find_table(cur_tables, family, name);
        if (!ct) { count_table_all(dt, out, 0); continue; }

        diff_table_sets(ct, dt, out);

        json_value_t *dchains = json_object_get(dt, "chains");
        json_value_t *cchains = json_object_get(ct, "chains");
        for (size_t c = 0; dchains && c < dchains->data.array.count; c++) {
            json_value_t *dc = dchains->data.array.items[c];
            if (!dc || dc->type != JSON_OBJECT) continue;
            const char *cname = json_get_string(dc, "name", "");
            json_value_t *cc = find_chain(cchains, cname);
            if (!cc) count_chain_all(dc, out, 0);
            else diff_chain_rules(cc, dc, out);
        }
        for (size_t c = 0; cchains && c < cchains->data.array.count; c++) {
            json_value_t *cc = cchains->data.array.items[c];
            if (!cc || cc->type != JSON_OBJECT) continue;
            const char *cname = json_get_string(cc, "name", "");
            if (!find_chain(dchains, cname)) count_chain_all(cc, out, 1);
        }
    }

    for (size_t i = 0; cur_tables && cur_tables->type == JSON_ARRAY &&
         i < cur_tables->data.array.count; i++) {
        json_value_t *ct = cur_tables->data.array.items[i];
        if (!ct || ct->type != JSON_OBJECT) continue;
        const char *family = json_get_string(ct, "family", "inet");
        const char *name = json_get_string(ct, "name", "");
        if (!find_table(des_tables, family, name)) count_table_all(ct, out, 1);
    }
    return 0;
}
