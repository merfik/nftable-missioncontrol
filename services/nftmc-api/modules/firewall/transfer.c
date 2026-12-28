/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "transfer.h"
#include "ast.h"
#include "dpi.h"
#include "sets.h"
#include "approval.h"
#include "nftmc_sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char *nft_generate_from_db(db_pool_t *pool, int tenant_id);
extern int nft_generate_dpi_policy(db_pool_t *pool, int tenant_id,
                                   char **json_out, char **sha256_out);

static int valid_family(const char *f) {
    static const char *families[] = {"ip", "ip6", "inet", "arp", "bridge", "netdev", NULL};
    for (int i = 0; families[i]; i++) if (strcmp(f, families[i]) == 0) return 1;
    return 0;
}

static int valid_hook(const char *h) {
    static const char *hooks[] = {"prerouting", "input", "forward", "output", "postrouting", "ingress", "egress", NULL};
    for (int i = 0; hooks[i]; i++) if (strcmp(h, hooks[i]) == 0) return 1;
    return 0;
}

static int valid_chain_type(const char *t) {
    return strcmp(t, "filter") == 0 || strcmp(t, "route") == 0 || strcmp(t, "nat") == 0;
}

static int valid_policy(const char *p) {
    return strcmp(p, "accept") == 0 || strcmp(p, "drop") == 0;
}

/* ---------- document validation (pure, unit tested) ---------- */

int transfer_validate_document(json_value_t *doc, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!doc || doc->type != JSON_OBJECT) {
        snprintf(err, errcap, "document must be a JSON object");
        return -1;
    }
    json_value_t *version = json_object_get(doc, "version");
    if (!version || version->type != JSON_NUMBER ||
        (version->data.number != 1 && version->data.number != 2)) {
        snprintf(err, errcap, "unsupported or missing version (expected 1 or 2)");
        return -1;
    }
    json_value_t *tables = json_object_get(doc, "tables");
    if (!tables || tables->type != JSON_ARRAY) {
        snprintf(err, errcap, "tables must be an array");
        return -1;
    }
    for (size_t i = 0; i < tables->data.array.count; i++) {
        json_value_t *t = tables->data.array.items[i];
        if (!t || t->type != JSON_OBJECT) {
            snprintf(err, errcap, "tables[%zu] must be an object", i);
            return -1;
        }
        const char *family = json_get_string(t, "family", "inet");
        const char *name = json_get_string(t, "name", "");
        if (!valid_family(family)) { snprintf(err, errcap, "tables[%zu]: invalid family", i); return -1; }
        if (!nft_name_is_valid(name)) { snprintf(err, errcap, "tables[%zu]: invalid name", i); return -1; }

        json_value_t *sets = json_object_get(t, "sets");
        if (sets && sets->type != JSON_ARRAY) {
            snprintf(err, errcap, "tables[%zu].sets must be an array", i);
            return -1;
        }
        for (size_t s = 0; sets && s < sets->data.array.count; s++) {
            json_value_t *set = sets->data.array.items[s];
            if (!set || set->type != JSON_OBJECT) {
                snprintf(err, errcap, "tables[%zu].sets[%zu] must be an object", i, s);
                return -1;
            }
            char serr[256] = "";
            if (nft_set_validate_definition(set, NULL, NULL, 0, NULL,
                                            serr, sizeof(serr)) != 0) {
                snprintf(err, errcap, "tables[%zu].sets[%zu]: %.200s", i, s, serr);
                return -1;
            }
            const char *sname = json_get_string(set, "name", "");
            /* Reserved system-set names never arrive via a document (exports
               exclude system-owned sets); reject early => clean 400. The
               import path keeps its own check as defense in depth. */
            if (nft_set_name_is_system(sname)) {
                snprintf(err, errcap,
                         "tables[%zu].sets[%zu]: name \"%s\" is reserved for "
                         "nftmc system-owned sets", i, s, sname);
                return -1;
            }
            for (size_t prev = 0; prev < s; prev++) {
                json_value_t *ps = sets->data.array.items[prev];
                if (ps && ps->type == JSON_OBJECT &&
                    strcmp(json_get_string(ps, "name", ""), sname) == 0) {
                    snprintf(err, errcap, "tables[%zu].sets[%zu]: duplicate set name", i, s);
                    return -1;
                }
            }
        }

        json_value_t *chains = json_object_get(t, "chains");
        if (chains && chains->type != JSON_ARRAY) {
            snprintf(err, errcap, "tables[%zu].chains must be an array", i);
            return -1;
        }
        for (size_t c = 0; chains && c < chains->data.array.count; c++) {
            json_value_t *chain = chains->data.array.items[c];
            if (!chain || chain->type != JSON_OBJECT) {
                snprintf(err, errcap, "tables[%zu].chains[%zu] must be an object", i, c);
                return -1;
            }
            const char *cname = json_get_string(chain, "name", "");
            const char *ctype = json_get_string(chain, "type", "filter");
            const char *hook = json_get_string(chain, "hook", "");
            const char *policy = json_get_string(chain, "policy", "accept");
            if (!nft_name_is_valid(cname)) { snprintf(err, errcap, "tables[%zu].chains[%zu]: invalid name", i, c); return -1; }
            if (!valid_chain_type(ctype)) { snprintf(err, errcap, "tables[%zu].chains[%zu]: invalid type", i, c); return -1; }
            if (hook[0] && !valid_hook(hook)) { snprintf(err, errcap, "tables[%zu].chains[%zu]: invalid hook", i, c); return -1; }
            if (!valid_policy(policy)) { snprintf(err, errcap, "tables[%zu].chains[%zu]: invalid policy", i, c); return -1; }

            json_value_t *rules = json_object_get(chain, "rules");
            if (rules && rules->type != JSON_ARRAY) {
                snprintf(err, errcap, "tables[%zu].chains[%zu].rules must be an array", i, c);
                return -1;
            }
            for (size_t r = 0; rules && r < rules->data.array.count; r++) {
                json_value_t *rule = rules->data.array.items[r];
                if (!rule || rule->type != JSON_OBJECT) {
                    snprintf(err, errcap, "tables[%zu].chains[%zu].rules[%zu] must be an object", i, c, r);
                    return -1;
                }
                json_value_t *expr = json_object_get(rule, "expr");
                const char *raw = json_get_string(rule, "expr_raw", NULL);
                if ((!expr || expr->type == JSON_NULL) && (!raw || !*raw)) {
                    snprintf(err, errcap, "tables[%zu].chains[%zu].rules[%zu]: expr or expr_raw required", i, c, r);
                    return -1;
                }
                if (raw && *raw && !nft_expr_raw_is_safe(raw)) {
                    snprintf(err, errcap, "tables[%zu].chains[%zu].rules[%zu]: unsafe expr_raw", i, c, r);
                    return -1;
                }
                if (expr && expr->type != JSON_NULL) {
                    char *expr_text = json_stringify(expr, 0);
                    char rendered[2048];
                    int rc = expr_text ? ast_render_rule_json(expr_text, rendered, sizeof(rendered)) : AST_ERR_INVALID;
                    free(expr_text);
                    if (rc != AST_OK) {
                        snprintf(err, errcap, "tables[%zu].chains[%zu].rules[%zu]: invalid expr", i, c, r);
                        return -1;
                    }
                }
            }
        }
    }
    return 0;
}

/* ---------- export ---------- */

static json_value_t *expr_to_json(const char *text) {
    if (!text) return json_null();
    char *err = NULL;
    json_value_t *v = json_parse(text, strlen(text), &err);
    free(err);
    return v ? v : json_string(text);
}

static json_value_t *export_rules(MYSQL *conn, int chain_id, int tenant_id) {
    json_value_t *arr = json_array();
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT r.index_in_chain,r.expr,r.expr_raw,r.comment FROM nft_rules r "
        "JOIN nft_chains c ON c.id=r.chain_id JOIN nft_tables t ON t.id=c.table_id "
        "WHERE r.chain_id=? AND t.tenant_id=? ORDER BY r.index_in_chain, r.id");
    json_value_t *rows = NULL;
    if (!stmt || db_stmt_query(stmt, &rows, 1, &chain_id, 1, &tenant_id) != 0 || !rows) {
        if (stmt) db_stmt_close(stmt);
        json_free(rows);
        return arr;
    }
    db_stmt_close(stmt);
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        json_value_t *obj = json_object();
        json_object_set(obj, "index", json_number(atoi(json_get_string(row, "index_in_chain", "0"))));
        json_object_set(obj, "expr", expr_to_json(json_get_string(row, "expr", NULL)));
        const char *raw = json_get_string(row, "expr_raw", NULL);
        json_object_set(obj, "expr_raw", raw && *raw ? json_string(raw) : json_null());
        json_object_set(obj, "comment", json_string(json_get_string(row, "comment", "")));
        json_array_push(arr, obj);
    }
    json_free(rows);
    return arr;
}

static json_value_t *export_sets(MYSQL *conn, int table_id, int tenant_id) {
    json_value_t *arr = json_array();
    /* System-owned sets (nft_sets.system_owned) stay out of transfer
       documents: rollouts, rollbacks and set diffs never see or move them
       (ROADMAP-2.0 Milestone 2 — the nftmc-dpi quarantine sets are
       node-local operational state, not tenant configuration). */
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT s.id,s.name,s.type,s.flags,s.timeout_secs,s.revision FROM nft_sets s "
        "JOIN nft_tables t ON t.id=s.table_id "
        "WHERE s.table_id=? AND t.tenant_id=? "
        "AND (s.system_owned IS NULL OR s.system_owned='') "
        "ORDER BY s.name ASC, s.id ASC");
    json_value_t *rows = NULL;
    if (!stmt || db_stmt_query(stmt, &rows, 1, &table_id, 1, &tenant_id) != 0 ||
        !rows || rows->type != JSON_ARRAY) {
        if (stmt) db_stmt_close(stmt);
        json_free(rows);
        return arr;
    }
    db_stmt_close(stmt);
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        int set_id = atoi(json_get_string(row, "id", "0"));
        json_value_t *obj = json_object();
        json_object_set(obj, "name", json_string(json_get_string(row, "name", "")));
        json_object_set(obj, "type", json_string(json_get_string(row, "type", "")));
        json_object_set(obj, "flags", json_string(json_get_string(row, "flags", "")));
        const char *tv = json_get_string(row, "timeout_secs", NULL);
        json_object_set(obj, "timeout", tv ? json_number(atoi(tv)) : json_null());
        json_object_set(obj, "revision", json_number(atoi(json_get_string(row, "revision", "1"))));

        json_value_t *elems = json_array();
        MYSQL_STMT *estmt = db_prepare(conn,
            "SELECT elem_value,timeout_secs FROM nft_set_elements "
            "WHERE set_id=? ORDER BY elem_value ASC, id ASC");
        json_value_t *erows = NULL;
        if (estmt && db_stmt_query(estmt, &erows, 1, &set_id) == 0 &&
            erows && erows->type == JSON_ARRAY) {
            for (size_t j = 0; j < erows->data.array.count; j++) {
                json_value_t *er = erows->data.array.items[j];
                json_value_t *eo = json_object();
                json_object_set(eo, "value",
                                json_string(json_get_string(er, "elem_value", "")));
                const char *et = json_get_string(er, "timeout_secs", NULL);
                json_object_set(eo, "timeout", et ? json_number(atoi(et)) : json_null());
                json_array_push(elems, eo);
            }
        }
        if (estmt) db_stmt_close(estmt);
        json_free(erows);
        json_object_set(obj, "elements", elems);
        json_array_push(arr, obj);
    }
    json_free(rows);
    return arr;
}

static json_value_t *export_chains(MYSQL *conn, int table_id, int tenant_id) {
    json_value_t *arr = json_array();
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT c.id,c.name,c.type,c.hook,c.priority,c.policy FROM nft_chains c "
        "JOIN nft_tables t ON t.id=c.table_id "
        "WHERE c.table_id=? AND t.tenant_id=? ORDER BY c.id");
    json_value_t *rows = NULL;
    if (!stmt || db_stmt_query(stmt, &rows, 1, &table_id, 1, &tenant_id) != 0 || !rows) {
        if (stmt) db_stmt_close(stmt);
        json_free(rows);
        return arr;
    }
    db_stmt_close(stmt);
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        int chain_id = atoi(json_get_string(row, "id", "0"));
        json_value_t *obj = json_object();
        json_object_set(obj, "name", json_string(json_get_string(row, "name", "")));
        json_object_set(obj, "type", json_string(json_get_string(row, "type", "filter")));
        json_object_set(obj, "hook", json_string(json_get_string(row, "hook", "")));
        json_object_set(obj, "priority", json_number(atoi(json_get_string(row, "priority", "0"))));
        json_object_set(obj, "policy", json_string(json_get_string(row, "policy", "accept")));
        json_object_set(obj, "rules", export_rules(conn, chain_id, tenant_id));
        json_array_push(arr, obj);
    }
    json_free(rows);
    return arr;
}

int transfer_export_tenant(db_pool_t *pool, int tenant_id, json_value_t **doc_out) {
    if (doc_out) *doc_out = NULL;
    if (!pool || !doc_out) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,family,name FROM nft_tables WHERE tenant_id=? ORDER BY id");
    json_value_t *rows = NULL;
    if (!stmt || db_stmt_query(stmt, &rows, 1, &tenant_id) != 0 ||
        !rows || rows->type != JSON_ARRAY) {
        if (stmt) db_stmt_close(stmt);
        json_free(rows);
        db_pool_release(pool, conn);
        return -1;
    }
    db_stmt_close(stmt);

    json_value_t *doc = json_object();
    json_object_set(doc, "version", json_number(2));
    json_object_set(doc, "tenant_id", json_number(tenant_id));
    json_value_t *tables = json_array();
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        int table_id = atoi(json_get_string(row, "id", "0"));
        json_value_t *obj = json_object();
        json_object_set(obj, "family", json_string(json_get_string(row, "family", "inet")));
        json_object_set(obj, "name", json_string(json_get_string(row, "name", "")));
        json_object_set(obj, "sets", export_sets(conn, table_id, tenant_id));
        json_object_set(obj, "chains", export_chains(conn, table_id, tenant_id));
        json_array_push(tables, obj);
    }
    json_free(rows);
    db_pool_release(pool, conn);
    json_object_set(doc, "tables", tables);
    *doc_out = doc;
    return 0;
}

static int handle_export(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int tenant_id = req->session ? atoi(json_get_string(req->session, "tenant_id", "1")) : 1;

    const char *format = http_get_query_param(req->query, "format");
    if (format && strcmp(format, "nft") == 0) {
        char *script = nft_generate_from_db(pool, tenant_id);
        if (!script) return http_response_text(res, 500, "Config generation failed");
        int rc = http_response_text(res, 200, script);
        free(script);
        return rc;
    }
    if (format && strcmp(format, "dpi_policy") == 0) {
        /* DPI policy artifact (Milestone 1 split compilation): deterministic,
         * checksummed, same steering marks as the rendered nft script. */
        char *pj = NULL, *sha = NULL;
        if (nft_generate_dpi_policy(pool, tenant_id, &pj, &sha) != 0 || !pj) {
            free(pj); free(sha);
            return http_response_text(res, 500, "DPI policy generation failed");
        }
        char *perr = NULL;
        json_value_t *doc = json_parse(pj, strlen(pj), &perr);
        free(perr);
        free(pj);
        free(sha);
        if (!doc) return http_response_text(res, 500, "DPI policy serialization failed");
        /* http_response_json takes ownership of the document. */
        return http_response_json(res, 200, doc);
    }

    json_value_t *doc = NULL;
    if (transfer_export_tenant(pool, tenant_id, &doc) != 0)
        return http_response_text(res, 500, "DB query failed");
    return http_response_json(res, 200, doc);
}

/* ---------- import ---------- */

static int find_or_create_table(MYSQL *conn, int tenant_id, const char *family,
                                const char *name, int *out_id) {
    MYSQL_STMT *sel = db_prepare(conn,
        "SELECT id FROM nft_tables WHERE tenant_id=? AND family=? AND name=?");
    json_value_t *row = NULL;
    int id = 0;
    if (sel && db_stmt_query_single(sel, &row, 1, &tenant_id, 2, &family, 2, &name) == 0 &&
        row && row->type == JSON_OBJECT) {
        id = atoi(json_get_string(row, "id", "0"));
    }
    if (sel) db_stmt_close(sel);
    json_free(row);

    if (id == 0) {
        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO nft_tables (tenant_id,family,name) VALUES (?,?,?)");
        if (ins && db_stmt_exec(ins, 1, &tenant_id, 2, &family, 2, &name) == 0) {
            id = (int)mysql_stmt_insert_id(ins);
        }
        if (ins) db_stmt_close(ins);
    }
    *out_id = id;
    return id > 0 ? 0 : -1;
}

static int upsert_chain(MYSQL *conn, int table_id, json_value_t *chain, int *out_id) {
    const char *name = json_get_string(chain, "name", "");
    const char *type = json_get_string(chain, "type", "filter");
    const char *hook = json_get_string(chain, "hook", "");
    int priority = (int)json_get_number(chain, "priority", 0);
    const char *policy = json_get_string(chain, "policy", "accept");

    MYSQL_STMT *sel = db_prepare(conn, "SELECT id FROM nft_chains WHERE table_id=? AND name=?");
    json_value_t *row = NULL;
    int id = 0;
    if (sel && db_stmt_query_single(sel, &row, 1, &table_id, 2, &name) == 0 &&
        row && row->type == JSON_OBJECT) {
        id = atoi(json_get_string(row, "id", "0"));
    }
    if (sel) db_stmt_close(sel);
    json_free(row);

    if (id > 0) {
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE nft_chains SET type=?,hook=?,priority=?,policy=? WHERE id=?");
        if (upd) {
            if (db_stmt_exec(upd, 2, &type, 2, &hook, 1, &priority, 2, &policy, 1, &id) != 0) id = 0;
            db_stmt_close(upd);
        }
    } else {
        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO nft_chains (table_id,name,type,hook,priority,policy) VALUES (?,?,?,?,?,?)");
        if (ins && db_stmt_exec(ins, 1, &table_id, 2, &name, 2, &type,
                                2, &hook, 1, &priority, 2, &policy) == 0) {
            id = (int)mysql_stmt_insert_id(ins);
        }
        if (ins) db_stmt_close(ins);
    }
    *out_id = id;
    return id > 0 ? 0 : -1;
}

static int import_rules(MYSQL *conn, int chain_id, json_value_t *rules, int *count) {
    for (size_t i = 0; i < rules->data.array.count; i++) {
        json_value_t *rule = rules->data.array.items[i];
        int index = (int)json_get_number(rule, "index", (double)(i + 1));
        json_value_t *expr = json_object_get(rule, "expr");
        char *expr_text = (expr && expr->type != JSON_NULL) ? json_stringify(expr, 0) : strdup("null");
        if (!expr_text) return -1;
        const char *raw = json_get_string(rule, "expr_raw", NULL);
        const char *eraw = (raw && *raw) ? raw : NULL;
        const char *comment = json_get_string(rule, "comment", "");

        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO nft_rules (chain_id,index_in_chain,expr,expr_raw,expr_version,comment) "
            "VALUES (?,?,?,?,1,?)");
        int rc = -1;
        if (ins) rc = db_stmt_exec(ins, 1, &chain_id, 1, &index, 2, &expr_text,
                                   2, &eraw, 2, &comment);
        if (ins) db_stmt_close(ins);
        free(expr_text);
        if (rc != 0) return -1;
        (*count)++;
    }
    return 0;
}

int transfer_store_set_revision(MYSQL *conn, int set_id, int revision,
                                const char *name, const char *type,
                                const char *flags, int timeout,
                                const json_value_t *norm_elems,
                                int created_by, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    json_value_t *snap = json_object();
    if (!snap) { if (err && errcap) snprintf(err, errcap, "out of memory"); return -1; }
    json_object_set(snap, "name", json_string(name));
    json_object_set(snap, "type", json_string(type));
    json_object_set(snap, "flags", json_string(flags));
    json_object_set(snap, "timeout", timeout > 0 ? json_number(timeout) : json_null());
    json_value_t *elems = norm_elems ? json_clone(norm_elems) : json_array();
    if (!elems) {
        json_free(snap);
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return -1;
    }
    json_object_set(snap, "elements", elems);
    char *snap_text = json_stringify(snap, 0);
    json_free(snap);
    if (!snap_text) {
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return -1;
    }
    char checksum[65] = "";
    if (nftmc_sha256_hex(snap_text, strlen(snap_text), checksum, sizeof(checksum)) != 0) {
        free(snap_text);
        if (err && errcap) snprintf(err, errcap, "checksum failed");
        return -1;
    }
    char *checksum_p = checksum;
    MYSQL_STMT *rins = db_prepare(conn,
        "INSERT INTO nft_set_revisions (set_id,revision,snapshot,checksum,created_by) "
        "VALUES (?,?,?,?,?)");
    int rrc = -1;
    if (rins) {
        if (created_by > 0)
            rrc = db_stmt_exec(rins, 1, &set_id, 1, &revision, 2, &snap_text,
                               2, &checksum_p, 1, &created_by);
        else
            rrc = db_stmt_exec(rins, 1, &set_id, 1, &revision, 2, &snap_text,
                               2, &checksum_p, 0);
        db_stmt_close(rins);
    }
    free(snap_text);
    if (rrc != 0) {
        if (err && errcap) snprintf(err, errcap, "revision snapshot insert failed");
        return -1;
    }
    return 0;
}

static int import_sets(MYSQL *conn, int table_id, json_value_t *sets,
                       int created_by, int *count, char *err, size_t errcap) {
    for (size_t i = 0; sets && i < sets->data.array.count; i++) {
        json_value_t *set = sets->data.array.items[i];
        char serr[256] = "";
        char flags[NFT_SET_MAX_FLAGS_LEN + 1] = "";
        int timeout = 0;
        json_value_t *norm_elems = NULL;
        if (nft_set_validate_definition(set, &norm_elems, flags, sizeof(flags),
                                        &timeout, serr, sizeof(serr)) != 0) {
            snprintf(err, errcap, "set %zu: %.200s", i, serr);
            json_free(norm_elems);
            return -1;
        }
        const char *name = json_get_string(set, "name", "");
        /* Defense in depth: reserved system-set names never arrive via a
           transfer document (exports exclude them; tenants cannot create
           them). Reject rather than silently skip — a document carrying one
           is malformed or hostile. */
        if (nft_set_name_is_system(name)) {
            snprintf(err, errcap,
                     "set %zu: name \"%s\" is reserved for nftmc system-owned sets",
                     i, name);
            json_free(norm_elems);
            return -1;
        }
        const char *type = json_get_string(set, "type", "");
        char *flags_p = flags;

        MYSQL_STMT *sel = db_prepare(conn,
            "SELECT id,revision FROM nft_sets WHERE table_id=? AND name=?");
        json_value_t *row = NULL;
        int set_id = 0, rev = 0;
        if (sel && db_stmt_query_single(sel, &row, 1, &table_id, 2, &name) == 0 &&
            row && row->type == JSON_OBJECT) {
            set_id = atoi(json_get_string(row, "id", "0"));
            rev = atoi(json_get_string(row, "revision", "1"));
        }
        if (sel) db_stmt_close(sel);
        json_free(row);

        int new_rev = 0;
        if (set_id > 0) {
            new_rev = rev + 1;
            MYSQL_STMT *upd = db_prepare(conn,
                "UPDATE nft_sets SET type=?,flags=?,timeout_secs=?,revision=?,"
                "render_error=NULL WHERE id=?");
            int rc = -1;
            if (upd) {
                if (timeout > 0)
                    rc = db_stmt_exec(upd, 2, &type, 2, &flags_p, 1, &timeout,
                                      1, &new_rev, 1, &set_id);
                else
                    rc = db_stmt_exec(upd, 2, &type, 2, &flags_p, 0,
                                      1, &new_rev, 1, &set_id);
                db_stmt_close(upd);
            }
            if (rc != 0) { json_free(norm_elems); return -1; }
            MYSQL_STMT *del = db_prepare(conn, "DELETE FROM nft_set_elements WHERE set_id=?");
            int drc = -1;
            if (del) { drc = db_stmt_exec(del, 1, &set_id); db_stmt_close(del); }
            if (drc != 0) { json_free(norm_elems); return -1; }
        } else {
            new_rev = 1;
            MYSQL_STMT *ins = db_prepare(conn,
                "INSERT INTO nft_sets (table_id,name,type,flags,timeout_secs,revision) "
                "VALUES (?,?,?,?,?,?)");
            int rc = -1;
            if (ins) {
                if (timeout > 0)
                    rc = db_stmt_exec(ins, 1, &table_id, 2, &name, 2, &type,
                                      2, &flags_p, 1, &timeout, 1, &new_rev);
                else
                    rc = db_stmt_exec(ins, 1, &table_id, 2, &name, 2, &type,
                                      2, &flags_p, 0, 1, &new_rev);
                if (rc == 0) set_id = (int)mysql_stmt_insert_id(ins);
                db_stmt_close(ins);
            }
            if (rc != 0 || set_id <= 0) { json_free(norm_elems); return -1; }
        }

        for (size_t e = 0; norm_elems && e < norm_elems->data.array.count; e++) {
            json_value_t *eo = norm_elems->data.array.items[e];
            const char *value = json_get_string(eo, "value", "");
            int etimeout = (int)json_get_number(eo, "timeout", 0);
            MYSQL_STMT *eins = db_prepare(conn,
                "INSERT INTO nft_set_elements (set_id,elem_value,timeout_secs) "
                "VALUES (?,?,?)");
            int erc = -1;
            if (eins) {
                if (etimeout > 0)
                    erc = db_stmt_exec(eins, 1, &set_id, 2, &value, 1, &etimeout);
                else
                    erc = db_stmt_exec(eins, 1, &set_id, 2, &value, 0);
                db_stmt_close(eins);
            }
            if (erc != 0) { json_free(norm_elems); return -1; }
        }

        /* Immutable revision snapshot with checksum. */
        int rrc = transfer_store_set_revision(conn, set_id, new_rev, name, type,
                                              flags, timeout, norm_elems,
                                              created_by, err, errcap);
        json_free(norm_elems);
        if (rrc != 0) return -1;
        if (count) (*count)++;
    }
    return 0;
}

int transfer_import_tenant(db_pool_t *pool, int tenant_id, json_value_t *doc,
                           int replace, int created_by,
                           int *ntables_out, int *nchains_out, int *nrules_out,
                           int *nsets_out, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (ntables_out) *ntables_out = 0;
    if (nchains_out) *nchains_out = 0;
    if (nrules_out) *nrules_out = 0;
    if (nsets_out) *nsets_out = 0;
    if (transfer_validate_document(doc, err, errcap) != 0) return -1;

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        if (err && errcap) snprintf(err, errcap, "DB unavailable");
        return -1;
    }
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "Cannot start transaction");
        return -1;
    }

    int ntables = 0, nchains = 0, nrules = 0, nsets = 0;
    int ok = 1;
    if (replace) {
        MYSQL_STMT *del = db_prepare(conn, "DELETE FROM nft_tables WHERE tenant_id=?");
        if (!del || db_stmt_exec(del, 1, &tenant_id) != 0) ok = 0;
        if (del) db_stmt_close(del);
    }

    json_value_t *tables = json_object_get(doc, "tables");
    for (size_t i = 0; ok && i < tables->data.array.count; i++) {
        json_value_t *t = tables->data.array.items[i];
        const char *family = json_get_string(t, "family", "inet");
        const char *name = json_get_string(t, "name", "");
        int table_id = 0;
        if (find_or_create_table(conn, tenant_id, family, name, &table_id) != 0) { ok = 0; break; }
        ntables++;

        json_value_t *sets = json_object_get(t, "sets");
        if (sets && import_sets(conn, table_id, sets, created_by, &nsets,
                                err, errcap) != 0) {
            ok = 0;
            break;
        }

        json_value_t *chains = json_object_get(t, "chains");
        for (size_t c = 0; ok && chains && c < chains->data.array.count; c++) {
            json_value_t *chain = chains->data.array.items[c];
            int chain_id = 0;
            if (upsert_chain(conn, table_id, chain, &chain_id) != 0) { ok = 0; break; }
            nchains++;
            json_value_t *rules = json_object_get(chain, "rules");
            if (rules && import_rules(conn, chain_id, rules, &nrules) != 0) { ok = 0; break; }
        }
    }

    if (ok && db_commit(conn) == 0) {
        db_pool_release(pool, conn);
        if (ntables_out) *ntables_out = ntables;
        if (nchains_out) *nchains_out = nchains;
        if (nrules_out) *nrules_out = nrules;
        if (nsets_out) *nsets_out = nsets;
        return 0;
    }
    db_rollback(conn);
    db_pool_release(pool, conn);
    if (err && errcap && !err[0])
        snprintf(err, errcap, "Import failed, transaction rolled back");
    return -1;
}

static int handle_import(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    char err[256];
    if (transfer_validate_document(req->json, err, sizeof(err)) != 0) {
        return http_response_text(res, 400, err);
    }
    int replace = json_get_bool(req->json, "replace", 0);
    /* Two-person approval: an import (especially with replace=true) can wipe
       or overwrite the tenant's entire ruleset, so it is gateable like
       apply/restore. */
    if (approval_require(req, res, pool, "firewall.import", "firewall", "0", 0,
                         req->body ? req->body : "{}") != 0) return 0;
    int tenant_id = req->session ? atoi(json_get_string(req->session, "tenant_id", "1")) : 1;
    int uid = req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;

    int ntables = 0, nchains = 0, nrules = 0, nsets = 0;
    if (transfer_import_tenant(pool, tenant_id, req->json, replace, uid,
                               &ntables, &nchains, &nrules, &nsets,
                               err, sizeof(err)) != 0) {
        return http_response_text(res, 500, err[0] ? err : "Import failed, transaction rolled back");
    }
    json_value_t *obj = json_object();
    json_object_set(obj, "success", json_bool(1));
    json_object_set(obj, "replaced", json_bool(replace));
    json_object_set(obj, "tables", json_number(ntables));
    json_object_set(obj, "chains", json_number(nchains));
    json_object_set(obj, "rules", json_number(nrules));
    json_object_set(obj, "sets", json_number(nsets));
    return http_response_json(res, 200, obj);
}

int firewall_register_transfer_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/firewall/export", handle_export, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/import", handle_import, pool);
    return 0;
}
