/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "transfer.h"
#include "ast.h"
#include "approval.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char *nft_generate_from_db(db_pool_t *pool, int tenant_id);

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
    if (!version || version->type != JSON_NUMBER || (int)version->data.number != 1) {
        snprintf(err, errcap, "unsupported or missing version (expected 1)");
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
    if (!stmt || db_stmt_query(stmt, &rows, 2, &chain_id, 1, &tenant_id) != 0 || !rows) {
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

static json_value_t *export_chains(MYSQL *conn, int table_id, int tenant_id) {
    json_value_t *arr = json_array();
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT c.id,c.name,c.type,c.hook,c.priority,c.policy FROM nft_chains c "
        "JOIN nft_tables t ON t.id=c.table_id "
        "WHERE c.table_id=? AND t.tenant_id=? ORDER BY c.id");
    json_value_t *rows = NULL;
    if (!stmt || db_stmt_query(stmt, &rows, 2, &table_id, 1, &tenant_id) != 0 || !rows) {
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

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,family,name FROM nft_tables WHERE tenant_id=? ORDER BY id");
    json_value_t *rows = NULL;
    if (!stmt || db_stmt_query(stmt, &rows, 1, &tenant_id) != 0 || !rows) {
        if (stmt) db_stmt_close(stmt);
        json_free(rows);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB query failed");
    }
    db_stmt_close(stmt);

    json_value_t *doc = json_object();
    json_object_set(doc, "version", json_number(1));
    json_object_set(doc, "tenant_id", json_number(tenant_id));
    json_value_t *tables = json_array();
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *row = rows->data.array.items[i];
        int table_id = atoi(json_get_string(row, "id", "0"));
        json_value_t *obj = json_object();
        json_object_set(obj, "family", json_string(json_get_string(row, "family", "inet")));
        json_object_set(obj, "name", json_string(json_get_string(row, "name", "")));
        json_object_set(obj, "chains", export_chains(conn, table_id, tenant_id));
        json_array_push(tables, obj);
    }
    json_free(rows);
    db_pool_release(pool, conn);
    json_object_set(doc, "tables", tables);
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

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    if (db_begin(conn) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot start transaction");
    }

    int ntables = 0, nchains = 0, nrules = 0;
    int ok = 1;
    if (replace) {
        MYSQL_STMT *del = db_prepare(conn, "DELETE FROM nft_tables WHERE tenant_id=?");
        if (!del || db_stmt_exec(del, 1, &tenant_id) != 0) ok = 0;
        if (del) db_stmt_close(del);
    }

    json_value_t *tables = json_object_get(req->json, "tables");
    for (size_t i = 0; ok && i < tables->data.array.count; i++) {
        json_value_t *t = tables->data.array.items[i];
        const char *family = json_get_string(t, "family", "inet");
        const char *name = json_get_string(t, "name", "");
        int table_id = 0;
        if (find_or_create_table(conn, tenant_id, family, name, &table_id) != 0) { ok = 0; break; }
        ntables++;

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
        json_value_t *obj = json_object();
        json_object_set(obj, "success", json_bool(1));
        json_object_set(obj, "replaced", json_bool(replace));
        json_object_set(obj, "tables", json_number(ntables));
        json_object_set(obj, "chains", json_number(nchains));
        json_object_set(obj, "rules", json_number(nrules));
        return http_response_json(res, 200, obj);
    }
    db_rollback(conn);
    db_pool_release(pool, conn);
    return http_response_text(res, 500, "Import failed, transaction rolled back");
}

int firewall_register_transfer_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/firewall/export", handle_export, pool);
    http_server_add_route(srv, "POST", "/api/v1/firewall/import", handle_import, pool);
    return 0;
}
