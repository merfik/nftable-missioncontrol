/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "nftmc_db.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <pthread.h>
#include <fcntl.h>

/* Upper bound for a single fetched text/JSON column (set snapshots). */
#define DB_MAX_COLUMN_BYTES (64UL * 1024UL * 1024UL)

struct db_pool {
    MYSQL **conns;
    int *in_use;
    int size;
    char *socket_path;
    char *database;
    pthread_mutex_t mutex;
};

static MYSQL *db_create_conn(const char *socket_path, const char *database) {
    MYSQL *conn = mysql_init(NULL);
    if (!conn) return NULL;
    my_bool reconnect = 1;
    mysql_options(conn, MYSQL_OPT_RECONNECT, &reconnect);
    /* No CLIENT_MULTI_STATEMENTS: stacked queries must never be possible,
       even if some future code path interpolates SQL. */
    if (!mysql_real_connect(conn, NULL, NULL, NULL, database, 0, socket_path, 0)) {
        fprintf(stderr, "DB connect failed: %s\n", mysql_error(conn));
        mysql_close(conn);
        return NULL;
    }
    /* Do not leak DB sockets into a forked PTY shell. */
    int sock = mysql_get_socket(conn);
    if (sock >= 0) (void)fcntl(sock, F_SETFD, FD_CLOEXEC);
    return conn;
}

db_pool_t *db_pool_create(const char *socket_path, const char *database, int pool_size) {
    db_pool_t *pool = calloc(1, sizeof(db_pool_t));
    pool->size = pool_size;
    pool->socket_path = strdup(socket_path);
    pool->database = strdup(database);
    pool->conns = calloc(pool_size, sizeof(MYSQL*));
    pool->in_use = calloc(pool_size, sizeof(int));
    pthread_mutex_init(&pool->mutex, NULL);
    
    for (int i = 0; i < pool_size; i++) {
        pool->conns[i] = db_create_conn(socket_path, database);
        if (!pool->conns[i]) {
            db_pool_destroy(pool);
            return NULL;
        }
    }
    return pool;
}

void db_pool_destroy(db_pool_t *pool) {
    if (!pool) return;
    for (int i = 0; i < pool->size; i++) {
        if (pool->conns[i]) mysql_close(pool->conns[i]);
    }
    free(pool->conns);
    free(pool->in_use);
    free(pool->socket_path);
    free(pool->database);
    pthread_mutex_destroy(&pool->mutex);
    free(pool);
}

MYSQL *db_pool_acquire(db_pool_t *pool) {
    pthread_mutex_lock(&pool->mutex);
    for (int i = 0; i < pool->size; i++) {
        if (!pool->in_use[i]) {
            pool->in_use[i] = 1;
            MYSQL *conn = pool->conns[i];
            if (mysql_ping(conn)) {
                mysql_close(conn);
                conn = db_create_conn(pool->socket_path, pool->database);
                pool->conns[i] = conn;
            }
            pthread_mutex_unlock(&pool->mutex);
            return conn;
        }
    }
    pthread_mutex_unlock(&pool->mutex);
    return NULL;
}

void db_pool_release(db_pool_t *pool, MYSQL *conn) {
    pthread_mutex_lock(&pool->mutex);
    for (int i = 0; i < pool->size; i++) {
        if (pool->conns[i] == conn) {
            pool->in_use[i] = 0;
            break;
        }
    }
    pthread_mutex_unlock(&pool->mutex);
}

static char *format_query(const char *query, va_list args) {
    va_list args_copy;
    va_copy(args_copy, args);
    int len = vsnprintf(NULL, 0, query, args_copy);
    va_end(args_copy);
    char *buf = malloc(len + 1);
    vsnprintf(buf, len + 1, query, args);
    return buf;
}

int db_exec(MYSQL *conn, const char *query, ...) {
    va_list args;
    va_start(args, query);
    char *sql = format_query(query, args);
    va_end(args);
    int ret = mysql_query(conn, sql);
    free(sql);
    if (ret) fprintf(stderr, "DB exec failed: %s\n", mysql_error(conn));
    return ret;
}

int db_query(MYSQL *conn, const char *query, json_value_t **result, ...) {
    va_list args;
    va_start(args, result);
    char *sql = format_query(query, args);
    va_end(args);
    int ret = mysql_query(conn, sql);
    free(sql);
    if (ret) { fprintf(stderr, "DB query failed: %s\n", mysql_error(conn)); if(result)*result=json_array(); return -1; }
    MYSQL_RES *res = mysql_store_result(conn);
    if (!res) { fprintf(stderr, "DB store result failed: %s\n", mysql_error(conn)); if(result)*result=json_array(); return -1; }
    *result = db_result_to_json(res);
    mysql_free_result(res);
    return 0;
}

int db_query_single(MYSQL *conn, const char *query, json_value_t **result, ...) {
    va_list args;
    va_start(args, result);
    char *sql = format_query(query, args);
    va_end(args);
    int ret = mysql_query(conn, sql);
    free(sql);
    if (ret) { fprintf(stderr, "DB query failed: %s\n", mysql_error(conn)); if(result)*result=json_array(); return -1; }
    MYSQL_RES *res = mysql_store_result(conn);
    if (!res) { fprintf(stderr, "DB store result failed: %s\n", mysql_error(conn)); if(result)*result=json_array(); return -1; }
    MYSQL_ROW row = mysql_fetch_row(res);
    if (row) {
        *result = db_row_to_json(row, mysql_fetch_fields(res), mysql_num_fields(res));
    } else {
        *result = json_null();
    }
    mysql_free_result(res);
    return 0;
}

MYSQL_STMT *db_prepare(MYSQL *conn, const char *query) {
    MYSQL_STMT *stmt = mysql_stmt_init(conn);
    if (!stmt) return NULL;
    if (mysql_stmt_prepare(stmt, query, strlen(query))) {
        fprintf(stderr, "DB prepare failed: %s\n", mysql_stmt_error(stmt));
        mysql_stmt_close(stmt);
        return NULL;
    }
    return stmt;
}

static int bind_param(MYSQL_BIND *bind, my_bool *nulls, int idx, va_list *args) {
    memset(&bind[idx], 0, sizeof(MYSQL_BIND));
    int type = va_arg(*args, int);
    if (type == 0) { // NULL
        bind[idx].buffer_type = MYSQL_TYPE_NULL;
        nulls[idx] = 1;
        bind[idx].is_null = &nulls[idx];
        return 0;
    }
    nulls[idx] = 0;
    bind[idx].is_null = &nulls[idx];
    switch (type) {
        case 1: { // int
            int *val = va_arg(*args, int*);
            bind[idx].buffer_type = MYSQL_TYPE_LONG;
            bind[idx].buffer = val;
            break; }
        case 2: { // string (callers pass the char* directly, never &array)
            char *val = va_arg(*args, char*);
            if (val == NULL) {
                bind[idx].buffer_type = MYSQL_TYPE_NULL;
                nulls[idx] = 1;
            } else {
                bind[idx].buffer_type = MYSQL_TYPE_STRING;
                bind[idx].buffer = val;
                bind[idx].buffer_length = (unsigned long)strlen(val);
            }
            break; }
        case 3: { // long long
            long long *val = va_arg(*args, long long*);
            bind[idx].buffer_type = MYSQL_TYPE_LONGLONG;
            bind[idx].buffer = val;
            break; }
        default: return -1;
    }
    return 0;
}

int db_stmt_exec(MYSQL_STMT *stmt, ...) {
    int param_count = mysql_stmt_param_count(stmt);
    if (param_count == 0) {
        if (mysql_stmt_execute(stmt)) {
            fprintf(stderr, "DB stmt exec failed: %s\n", mysql_stmt_error(stmt));
            return -1;
        }
        return 0;
    }
    MYSQL_BIND *bind = calloc(param_count, sizeof(MYSQL_BIND));
    my_bool *nulls = calloc(param_count, sizeof(my_bool));
    va_list args;
    va_start(args, stmt);
    for (int i = 0; i < param_count; i++) {
        if (bind_param(bind, nulls, i, &args) != 0) {
            va_end(args);
            free(bind);
            free(nulls);
            return -1;
        }
    }
    va_end(args);
    if (mysql_stmt_bind_param(stmt, bind)) {
        fprintf(stderr, "DB bind param failed: %s\n", mysql_stmt_error(stmt));
        free(bind);
        free(nulls);
        return -1;
    }
    int ret = mysql_stmt_execute(stmt);
    free(bind);
    free(nulls);
    if (ret) fprintf(stderr, "DB stmt exec failed: %s\n", mysql_stmt_error(stmt));
    return ret ? -1 : 0;
}

static int db_stmt_query_va(MYSQL_STMT *stmt, json_value_t **result, va_list args) {
    if (!stmt || !result) return -1;
    *result = NULL;

    int param_count = mysql_stmt_param_count(stmt);
    MYSQL_BIND *bind = param_count > 0 ? calloc((size_t)param_count, sizeof(MYSQL_BIND)) : NULL;
    my_bool *nulls = param_count > 0 ? calloc((size_t)param_count, sizeof(my_bool)) : NULL;
    if (param_count > 0) {
        va_list ap;
        va_copy(ap, args);
        for (int i = 0; i < param_count; i++) {
            if (bind_param(bind, nulls, i, &ap) != 0) {
                va_end(ap);
                free(bind);
                free(nulls);
                return -1;
            }
        }
        va_end(ap);
        if (mysql_stmt_bind_param(stmt, bind)) {
            fprintf(stderr, "DB bind param failed: %s\n", mysql_stmt_error(stmt));
            free(bind);
            free(nulls);
            return -1;
        }
    }
    int exec_ret = mysql_stmt_execute(stmt);
    free(bind);
    free(nulls);
    if (exec_ret) {
        fprintf(stderr, "DB stmt query failed: %s\n", mysql_stmt_error(stmt));
        return -1;
    }

    MYSQL_RES *meta = mysql_stmt_result_metadata(stmt);
    if (!meta) {
        *result = json_array();
        return 0;
    }
    unsigned int field_count = mysql_num_fields(meta);
    MYSQL_FIELD *fields = mysql_fetch_fields(meta);
    MYSQL_BIND *out_bind = calloc(field_count, sizeof(MYSQL_BIND));
    char **buffers = calloc(field_count, sizeof(char *));
    unsigned long *lengths = calloc(field_count, sizeof(unsigned long));
    my_bool *is_null = calloc(field_count, sizeof(my_bool));
    my_bool *errors = calloc(field_count, sizeof(my_bool));
    if (!out_bind || !buffers || !lengths || !is_null || !errors) {
        fprintf(stderr, "DB result bind allocation failed\n");
        for (unsigned int i = 0; i < field_count; i++) free(buffers ? buffers[i] : NULL);
        free(buffers); free(lengths); free(is_null); free(errors); free(out_bind);
        mysql_free_result(meta);
        return -1;
    }

    for (unsigned int i = 0; i < field_count; i++) {
        buffers[i] = malloc(65536);
        if (!buffers[i]) { /* handled by cleanup below */ }
        out_bind[i].buffer_type = MYSQL_TYPE_STRING; /* uniform text conversion */
        out_bind[i].buffer = buffers[i];
        out_bind[i].buffer_length = 65536;
        out_bind[i].length = &lengths[i];
        out_bind[i].is_null = &is_null[i];
        out_bind[i].error = &errors[i];
    }
    if (mysql_stmt_bind_result(stmt, out_bind)) {
        fprintf(stderr, "DB bind result failed: %s\n", mysql_stmt_error(stmt));
        for (unsigned int i = 0; i < field_count; i++) free(buffers[i]);
        free(buffers); free(lengths); free(is_null); free(errors); free(out_bind);
        mysql_free_result(meta);
        return -1;
    }
    if (mysql_stmt_store_result(stmt)) {
        fprintf(stderr, "DB store result failed: %s\n", mysql_stmt_error(stmt));
        mysql_stmt_free_result(stmt);
        for (unsigned int i = 0; i < field_count; i++) free(buffers[i]);
        free(buffers); free(lengths); free(is_null); free(errors); free(out_bind);
        mysql_free_result(meta);
        return -1;
    }

    json_value_t *arr = json_array();
    int fetch;
    int failed = 0;
    while ((fetch = mysql_stmt_fetch(stmt)) == 0 ||
           fetch == MYSQL_DATA_TRUNCATED) {
        json_value_t *obj = json_object();
        for (unsigned int i = 0; i < field_count; i++) {
            const char *name = fields[i].name ? fields[i].name : "col";
            if (is_null[i] || !buffers[i]) {
                json_object_set(obj, name, json_null());
                continue;
            }
            /*
             * Columns up to 64 KiB use the fixed bind buffers. Larger values
             * (template payloads, rollout snapshots, set revisions) are
             * fetched on demand with mysql_stmt_fetch_column() so sets with
             * many elements round-trip instead of failing as truncated.
             */
            unsigned long total = lengths[i];
            if (total < 65536) {
                size_t len = (size_t)total;
                buffers[i][len] = '\0';
                json_object_set(obj, name, json_string(buffers[i]));
                continue;
            }
            if (total > DB_MAX_COLUMN_BYTES) {
                fprintf(stderr,
                        "DB fetch failed: column '%s' exceeds %lu byte limit\n",
                        name, (unsigned long)DB_MAX_COLUMN_BYTES);
                failed = 1;
                break;
            }
            char *full = malloc((size_t)total + 1);
            if (!full) { failed = 1; break; }
            MYSQL_BIND col;
            memset(&col, 0, sizeof(col));
            unsigned long copied = 0;
            my_bool col_null = 0;
            col.buffer_type = MYSQL_TYPE_STRING;
            col.buffer = full;
            col.buffer_length = total + 1;
            col.length = &copied;
            col.is_null = &col_null;
            if (mysql_stmt_fetch_column(stmt, &col, i, 0) != 0) {
                fprintf(stderr, "DB fetch failed: %s\n", mysql_stmt_error(stmt));
                free(full);
                failed = 1;
                break;
            }
            full[total] = '\0';
            json_object_set(obj, name, json_string(full));
            free(full);
        }
        if (failed) {
            json_free(obj);
            break;
        }
        json_array_push(arr, obj);
    }
    /* Fetch errors must fail loudly: callers (e.g. the nft ruleset generator)
       would otherwise deploy a partial config. MYSQL_NO_DATA (100) is the
       normal end-of-results return, not an error: testing `fetch != 0` here
       discarded every completed result set and made all prepared SELECTs
       fail (login included). */
    if (failed || fetch != MYSQL_NO_DATA) {
        const char *why = failed ? "unable to fetch complete column value"
                                 : mysql_stmt_error(stmt);
        fprintf(stderr, "DB fetch failed: %s\n", why);
        json_free(arr);
        mysql_stmt_free_result(stmt);
        for (unsigned int i = 0; i < field_count; i++) free(buffers[i]);
        free(buffers); free(lengths); free(is_null); free(errors); free(out_bind);
        mysql_free_result(meta);
        return -1;
    }
    mysql_stmt_free_result(stmt);
    for (unsigned int i = 0; i < field_count; i++) free(buffers[i]);
    free(buffers);
    free(lengths);
    free(is_null);
    free(errors);
    free(out_bind);
    mysql_free_result(meta);

    *result = arr;
    return 0;
}

int db_stmt_query(MYSQL_STMT *stmt, json_value_t **result, ...) {
    va_list args;
    va_start(args, result);
    int rc = db_stmt_query_va(stmt, result, args);
    va_end(args);
    return rc;
}

int db_stmt_query_single(MYSQL_STMT *stmt, json_value_t **result, ...) {
    if (!result) return -1;
    *result = NULL;
    json_value_t *arr = NULL;
    va_list args;
    va_start(args, result);
    int rc = db_stmt_query_va(stmt, &arr, args);
    va_end(args);
    if (rc != 0) { json_free(arr); return rc; }
    if (arr && arr->type == JSON_ARRAY && arr->data.array.count > 0) {
        json_value_t *item = arr->data.array.items[0];
        arr->data.array.items[0] = NULL;
        json_free(arr);
        *result = item;
    } else {
        json_free(arr);
        *result = json_null();
    }
    return 0;
}

void db_stmt_close(MYSQL_STMT *stmt) {
    if (stmt) mysql_stmt_close(stmt);
}

json_value_t *db_row_to_json(MYSQL_ROW row, MYSQL_FIELD *fields, unsigned int field_count) {
    json_value_t *obj = json_object();
    for (unsigned int i = 0; i < field_count; i++) {
        if (row[i]) json_object_set(obj, fields[i].name, json_string(row[i]));
        else json_object_set(obj, fields[i].name, json_null());
    }
    return obj;
}

json_value_t *db_result_to_json(MYSQL_RES *result) {
    json_value_t *arr = json_array();
    MYSQL_ROW row;
    MYSQL_FIELD *fields = mysql_fetch_fields(result);
    unsigned int field_count = mysql_num_fields(result);
    while ((row = mysql_fetch_row(result))) {
        json_array_push(arr, db_row_to_json(row, fields, field_count));
    }
    return arr;
}

int db_begin(MYSQL *conn) { return mysql_query(conn, "START TRANSACTION"); }
int db_commit(MYSQL *conn) { return mysql_query(conn, "COMMIT"); }
int db_rollback(MYSQL *conn) { return mysql_query(conn, "ROLLBACK"); }
