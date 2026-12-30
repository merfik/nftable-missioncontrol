/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DB_H
#define NFTMC_DB_H

#include <mysql.h>
#include "nftmc_json.h"

typedef struct db_pool db_pool_t;

db_pool_t *db_pool_create(const char *socket_path, const char *database, int pool_size);
void db_pool_destroy(db_pool_t *pool);
MYSQL *db_pool_acquire(db_pool_t *pool);
void db_pool_release(db_pool_t *pool, MYSQL *conn);

int db_exec(MYSQL *conn, const char *query, ...);
int db_query(MYSQL *conn, const char *query, json_value_t **result, ...);
int db_query_single(MYSQL *conn, const char *query, json_value_t **result, ...);

MYSQL_STMT *db_prepare(MYSQL *conn, const char *query);
int db_stmt_exec(MYSQL_STMT *stmt, ...);
/* Variadic binding triples: 0 (SQL NULL), 1,int*, 2,char* (pass the string,
 * not &string), 3,long long*. Integer columns (ids, tenant_id, ...) must use
 * 1 or 3, never 2: type 2 calls strlen on the argument as a char *. */
int db_stmt_query(MYSQL_STMT *stmt, json_value_t **result, ...);
int db_stmt_query_single(MYSQL_STMT *stmt, json_value_t **result, ...);
void db_stmt_close(MYSQL_STMT *stmt);

json_value_t *db_row_to_json(MYSQL_ROW row, MYSQL_FIELD *fields, unsigned int field_count);
json_value_t *db_result_to_json(MYSQL_RES *result);

int db_begin(MYSQL *conn);
int db_commit(MYSQL *conn);
int db_rollback(MYSQL *conn);

#endif
