/* SPDX-License-Identifier: MIT */
#include "replication.h"
#include "nftmc_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *first_field(json_value_t *rows, const char *a, const char *b) {
    if (!rows || rows->type != JSON_ARRAY || rows->data.array.count == 0) return NULL;
    json_value_t *row = rows->data.array.items[0];
    const char *v = json_get_string(row, a, NULL);
    if (!v && b) v = json_get_string(row, b, NULL);
    return v;
}

static int handle_status(http_request_t *req, http_response_t *res, void *ud) {
    (void)req;
    db_pool_t *pool = ud;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");

    json_value_t *obj = json_object();
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT @@server_id AS server_id, @@read_only AS read_only, "
        "@@log_bin AS log_bin, @@binlog_format AS binlog_format, "
        "@@gtid_binlog_pos AS gtid_binlog_pos, @@gtid_slave_pos AS gtid_slave_pos");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc == 0 && row && row->type == JSON_OBJECT) {
        json_object_set(obj, "server_id", json_string(json_get_string(row, "server_id", "")));
        json_object_set(obj, "read_only", json_string(json_get_string(row, "read_only", "")));
        json_object_set(obj, "log_bin", json_string(json_get_string(row, "log_bin", "")));
        json_object_set(obj, "binlog_format", json_string(json_get_string(row, "binlog_format", "")));
        json_object_set(obj, "gtid_binlog_pos", json_string(json_get_string(row, "gtid_binlog_pos", "")));
        json_object_set(obj, "gtid_slave_pos", json_string(json_get_string(row, "gtid_slave_pos", "")));
    }
    json_free(row);

    json_value_t *master = NULL;
    json_value_t *replica = NULL;
    if (db_query(conn, "SHOW MASTER STATUS", &master) != 0) { json_free(master); master = NULL; }
    if (db_query(conn, "SHOW REPLICA STATUS", &replica) != 0) { json_free(replica); replica = NULL; }
    db_pool_release(pool, conn);

    const char *log_bin = json_get_string(obj, "log_bin", "0");
    const char *role = "standalone";
    if (replica && replica->type == JSON_ARRAY && replica->data.array.count > 0) role = "standby";
    else if (strcmp(log_bin, "1") == 0) role = "primary";
    json_object_set(obj, "role", json_string(role));

    const char *io = first_field(replica, "Replica_IO_Running", "Slave_IO_Running");
    const char *sql = first_field(replica, "Replica_SQL_Running", "Slave_SQL_Running");
    const char *lag = first_field(replica, "Seconds_Behind_Master", "Seconds_Behind_Source");
    json_object_set(obj, "replica_io_running", json_string(io ? io : ""));
    json_object_set(obj, "replica_sql_running", json_string(sql ? sql : ""));
    if (lag) json_object_set(obj, "seconds_behind_master", json_number(atof(lag)));
    else json_object_set(obj, "seconds_behind_master", json_null());
    json_object_set(obj, "master", master ? master : json_array());
    json_object_set(obj, "replica", replica ? replica : json_array());
    return http_response_json(res, 200, obj);
}

int replication_register_routes(http_server_t *srv, db_pool_t *pool) {
    http_server_add_route(srv, "GET", "/api/v1/replication/status", handle_status, pool);
    return 0;
}

int replication_init(db_pool_t *pool) {
    (void)pool;
    return 0;
}

void replication_shutdown(void) {
}
