/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_TERMINAL_H
#define NFTMC_TERMINAL_H

#include "nftmc_http.h"
#include "nftmc_db.h"
#include <sys/types.h>

int terminal_register_routes(http_server_t *srv, db_pool_t *pool);
int terminal_init(db_pool_t *pool);
void terminal_shutdown(void);

/* Runtime limits (read from api.conf by main.c). */
void terminal_configure(int max_total, int max_per_user, int idle_seconds);
int terminal_idle_seconds(void);

/* Shared by the local terminal and the cluster terminal proxy. */
int terminal_try_acquire(int user_id);
void terminal_release(int user_id);
long long terminal_session_open(db_pool_t *pool, http_request_t *req, int server_id);
void terminal_session_close(db_pool_t *pool, long long session_id,
                            unsigned long long bytes_in, unsigned long long bytes_out,
                            const char *status, const char *reason);

/*
 * Active-session tracking for graceful shutdown. Handlers register after a
 * successful acquire and unregister before release. Shutdown only wakes
 * sessions (shutdown()/signal); handlers still own close/waitpid/release.
 */
int terminal_session_register_local(int client_fd, int master_fd, pid_t child);
void terminal_session_unregister_local(int slot);
int terminal_session_register_remote(int client_fd, int node_fd);
void terminal_session_update_remote_node(int slot, int node_fd);
void terminal_session_unregister_remote(int slot);

#endif
