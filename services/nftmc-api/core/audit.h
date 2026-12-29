/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_AUDIT_H
#define NFTMC_AUDIT_H

#include <stddef.h>
#include "nftmc_db.h"
#include "nftmc_http.h"

/* 1 for mutating methods (POST/PUT/PATCH/DELETE) plus terminal WebSocket
   opens (security-relevant reads). */
int audit_should_log(const char *method, const char *path);

/* Derive audit fields from method+path (pure). */
void audit_describe(const char *method, const char *path,
                    char *action, size_t action_cap,
                    char *target_type, size_t type_cap,
                    char *target_id, size_t id_cap);

/* X-Real-IP from local nginx, or "local" (thread-local buffer). */
const char *request_client_ip(http_request_t *req);

/* http audit hook (user_data = db_pool_t*). */
void audit_request(http_request_t *req, int status, const char *response_body, void *user_data);

/*
 * System-originated event (no user session): tenant 1, user_id NULL, hash
 * chain maintained like every other entry. Used by the DPI bridge for
 * quarantine insertions into the system-owned sets (ROADMAP-2.0 M2).
 * `diff` stays caller-owned.
 */
void audit_system_event(db_pool_t *pool, const char *action,
                        const char *target_type, const char *target_id,
                        const char *ip, json_value_t *diff);

/* Login attempts are audited explicitly (no session exists yet). */
void audit_login_attempt(db_pool_t *pool, http_request_t *req, const char *username,
                         int user_id, int tenant_id, int status);

/*
 * Hash-chain helpers (v1.0.0). audit_row_hash() is pure and deterministic so
 * it can be unit tested; audit_write() maintains the chain on every insert and
 * audit_backfill() chains pre-existing rows.
 */
void audit_row_hash(const char *prev_hash, long long id, int tenant_id,
                    int user_id, const char *action, const char *target_type,
                    const char *target_id, const char *ip, const char *diff,
                    const char *created_at, char *out, size_t cap);

/* Chain every audit_log row whose row_hash is NULL, in id order. Returns 0 on
   success, -1 with err. */
int audit_backfill(db_pool_t *pool, char *err, size_t errcap);

/*
 * Export a tenant's hash-chained audit rows as JSONL or CSV and sign the exact
 * export bytes with the on-host Ed25519 key (/etc/nftmc/audit-signing.key).
 * *out_text / *out_sig_b64 are malloc'd (caller frees). Returns 0 on success.
 */
int audit_export(db_pool_t *pool, int tenant_id, const char *format,
                 char **out_text, size_t *out_len, char **out_sig_b64,
                 char *err, size_t errcap);

/*
 * Verify a detached Ed25519 signature over an audit export file, and (for
 * JSONL) re-check the hash chain. Returns 0 when valid, -1 with err.
 */
int audit_verify_file(const char *export_path, const char *sig_path,
                      const char *pub_path, char *err, size_t errcap);

#endif
