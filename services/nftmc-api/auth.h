/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_AUTH_H
#define NFTMC_AUTH_H

#include "nftmc_db.h"
#include "nftmc_http.h"
#include "nftmc_json.h"

/* Global request guard (public paths: /health, /auth/login). */
int auth_guard(http_request_t *req, void *user_data);

/* Client-certificate login is only honoured when explicitly enabled. */
void auth_set_mtls_enabled(int enabled);
int auth_verify_client_cert(db_pool_t *pool, const char *fingerprint, json_value_t **session);

int auth_verify_token(db_pool_t *pool, const char *token, json_value_t **session);
int auth_create_session(db_pool_t *pool, int user_id, int tenant_id, const char *token, int ttl_hours);
void auth_delete_session(db_pool_t *pool, const char *token);

/*
 * Password login: verifies the stored PBKDF2 hash (and TOTP code when MFA is
 * enabled) and creates a session. Returns 0 on success, -1 on bad credentials,
 * -2 when an MFA code is required.
 */
int auth_login(db_pool_t *pool, const char *username, const char *password,
               const char *code, const char *ip, const char *user_agent,
               json_value_t **out);

/* Counters exposed through /api/v1/metrics. */
unsigned long auth_metric_login_failures(void);
unsigned long auth_metric_login_rate_limited(void);
unsigned long auth_metric_cert_logins(void);

/* HTTP handlers */
int handle_auth_login(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_logout(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_logout_all(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_me(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_sessions(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_session_revoke(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_mfa_status(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_mfa_setup(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_mfa_activate(http_request_t *req, http_response_t *res, void *ud);
int handle_auth_mfa_disable(http_request_t *req, http_response_t *res, void *ud);

#endif
