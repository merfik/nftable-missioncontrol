/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "auth.h"
#include "audit.h"
#include "ratelimit.h"
#include "nftmc_password.h"
#include "nftmc_totp.h"
#include "nftmc_sha256.h"
#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define SESSION_TTL_HOURS 24

static int g_mtls_enabled = 0;
/* Bounded, fixed-size login failure table shared by request workers. */
static rate_limiter_t g_login_limiter;
/* Per-account failure table: stops an attacker from locking out all IPs
   while brute-forcing one username, and stops one username from being
   brute-forced from many IPs. */
static rate_limiter_t g_login_limiter_user;
static pthread_mutex_t g_login_mutex = PTHREAD_MUTEX_INITIALIZER;
static _Atomic unsigned long g_login_failures = 0;
static _Atomic unsigned long g_login_rate_limited = 0;
static _Atomic unsigned long g_cert_logins = 0;

unsigned long auth_metric_login_failures(void) {
    return atomic_load_explicit(&g_login_failures, memory_order_relaxed);
}
unsigned long auth_metric_login_rate_limited(void) {
    return atomic_load_explicit(&g_login_rate_limited, memory_order_relaxed);
}
unsigned long auth_metric_cert_logins(void) {
    return atomic_load_explicit(&g_cert_logins, memory_order_relaxed);
}

void auth_set_mtls_enabled(int enabled) {
    g_mtls_enabled = enabled ? 1 : 0;
}

static void random_token(char *out, size_t cap) {
    if (cap < 65) { if (cap) out[0] = '\0'; return; }
    unsigned char raw[32];
    if (nftmc_random_bytes(raw, sizeof(raw)) != 0) { out[0] = '\0'; return; }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(raw); i++) {
        out[i * 2] = hex[raw[i] >> 4];
        out[i * 2 + 1] = hex[raw[i] & 0x0f];
    }
    out[64] = '\0';
}

/* Hash a bearer token before it is stored or compared, so the database never
   holds a plaintext session token. Returns 0 on success. */
static int hash_token(const char *token, char *out, size_t cap) {
    if (!token || !out || cap < 65) return -1;
    return nftmc_sha256_hex(token, strlen(token), out, cap);
}

/* Return a short, non-reversible prefix of a token hash for display. */
static void token_prefix(const char *token_hash, char *out, size_t cap) {
    if (!token_hash || !out || cap == 0) { if (cap) out[0] = '\0'; return; }
    size_t n = strlen(token_hash);
    if (n < 8) { snprintf(out, cap, "%s", token_hash); return; }
    snprintf(out, cap, "%.*s…", 8, token_hash);
}

int auth_verify_token(db_pool_t *pool, const char *token, json_value_t **session) {
    if (!token || !session) return -1;
    *session = NULL;
    char token_hash[65];
    if (hash_token(token, token_hash, sizeof(token_hash)) != 0) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT s.id, s.user_id, s.tenant_id, u.username, u.role "
        "FROM sessions s JOIN users u ON u.id=s.user_id "
        "WHERE s.id=? AND s.expires_at > NOW()");
    json_value_t *result = NULL;
    /* bind_param expects char**; use a char* so &tok is char** (not char(*)[N]). */
    char *tok = token_hash;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 2, &tok) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc == 0 && result && result->type != JSON_NULL) {
        *session = result;
        return 0;
    }
    json_free(result);
    return -1;
}

int auth_create_session(db_pool_t *pool, int user_id, int tenant_id, const char *token, int ttl_hours) {
    if (!token) return -1;
    char token_hash[65];
    if (hash_token(token, token_hash, sizeof(token_hash)) != 0) return -1;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO sessions (id, user_id, tenant_id, expires_at) "
        "VALUES (?,?,?, DATE_ADD(NOW(), INTERVAL ? HOUR)) "
        "ON DUPLICATE KEY UPDATE id=VALUES(id), expires_at=VALUES(expires_at)");
    int ret = -1;
    if (stmt) {
        const char *tok = token_hash;
        ret = db_stmt_exec(stmt, 2, &tok, 1, &user_id, 1, &tenant_id, 1, &ttl_hours);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
    return ret;
}

void auth_delete_session(db_pool_t *pool, const char *token) {
    if (!token) return;
    char token_hash[65];
    if (hash_token(token, token_hash, sizeof(token_hash)) != 0) return;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return;
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM sessions WHERE id=?");
    if (stmt) {
        char *tok = token_hash;
        db_stmt_exec(stmt, 2, &tok);
        db_stmt_close(stmt);
    }
    db_pool_release(pool, conn);
}

int auth_login(db_pool_t *pool, const char *username, const char *password,
               const char *code, const char *ip, const char *user_agent,
               json_value_t **out) {
    if (!username || !password || !out) return -1;
    *out = NULL;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id, tenant_id, username, password_hash, role, totp_secret, totp_enabled, totp_last_used "
        "FROM users WHERE username=? LIMIT 1");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 2, &username) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc != 0 || !row || row->type == JSON_NULL) {
        json_free(row);
        db_pool_release(pool, conn);
        return -1;
    }
    const char *hash = json_get_string(row, "password_hash", "");
    if (nftmc_password_verify(password, hash) != 0) {
        json_free(row);
        db_pool_release(pool, conn);
        return -1;
    }
    if (atoi(json_get_string(row, "totp_enabled", "0")) != 0) {
        const char *secret = json_get_string(row, "totp_secret", "");
        unsigned char raw_secret[64];
        size_t raw_len = 0;
        int mfa_rc = -1;
        if (secret && nftmc_base32_decode(secret, raw_secret, sizeof(raw_secret), &raw_len) == 0) {
            if (!code || !*code) mfa_rc = -2;
            else if (nftmc_totp_verify(raw_secret, raw_len, code, (uint64_t)time(NULL), 1) == 0) mfa_rc = 0;
        }
        if (mfa_rc != 0) {
            json_free(row);
            db_pool_release(pool, conn);
            return mfa_rc;
        }
    }
    int user_id = atoi(json_get_string(row, "id", "0"));
    int tenant_id = atoi(json_get_string(row, "tenant_id", "0"));

    /* TOTP replay protection: reject a code from a time step already used. */
    if (atoi(json_get_string(row, "totp_enabled", "0")) != 0) {
        long long last_used = atoll(json_get_string(row, "totp_last_used", "0"));
        long long now_step = (long long)time(NULL) / 30;
        if (last_used > 0 && now_step <= last_used) {
            json_free(row);
            db_pool_release(pool, conn);
            return -1;
        }
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE users SET totp_last_used=? WHERE id=?");
        if (upd) {
            long long step = now_step;
            db_stmt_exec(upd, 3, &step, 1, &user_id);
            db_stmt_close(upd);
        }
    }
    const char *name = json_get_string(row, "username", "");
    const char *role = json_get_string(row, "role", "viewer");
    char token[65];
    random_token(token, sizeof(token));
    json_value_t *result = NULL;
    if (token[0]) {
        /* Opportunistic cleanup of expired sessions. */
        MYSQL_STMT *cleanup = db_prepare(conn, "DELETE FROM sessions WHERE expires_at < NOW()");
        if (cleanup) { db_stmt_exec(cleanup); db_stmt_close(cleanup); }

        MYSQL_STMT *ins = db_prepare(conn,
            "INSERT INTO sessions (id, user_id, tenant_id, ip, user_agent, expires_at) "
            "VALUES (?,?,?,?,?, DATE_ADD(NOW(), INTERVAL ? HOUR))");
        if (ins) {
            char token_hash[65];
            int ttl = SESSION_TTL_HOURS;
            if (hash_token(token, token_hash, sizeof(token_hash)) != 0) {
                db_stmt_close(ins);
                json_free(row);
                db_pool_release(pool, conn);
                return -1;
            }
            const char *tok = token_hash;
            const char *ip_val = (ip && *ip) ? ip : NULL;
            const char *ua_val = (user_agent && *user_agent) ? user_agent : NULL;
            if (db_stmt_exec(ins, 2, &tok, 1, &user_id, 1, &tenant_id,
                             2, &ip_val, 2, &ua_val, 1, &ttl) == 0) {
                result = json_object();
                json_object_set(result, "token", json_string(token));
                json_object_set(result, "user_id", json_number(user_id));
                json_object_set(result, "username", json_string(name));
                json_object_set(result, "role", json_string(role));
                json_object_set(result, "tenant_id", json_number(tenant_id));
                json_object_set(result, "expires_in", json_number(SESSION_TTL_HOURS * 3600));
            }
            db_stmt_close(ins);
        }
    }
    json_free(row);
    db_pool_release(pool, conn);
    if (!result) return -1;
    *out = result;
    return 0;
}

/* nginx $ssl_client_fingerprint: lowercase hex SHA-1, optionally colon-separated. */
static int normalize_fingerprint(const char *in, char *out, size_t cap) {
    if (!in || !out) return -1;
    size_t o = 0;
    for (const char *p = in; *p; p++) {
        if (*p == ':') continue;
        if (!isxdigit((unsigned char)*p)) return -1;
        if (o + 1 >= cap) return -1;
        out[o++] = (char)tolower((unsigned char)*p);
    }
    if (o != 40) return -1;
    out[o] = '\0';
    return 0;
}

int auth_verify_client_cert(db_pool_t *pool, const char *fingerprint, json_value_t **session) {
    if (!fingerprint || !session) return -1;
    *session = NULL;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return -1;
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT cc.id AS cert_id, cc.label, u.id AS user_id, u.username, u.role, u.tenant_id "
        "FROM client_certs cc JOIN users u ON u.id=cc.user_id "
        "WHERE cc.fingerprint=? AND cc.revoked=0");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &result, 2, &fingerprint) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc == 0 && result && result->type == JSON_OBJECT) {
        MYSQL_STMT *upd = db_prepare(conn, "UPDATE client_certs SET last_seen=NOW() WHERE id=?");
        if (upd) {
            int cert_id = atoi(json_get_string(result, "cert_id", "0"));
            db_stmt_exec(upd, 1, &cert_id);
            db_stmt_close(upd);
        }
        *session = result;
        atomic_fetch_add_explicit(&g_cert_logins, 1, memory_order_relaxed);
        db_pool_release(pool, conn);
        return 0;
    }
    json_free(result);
    db_pool_release(pool, conn);
    return -1;
}

/*
 * Same-origin check for certificate-authenticated mutating requests.
 *
 * Browsers present client certificates automatically, so a cross-origin page
 * could otherwise drive state-changing API calls with the user's certificate.
 * Modern browsers always send an Origin header on cross-origin POST/PUT/
 * DELETE; when Origin or Referer is present it must match the Host header.
 * Non-browser clients (curl --cert) send neither and remain usable.
 */
static int cert_request_same_origin(http_request_t *req) {
    const char *host = http_get_header(req, "Host");
    if (!host || !*host) return 0;

    const char *origin = http_get_header(req, "Origin");
    const char *referer = origin ? NULL : http_get_header(req, "Referer");
    const char *src = origin ? origin : referer;
    if (!src || !*src) return 1; /* no browser origin info: not a CSRF vector */

    int tls = 1;
    const char *p = src;
    if (strncmp(p, "https://", 8) == 0) {
        p += 8;
    } else if (strncmp(p, "http://", 7) == 0) {
        tls = 0;
        p += 7;
    }
    const char *end = p;
    while (*end && *end != '/' && *end != '?') end++;

    /* Authority from Origin/Referer, compared against a normalized Host. */
    char auth[320];
    size_t alen = (size_t)(end - p);
    if (alen == 0 || alen >= sizeof(auth)) return 0;
    memcpy(auth, p, alen);
    auth[alen] = '\0';

    char hostn[320];
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen >= sizeof(hostn)) return 0;
    memcpy(hostn, host, hlen + 1);
    /* Tolerate an explicit default port on the Host header. */
    if (tls && hlen > 4 && strcmp(hostn + hlen - 4, ":443") == 0) hostn[hlen - 4] = '\0';
    if (!tls && hlen > 3 && strcmp(hostn + hlen - 3, ":80") == 0) hostn[hlen - 3] = '\0';

    return strcasecmp(auth, hostn) == 0;
}

int auth_guard(http_request_t *req, void *user_data) {
    db_pool_t *pool = user_data;
    if (strcmp(req->path, "/api/v1/health") == 0 ||
        strcmp(req->path, "/api/v1/health/deep") == 0 ||
        strcmp(req->path, "/api/v1/auth/login") == 0) {
        return 0;
    }

    const char *hdr = http_get_header(req, "Authorization");
    if (hdr && strncmp(hdr, "Bearer ", 7) == 0 && hdr[7] != '\0') {
        json_value_t *session = NULL;
        if (auth_verify_token(pool, hdr + 7, &session) == 0) {
            req->session = session;
            return 0;
        }
    }

    /*
     * Browser WebSocket clients cannot set Authorization headers, so the
     * terminal upgrade may carry the token as the first subprotocol:
     *   Sec-WebSocket-Protocol: bearer.<token>
     */
    {
        int terminal_ws = (strcmp(req->path, "/api/v1/terminal") == 0);
        if (!terminal_ws && strncmp(req->path, "/api/v1/cluster/servers/", 24) == 0) {
            const char *p = req->path + 24; /* points at '<id>/terminal...' */
            while (*p >= '0' && *p <= '9') p++;
            terminal_ws = (p != req->path + 24 && strcmp(p, "/terminal") == 0);
        }
        if (terminal_ws) {
            const char *proto = http_get_header(req, "Sec-WebSocket-Protocol");
            if (proto && strncmp(proto, "bearer.", 7) == 0) {
                char token[65];
                size_t n = strcspn(proto + 7, ", ");
                if (n > 0 && n < sizeof(token)) {
                    memcpy(token, proto + 7, n);
                    token[n] = '\0';
                    json_value_t *session = NULL;
                    if (auth_verify_token(pool, token, &session) == 0) {
                        req->session = session;
                        return 0;
                    }
                }
            }
        }
    }

    if (g_mtls_enabled) {
        const char *verify = http_get_header(req, "X-Client-Verify");
        const char *fp = http_get_header(req, "X-Client-Fingerprint");
        char normalized[41];
        if (verify && strcmp(verify, "SUCCESS") == 0 &&
            normalize_fingerprint(fp, normalized, sizeof(normalized)) == 0) {
            json_value_t *session = NULL;
            if (auth_verify_client_cert(pool, normalized, &session) == 0) {
                /* CSRF defense: the browser presents the certificate
                   automatically, so mutating requests must be same-origin. */
                int mutating =
                    strcmp(req->method, "POST") == 0 ||
                    strcmp(req->method, "PUT") == 0 ||
                    strcmp(req->method, "PATCH") == 0 ||
                    strcmp(req->method, "DELETE") == 0;
                if (mutating && !cert_request_same_origin(req)) {
                    json_free(session);
                    return -1;
                }
                req->session = session;
                return 0;
            }
        }
    }
    return -1;
}

int handle_auth_login(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    const char *ip = request_client_ip(req);
    time_t now = time(NULL);

    pthread_mutex_lock(&g_login_mutex);
    int limited = rate_limiter_check(&g_login_limiter, ip, now) != 0;
    pthread_mutex_unlock(&g_login_mutex);
    if (limited) {
        atomic_fetch_add_explicit(&g_login_rate_limited, 1, memory_order_relaxed);
        audit_login_attempt(pool, req, "", 0, 1, 429);
        http_response_set_header(res, "Retry-After", "900");
        return http_response_text(res, 429, "Too many login attempts, try again later");
    }
    if (!req->json) return http_response_text(res, 400, "Invalid JSON");
    const char *username = json_get_string(req->json, "username", "");
    const char *password = json_get_string(req->json, "password", "");
    if (!*username || !*password) return http_response_text(res, 400, "username and password required");

    /* Per-account limiter: keyed by username so a single username cannot be
       brute-forced from many IPs, and one IP cannot lock out every account. */
    char user_key[128];
    snprintf(user_key, sizeof(user_key), "u:%s", username);
    pthread_mutex_lock(&g_login_mutex);
    limited = rate_limiter_check(&g_login_limiter_user, user_key, now) != 0;
    pthread_mutex_unlock(&g_login_mutex);
    if (limited) {
        atomic_fetch_add_explicit(&g_login_rate_limited, 1, memory_order_relaxed);
        audit_login_attempt(pool, req, username, 0, 1, 429);
        http_response_set_header(res, "Retry-After", "900");
        return http_response_text(res, 429, "Too many login attempts for this account, try again later");
    }

    const char *user_agent = http_get_header(req, "User-Agent");
    char ua_buf[256];
    if (user_agent) {
        snprintf(ua_buf, sizeof(ua_buf), "%.255s", user_agent);
        user_agent = ua_buf;
    }
    const char *code = json_get_string(req->json, "code", "");
    json_value_t *out = NULL;
    int lrc = auth_login(pool, username, password, code, ip, user_agent, &out);
    if (lrc != 0) {
        json_free(out);
        atomic_fetch_add_explicit(&g_login_failures, 1, memory_order_relaxed);
        pthread_mutex_lock(&g_login_mutex);
        rate_limiter_fail(&g_login_limiter, ip, now);
        rate_limiter_fail(&g_login_limiter_user, user_key, now);
        pthread_mutex_unlock(&g_login_mutex);
        audit_login_attempt(pool, req, username, 0, 1, 401);
        if (lrc == -2) {
            json_value_t *obj = json_object();
            json_object_set(obj, "error", json_string("mfa_required"));
            json_object_set(obj, "message", json_string("MFA code required"));
            return http_response_json(res, 401, obj);
        }
        return http_response_text(res, 401, "Invalid credentials");
    }
    pthread_mutex_lock(&g_login_mutex);
    rate_limiter_success(&g_login_limiter, ip);
    rate_limiter_success(&g_login_limiter_user, user_key);
    pthread_mutex_unlock(&g_login_mutex);
    audit_login_attempt(pool, req, username,
                        (int)json_get_number(out, "user_id", 0),
                        (int)json_get_number(out, "tenant_id", 1), 200);
    return http_response_json(res, 200, out);
}

int handle_auth_logout(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    const char *hdr = http_get_header(req, "Authorization");
    if (hdr && strncmp(hdr, "Bearer ", 7) == 0) auth_delete_session(pool, hdr + 7);
    return http_response_empty(res, 204);
}

int handle_auth_logout_all(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id = req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "DELETE FROM sessions WHERE user_id=?");
    if (stmt) { db_stmt_exec(stmt, 1, &user_id); db_stmt_close(stmt); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

int handle_auth_sessions(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id = req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;
    const char *current_id = req->session ? json_get_string(req->session, "id", "") : "";
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id, ip, user_agent, created_at, expires_at FROM sessions "
        "WHERE user_id=? AND expires_at > NOW() ORDER BY created_at DESC");
    json_value_t *result = NULL;
    int rc = stmt ? db_stmt_query(stmt, &result, 1, &user_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) { json_free(result); return http_response_text(res, 500, "DB query failed"); }
    if (result && result->type == JSON_ARRAY) {
        for (size_t i = 0; i < result->data.array.count; i++) {
            json_value_t *item = result->data.array.items[i];
            const char *id = json_get_string(item, "id", "");
            char prefix[16];
            token_prefix(id, prefix, sizeof(prefix));
            json_object_set(item, "current", json_bool(current_id && strcmp(id, current_id) == 0));
            json_object_set(item, "token_prefix", json_string(prefix));
        }
    }
    return http_response_json(res, 200, result);
}

int handle_auth_session_revoke(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    const char *target = req->route_params[0];
    if (!target || strlen(target) != 64) return http_response_text(res, 400, "Invalid session id");
    for (const char *p = target; *p; p++) {
        if (!isxdigit((unsigned char)*p)) return http_response_text(res, 400, "Invalid session id");
    }
    int user_id = req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;
    const char *role = req->session ? json_get_string(req->session, "role", "") : "";
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = NULL;
    int rc = -1;
    if (strcmp(role, "admin") == 0) {
        stmt = db_prepare(conn, "DELETE FROM sessions WHERE id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, &target);
    } else {
        stmt = db_prepare(conn, "DELETE FROM sessions WHERE id=? AND user_id=?");
        if (stmt) rc = db_stmt_exec(stmt, 2, &target, 1, &user_id);
    }
    my_ulonglong affected = stmt ? mysql_stmt_affected_rows(stmt) : 0;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB delete failed");
    if (affected == 0) return http_response_text(res, 404, "Session not found");
    return http_response_empty(res, 204);
}

/* ---------- TOTP second factor ---------- */

static int session_user_id(http_request_t *req) {
    return req->session ? atoi(json_get_string(req->session, "user_id", "0")) : 0;
}

int handle_auth_mfa_status(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id = session_user_id(req);
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *stmt = db_prepare(conn, "SELECT totp_enabled FROM users WHERE id=?");
    json_value_t *row = NULL;
    int rc = stmt ? db_stmt_query_single(stmt, &row, 1, &user_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !row || row->type != JSON_OBJECT) { json_free(row); return http_response_text(res, 500, "DB query failed"); }
    json_value_t *obj = json_object();
    json_object_set(obj, "enabled", json_bool(atoi(json_get_string(row, "totp_enabled", "0")) != 0));
    json_free(row);
    return http_response_json(res, 200, obj);
}

int handle_auth_mfa_setup(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id = session_user_id(req);
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");
    /* Step-up: re-enrolling MFA requires the current password and - when MFA is
       already active - a valid current TOTP code. This stops a hijacked session
       from silently replacing the second factor. */
    const char *password = req->json ? json_get_string(req->json, "password", "") : "";
    const char *code = req->json ? json_get_string(req->json, "code", "") : "";
    if (!*password) return http_response_text(res, 400, "password required");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn,
        "SELECT password_hash,totp_secret,totp_enabled FROM users WHERE id=?");
    json_value_t *row = NULL;
    int grc = get ? db_stmt_query_single(get, &row, 1, &user_id) : -1;
    if (get) db_stmt_close(get);
    if (grc != 0 || !row || row->type != JSON_OBJECT) {
        json_free(row);
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "DB query failed");
    }
    int ok = nftmc_password_verify(password, json_get_string(row, "password_hash", "")) == 0;
    int mfa_on = atoi(json_get_string(row, "totp_enabled", "0")) != 0;
    const char *cur_secret = json_get_string(row, "totp_secret", "");
    if (ok && mfa_on) {
        unsigned char raw[64];
        size_t raw_len = 0;
        ok = *cur_secret && *code &&
             nftmc_base32_decode(cur_secret, raw, sizeof(raw), &raw_len) == 0 &&
             nftmc_totp_verify(raw, raw_len, code, (uint64_t)time(NULL), 1) == 0;
    }
    json_free(row);
    if (!ok) {
        db_pool_release(pool, conn);
        return http_response_text(res, 401, "Invalid password or current MFA code");
    }

    char secret[64];
    if (nftmc_totp_generate_secret(secret, sizeof(secret)) != 0) {
        db_pool_release(pool, conn);
        return http_response_text(res, 500, "Cannot generate secret");
    }
    MYSQL_STMT *stmt = db_prepare(conn, "UPDATE users SET totp_secret=?, totp_enabled=0 WHERE id=?");
    char *secret_val = secret;
    int rc = stmt ? db_stmt_exec(stmt, 2, &secret_val, 1, &user_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0) return http_response_text(res, 500, "DB update failed");

    const char *username = json_get_string(req->session, "username", "user");
    for (const char *p = username; *p; p++) {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '.' || *p == '-')) {
            username = "user";
            break;
        }
    }
    char uri[256];
    snprintf(uri, sizeof(uri),
             "otpauth://totp/nftmc:%s?secret=%s&issuer=nftmc&algorithm=SHA1&digits=6&period=30",
             username, secret);
    json_value_t *obj = json_object();
    json_object_set(obj, "secret", json_string(secret));
    json_object_set(obj, "uri", json_string(uri));
    return http_response_json(res, 200, obj);
}

int handle_auth_mfa_activate(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id = session_user_id(req);
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");
    const char *code = json_get_string(req->json, "code", "");
    if (strlen(code) != NFTMC_TOTP_DIGITS) return http_response_text(res, 400, "6-digit code required");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn, "SELECT totp_secret FROM users WHERE id=?");
    json_value_t *row = NULL;
    int rc = get ? db_stmt_query_single(get, &row, 1, &user_id) : -1;
    if (get) db_stmt_close(get);
    const char *secret = (rc == 0 && row) ? json_get_string(row, "totp_secret", NULL) : NULL;
    unsigned char raw_secret[64];
    size_t raw_len = 0;
    int valid = secret && *secret &&
                nftmc_base32_decode(secret, raw_secret, sizeof(raw_secret), &raw_len) == 0 &&
                nftmc_totp_verify(raw_secret, raw_len, code, (uint64_t)time(NULL), 1) == 0;
    json_free(row);
    if (!valid) {
        db_pool_release(pool, conn);
        return http_response_text(res, 400, "Invalid code (run setup first)");
    }
    MYSQL_STMT *upd = db_prepare(conn, "UPDATE users SET totp_enabled=1 WHERE id=?");
    if (upd) { db_stmt_exec(upd, 1, &user_id); db_stmt_close(upd); }
    /* The second factor just changed: force every client to log in again. */
    MYSQL_STMT *del = db_prepare(conn, "DELETE FROM sessions WHERE user_id=?");
    if (del) { db_stmt_exec(del, 1, &user_id); db_stmt_close(del); }
    db_pool_release(pool, conn);
    json_value_t *obj = json_object();
    json_object_set(obj, "enabled", json_bool(1));
    json_object_set(obj, "relogin_required", json_bool(1));
    return http_response_json(res, 200, obj);
}

int handle_auth_mfa_disable(http_request_t *req, http_response_t *res, void *ud) {
    db_pool_t *pool = ud;
    int user_id = session_user_id(req);
    if (user_id <= 0) return http_response_text(res, 401, "Unauthorized");
    const char *password = json_get_string(req->json, "password", "");
    if (!*password) return http_response_text(res, 400, "password required");

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) return http_response_text(res, 500, "DB unavailable");
    MYSQL_STMT *get = db_prepare(conn, "SELECT password_hash FROM users WHERE id=?");
    json_value_t *row = NULL;
    int rc = get ? db_stmt_query_single(get, &row, 1, &user_id) : -1;
    if (get) db_stmt_close(get);
    int ok = rc == 0 && row && nftmc_password_verify(password, json_get_string(row, "password_hash", "")) == 0;
    json_free(row);
    if (!ok) {
        db_pool_release(pool, conn);
        return http_response_text(res, 401, "Invalid password");
    }
    MYSQL_STMT *upd = db_prepare(conn, "UPDATE users SET totp_secret=NULL, totp_enabled=0 WHERE id=?");
    if (upd) { db_stmt_exec(upd, 1, &user_id); db_stmt_close(upd); }
    db_pool_release(pool, conn);
    return http_response_empty(res, 204);
}

int handle_auth_me(http_request_t *req, http_response_t *res, void *ud) {
    (void)ud;
    if (!req->session) return http_response_text(res, 401, "Unauthorized");
    const char *label = json_get_string(req->session, "label", NULL);
    json_value_t *obj = json_object();
    json_object_set(obj, "username", json_string(json_get_string(req->session, "username", "")));
    json_object_set(obj, "role", json_string(json_get_string(req->session, "role", "")));
    json_object_set(obj, "tenant_id", json_number(atoi(json_get_string(req->session, "tenant_id", "0"))));
    json_object_set(obj, "auth", json_string(label ? "client_cert" : "password"));
    if (label) json_object_set(obj, "cert_label", json_string(label));
    return http_response_json(res, 200, obj);
}
