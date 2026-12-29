/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "audit.h"
#include "nftmc_json.h"
#include "nftmc_sha256.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <ctype.h>
#include <stdarg.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>

int audit_should_log(const char *method, const char *path) {
    /* Mutating methods are always audited. Additionally, terminal WebSocket
       opens are security-relevant reads worth recording. */
    if (method &&
        (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 ||
         strcmp(method, "PATCH") == 0 || strcmp(method, "DELETE") == 0))
        return 1;
    if (method && path && strcmp(method, "GET") == 0 &&
        strncmp(path, "/api/v1/terminal", 16) == 0)
        return 1;
    return 0;
}

static const char *next_segment(const char **p, char *out, size_t cap) {
    if (!p || !*p || !out || cap == 0) return NULL;
    while (**p == '/') (*p)++;
    if (!**p) { out[0] = '\0'; return NULL; }
    const char *start = *p;
    while (**p && **p != '/') (*p)++;
    size_t len = (size_t)(*p - start);
    if (len >= cap) len = cap - 1;
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

static const char *resource_name(const char *seg) {
    if (strcmp(seg, "tables") == 0) return "table";
    if (strcmp(seg, "chains") == 0) return "chain";
    if (strcmp(seg, "rules") == 0) return "rule";
    if (strcmp(seg, "sets") == 0) return "set";
    if (strcmp(seg, "elements") == 0) return "set_element";
    if (strcmp(seg, "feeds") == 0) return "feed";
    if (strcmp(seg, "allowlists") == 0) return "feed_allowlist";
    if (strcmp(seg, "revisions") == 0) return "feed_revision";
    return NULL;
}

static int all_digits(const char *s) {
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return 0;
    return 1;
}

void audit_describe(const char *method, const char *path,
                    char *action, size_t action_cap,
                    char *target_type, size_t type_cap,
                    char *target_id, size_t id_cap) {
    if (action && action_cap) action[0] = '\0';
    if (target_type && type_cap) target_type[0] = '\0';
    if (target_id && id_cap) target_id[0] = '\0';
    if (!method || !path || !action || !target_type || !target_id) return;

    const char *p = path;
    if (strncmp(p, "/api/v1", 7) == 0) p += 7;

    char seg[64];
    char first[64] = "";
    next_segment(&p, first, sizeof(first));

    if (strcmp(first, "auth") == 0) {
        char second[64] = "";
        next_segment(&p, second, sizeof(second));
        snprintf(action, action_cap, "%s", second[0] ? second : "auth");
        snprintf(target_type, type_cap, "auth");
        return;
    }

    if (strcmp(first, "firewall") == 0) {
        char last_res[32] = "firewall";
        char last_id[64] = "";
        while (next_segment(&p, seg, sizeof(seg))) {
            if (strcmp(seg, "apply") == 0 || strcmp(seg, "backup") == 0 ||
                strcmp(seg, "restore") == 0 || strcmp(seg, "import") == 0 ||
                strcmp(seg, "export") == 0) {
                snprintf(action, action_cap, "%s", seg);
                snprintf(target_type, type_cap, "firewall");
                return;
            }
            const char *res = resource_name(seg);
            if (res) snprintf(last_res, sizeof(last_res), "%s", res);
            else if (all_digits(seg)) snprintf(last_id, sizeof(last_id), "%s", seg);
        }
        snprintf(target_type, type_cap, "%s", last_res);
        snprintf(target_id, id_cap, "%s", last_id);
    } else if (strcmp(first, "users") == 0) {
        snprintf(target_type, type_cap, "user");
        char second[64] = "";
        next_segment(&p, second, sizeof(second));
        if (all_digits(second)) snprintf(target_id, id_cap, "%s", second);
    } else if (strcmp(first, "audit") == 0) {
        snprintf(target_type, type_cap, "audit");
    } else if (strcmp(first, "feeds") == 0) {
        /* Threat-intel feeds: track the last named sub-resource and numeric id. */
        char last_res[32] = "feed";
        char last_id[64] = "";
        while (next_segment(&p, seg, sizeof(seg))) {
            const char *res = resource_name(seg);
            if (res) snprintf(last_res, sizeof(last_res), "%s", res);
            else if (all_digits(seg)) snprintf(last_id, sizeof(last_id), "%s", seg);
        }
        snprintf(target_type, type_cap, "%s", last_res);
        snprintf(target_id, id_cap, "%s", last_id);
    } else {
        snprintf(target_type, type_cap, "%s", first[0] ? first : "api");
    }

    if (strcmp(method, "POST") == 0) snprintf(action, action_cap, "create");
    else if (strcmp(method, "PUT") == 0 || strcmp(method, "PATCH") == 0) snprintf(action, action_cap, "update");
    else if (strcmp(method, "DELETE") == 0) snprintf(action, action_cap, "delete");
    else snprintf(action, action_cap, "%s", method);
}

const char *request_client_ip(http_request_t *req) {
    static _Thread_local char buf[46];
    const char *ip = req ? http_get_header(req, "X-Real-IP") : NULL;
    if (!ip || !*ip) return "local";
    size_t n = strlen(ip);
    if (n == 0 || n > 45) return "local";
    /*
     * Accept genuine IP literals only. The login rate limiter is keyed by
     * this value, so arbitrary tokens (e.g. "a", "1") would let a caller
     * rotate keys and bypass brute-force lockouts.
     */
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip, &a4) != 1 && inet_pton(AF_INET6, ip, &a6) != 1)
        return "local";
    memcpy(buf, ip, n);
    buf[n] = '\0';
    return buf;
}

/* Serialises hash-chain reads/writes: audit entries are appended from many
   request threads and the chain must stay contiguous. */
static pthread_mutex_t audit_chain_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char audit_genesis[65] =
    "0000000000000000000000000000000000000000000000000000000000000000";

void audit_row_hash(const char *prev_hash, long long id, int tenant_id,
                    int user_id, const char *action, const char *target_type,
                    const char *target_id, const char *ip, const char *diff,
                    const char *created_at, char *out, size_t cap) {
    if (!out || cap < 65) return;
    const char *prev = (prev_hash && strlen(prev_hash) == 64) ? prev_hash : audit_genesis;
    const char *fields[] = {
        prev, action, target_type, target_id, ip, diff, created_at, NULL
    };
    size_t need = 64 + 32 + 1; /* id + tenant + user numeric slack */
    for (int i = 0; i < 7; i++) if (fields[i]) need += strlen(fields[i]);
    char *buf = malloc(need + 8);
    if (!buf) { out[0] = '\0'; return; }
    int n = snprintf(buf, need + 8, "%s|%lld|%d|%d|", prev, id, tenant_id, user_id);
    size_t off = (n > 0 && (size_t)n < need + 8) ? (size_t)n : 0;
    /* action|target_type|target_id|ip|diff|created_at */
    for (int i = 1; i <= 6; i++) {
        const char *f = fields[i] ? fields[i] : "";
        size_t fl = strlen(f);
        if (off + fl + 1 < need + 8) {
            memcpy(buf + off, f, fl);
            off += fl;
            buf[off++] = '|';
        }
    }
    if (nftmc_sha256_hex(buf, off, out, cap) != 0) out[0] = '\0';
    free(buf);
}

/* Fetch the most recent row_hash (genesis when the log is empty). */
static int audit_last_hash(MYSQL *conn, char out[65]) {
    snprintf(out, 65, "%s", audit_genesis);
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1");
    if (!stmt) return -1;
    json_value_t *row = NULL;
    int rc = db_stmt_query_single(stmt, &row);
    db_stmt_close(stmt);
    if (rc != 0) { json_free(row); return -1; }
    if (row && row->type == JSON_OBJECT) {
        const char *h = json_get_string(row, "row_hash", NULL);
        if (h && strlen(h) == 64) snprintf(out, 65, "%s", h);
    }
    json_free(row);
    return 0;
}

static void audit_write(db_pool_t *pool, int tenant_id, int user_id,
                        const char *action, const char *target_type,
                        const char *target_id, const char *ip, json_value_t *diff) {
    if (!pool) return;
    char *diff_str = diff ? json_stringify(diff, 0) : NULL;
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        free(diff_str);
        syslog(LOG_ERR, "audit: no DB connection; %s entry not recorded",
               action ? action : "?");
        return;
    }
    pthread_mutex_lock(&audit_chain_mutex);
    char prev_hash[65];
    if (audit_last_hash(conn, prev_hash) != 0) snprintf(prev_hash, sizeof(prev_hash), "%s", audit_genesis);

    /* Explicit created_at so the hash can cover the exact stored timestamp. */
    char created[20];
    time_t now = time(NULL);
    struct tm tm_buf;
    char ts[20];
    if (gmtime_r(&now, &tm_buf) &&
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_buf)) {
        snprintf(created, sizeof(created), "%s", ts);
    } else {
        snprintf(created, sizeof(created), "%s", "1970-01-01 00:00:00");
    }

    MYSQL_STMT *stmt = db_prepare(conn,
        "INSERT INTO audit_log (tenant_id,user_id,action,target_type,target_id,ip,"
        "diff,created_at,prev_hash) VALUES (?,?,?,?,?,?,?,?,?)");
    if (!stmt) {
        /* Audit failures must be visible: a silently dropped entry is a
           compliance gap, so log every one. */
        syslog(LOG_ERR, "audit: INSERT prepare failed for %s (%s); entry not recorded",
               action ? action : "?", mysql_error(conn));
        pthread_mutex_unlock(&audit_chain_mutex);
        db_pool_release(pool, conn);
        free(diff_str);
        return;
    }
    const char *a = action, *tt = target_type, *ti = target_id, *ipv = ip;
    const char *diff_p = diff_str;
    char *created_p = created, *prev_p = prev_hash;
    int rc = (user_id > 0)
        ? db_stmt_exec(stmt, 1, &tenant_id, 1, &user_id, 2, &a, 2, &tt, 2, &ti,
                       2, &ipv, 2, &diff_p, 2, &created_p, 2, &prev_p)
        : db_stmt_exec(stmt, 1, &tenant_id, 0, 2, &a, 2, &tt, 2, &ti,
                       2, &ipv, 2, &diff_p, 2, &created_p, 2, &prev_p);
    long long new_id = (rc == 0) ? (long long)mysql_stmt_insert_id(stmt) : 0;
    db_stmt_close(stmt);
    if (rc != 0) {
        syslog(LOG_ERR, "audit: INSERT failed for %s (%s); entry not recorded",
               action ? action : "?", mysql_stmt_error(stmt));
        pthread_mutex_unlock(&audit_chain_mutex);
        db_pool_release(pool, conn);
        free(diff_str);
        return;
    }

    /* Compute and store this row's hash, chaining from prev_hash. */
    char row_hash[65];
    audit_row_hash(prev_hash, new_id, tenant_id, user_id, action, target_type,
                   target_id, ip, diff_str ? diff_str : "", created,
                   row_hash, sizeof(row_hash));
    MYSQL_STMT *upd = db_prepare(conn,
        "UPDATE audit_log SET row_hash=? WHERE id=?");
    if (upd) {
        char *rh = row_hash;
        if (db_stmt_exec(upd, 2, &rh, 3, &new_id) != 0) {
            syslog(LOG_ERR, "audit: row_hash UPDATE failed for id %lld (%s); "
                            "chain will need --audit-backfill",
                   new_id, mysql_stmt_error(upd));
        }
        db_stmt_close(upd);
    }
    pthread_mutex_unlock(&audit_chain_mutex);
    db_pool_release(pool, conn);
    free(diff_str);
}

void audit_system_event(db_pool_t *pool, const char *action,
                        const char *target_type, const char *target_id,
                        const char *ip, json_value_t *diff) {
    /* System origin: tenant 1, no user (user_id NULL via the <= 0 path). */
    audit_write(pool, 1, 0, action, target_type, target_id, ip, diff);
}

void audit_request(http_request_t *req, int status, const char *response_body, void *user_data) {
    db_pool_t *pool = user_data;
    if (!req || !req->method || !req->path) return;
    if (!audit_should_log(req->method, req->path)) return;
    /* 401s have no identity; login attempts are audited by the handler. */
    if (!req->session) return;
    if (strcmp(req->path, "/api/v1/auth/login") == 0) return;

    int tenant_id = atoi(json_get_string(req->session, "tenant_id", "1"));
    int user_id = atoi(json_get_string(req->session, "user_id", "0"));

    char action[48], target_type[32], target_id[64];
    audit_describe(req->method, req->path, action, sizeof(action),
                   target_type, sizeof(target_type), target_id, sizeof(target_id));

    json_value_t *diff = json_object();
    json_object_set(diff, "status", json_number(status));
    json_object_set(diff, "method", json_string(req->method));
    json_object_set(diff, "path", json_string(req->path));
    /* A node accepts proxied calls as the cluster service identity; keep the
       real actor and origin visible in the node's audit trail. */
    const char *session_user = json_get_string(req->session, "username", "");
    const char *actor = http_get_header(req, "X-Nftmc-Actor");
    const char *via_server = http_get_header(req, "X-Nftmc-Server");
    if (actor && *actor && strcmp(session_user, "cluster-main") == 0) {
        json_object_set(diff, "actor", json_string(actor));
        if (via_server && *via_server) json_object_set(diff, "via_server", json_string(via_server));
    }
    if (status >= 400 && response_body && *response_body) {
        char err[256];
        snprintf(err, sizeof(err), "%.255s", response_body);
        json_object_set(diff, "error", json_string(err));
    }
    audit_write(pool, tenant_id, user_id, action, target_type, target_id,
                request_client_ip(req), diff);
    json_free(diff);
}

void audit_login_attempt(db_pool_t *pool, http_request_t *req, const char *username,
                         int user_id, int tenant_id, int status) {
    json_value_t *diff = json_object();
    json_object_set(diff, "status", json_number(status));
    json_object_set(diff, "username", json_string(username ? username : ""));
    audit_write(pool, tenant_id > 0 ? tenant_id : 1, user_id, "login", "auth", "",
                request_client_ip(req), diff);
    json_free(diff);
}

int audit_backfill(db_pool_t *pool, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!pool) {
        if (err && errcap) snprintf(err, errcap, "no DB pool");
        return -1;
    }
    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) {
        if (err && errcap) snprintf(err, errcap, "DB unavailable");
        return -1;
    }
    pthread_mutex_lock(&audit_chain_mutex);
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,user_id,action,target_type,target_id,ip,"
        "CAST(diff AS CHAR) AS diff,created_at,row_hash FROM audit_log "
        "ORDER BY id ASC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows) : -1;
    if (stmt) db_stmt_close(stmt);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        pthread_mutex_unlock(&audit_chain_mutex);
        db_pool_release(pool, conn);
        if (err && errcap) snprintf(err, errcap, "cannot read audit_log");
        return -1;
    }
    char prev_hash[65];
    snprintf(prev_hash, sizeof(prev_hash), "%s", audit_genesis);
    int chained = 0;
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *r = rows->data.array.items[i];
        long long id = (long long)json_get_number(r, "id", 0);
        const char *existing = json_get_string(r, "row_hash", NULL);
        if (existing && strlen(existing) == 64) {
            snprintf(prev_hash, sizeof(prev_hash), "%s", existing);
            continue;
        }
        int tenant_id = (int)json_get_number(r, "tenant_id", 0);
        int user_id = (int)json_get_number(r, "user_id", 0);
        const char *action = json_get_string(r, "action", "");
        const char *tt = json_get_string(r, "target_type", "");
        const char *ti = json_get_string(r, "target_id", "");
        const char *ip = json_get_string(r, "ip", "");
        const char *diff = json_get_string(r, "diff", "");
        const char *created = json_get_string(r, "created_at", "");
        char row_hash[65];
        audit_row_hash(prev_hash, id, tenant_id, user_id, action, tt, ti,
                       ip, diff, created, row_hash, sizeof(row_hash));
        MYSQL_STMT *upd = db_prepare(conn,
            "UPDATE audit_log SET prev_hash=?, row_hash=? WHERE id=?");
        if (upd) {
            char *ph = prev_hash, *rh = row_hash;
            if (db_stmt_exec(upd, 2, &ph, 2, &rh, 3, &id) == 0) chained++;
            db_stmt_close(upd);
        }
        snprintf(prev_hash, sizeof(prev_hash), "%s", row_hash);
    }
    json_free(rows);
    pthread_mutex_unlock(&audit_chain_mutex);
    db_pool_release(pool, conn);
    if (err && errcap) snprintf(err, errcap, "%d", chained);
    return 0;
}

/* ---------- signed audit export (v1.0.0) ---------- */

#define AUDIT_SIGNING_KEY "/etc/nftmc/audit-signing.key"

static const char audit_b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *audit_b64_encode(const unsigned char *in, size_t len) {
    size_t olen = ((len + 2) / 3) * 4 + 1;
    char *out = malloc(olen);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned)in[i + 2];
        out[o++] = audit_b64[(v >> 18) & 63];
        out[o++] = audit_b64[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? audit_b64[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? audit_b64[v & 63] : '=';
    }
    out[o] = '\0';
    return out;
}

static int audit_b64_decode_char(char c) {
    const char *p = strchr(audit_b64, c);
    return p ? (int)(p - audit_b64) : -1;
}

static unsigned char *audit_b64_decode(const char *in, size_t *out_len) {
    /* Skip whitespace/newlines. */
    size_t len = strlen(in);
    unsigned char *out = malloc(len + 1);
    if (!out) return NULL;
    size_t o = 0;
    int val = 0, bits = 0;
    for (size_t i = 0; i < len; i++) {
        if (isspace((unsigned char)in[i])) continue;
        int d = audit_b64_decode_char(in[i]);
        if (d < 0) continue;
        val = (val << 6) | d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)((val >> bits) & 0xFF);
        }
    }
    out[o] = '\0';
    *out_len = o;
    return out;
}

static EVP_PKEY *audit_load_private_key(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;
    EVP_PKEY *key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    return key;
}

static EVP_PKEY *audit_load_public_key(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;
    EVP_PKEY *key = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    fclose(fp);
    return key;
}

static int audit_sign_bytes(const char *text, size_t len,
                            unsigned char **sig_out, size_t *sig_len,
                            char *err, size_t errcap) {
    EVP_PKEY *key = audit_load_private_key(AUDIT_SIGNING_KEY);
    if (!key) {
        if (err && errcap)
            snprintf(err, errcap, "signing key not readable at %s "
                                  "(run deploy/gen-audit-key.sh)", AUDIT_SIGNING_KEY);
        return -1;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int rc = -1;
    unsigned char sig[64];
    size_t siglen = sizeof(sig);
    if (md && EVP_DigestSignInit(md, NULL, NULL, NULL, key) == 1 &&
        EVP_DigestSign(md, sig, &siglen, (const unsigned char *)text, len) == 1) {
        *sig_out = malloc(siglen);
        if (*sig_out) {
            memcpy(*sig_out, sig, siglen);
            *sig_len = siglen;
            rc = 0;
        }
    }
    if (rc != 0 && err && errcap) snprintf(err, errcap, "audit signing failed");
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return rc;
}

/* Small growable string buffer for export assembly. */
typedef struct { char *buf; size_t len, cap; } exp_sb_t;
static void exp_sb_init(exp_sb_t *b) { b->cap = 4096; b->len = 0; b->buf = malloc(b->cap); if (b->buf) b->buf[0]='\0'; }
static void exp_sb_addf(exp_sb_t *b, const char *fmt, ...) {
    if (!b->buf) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->buf + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n >= b->cap - b->len) {
        size_t ncap = b->cap;
        while (ncap < b->len + (size_t)n + 1) ncap *= 2;
        char *nb = realloc(b->buf, ncap);
        if (!nb) return;
        b->buf = nb; b->cap = ncap;
    }
    va_start(ap, fmt);
    vsnprintf(b->buf + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}
static void exp_sb_add(exp_sb_t *b, const char *s, size_t n) {
    if (!b->buf || !s) return;
    while (b->len + n + 1 > b->cap) {
        size_t ncap = b->cap * 2;
        char *nb = realloc(b->buf, ncap);
        if (!nb) return;
        b->buf = nb; b->cap = ncap;
    }
    memcpy(b->buf + b->len, s, n);
    b->len += n;
    b->buf[b->len] = '\0';
}
static void exp_sb_adds(exp_sb_t *b, const char *s) { if (s) exp_sb_add(b, s, strlen(s)); }
static void exp_sb_addb(exp_sb_t *b, const char *s) { exp_sb_add(b, s, strlen(s)); }

static void audit_csv_field(exp_sb_t *b, const char *s) {
    exp_sb_addb(b, "\"");
    for (const char *p = s ? s : ""; *p; p++) {
        if (*p == '"') exp_sb_addb(b, "\"\"");
        else { char c = *p; exp_sb_add(b, &c, 1); }
    }
    exp_sb_addb(b, "\"");
}

int audit_export(db_pool_t *pool, int tenant_id, const char *format,
                 char **out_text, size_t *out_len, char **out_sig_b64,
                 char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (out_text) *out_text = NULL;
    if (out_len) *out_len = 0;
    if (out_sig_b64) *out_sig_b64 = NULL;
    if (!pool) { if (err && errcap) snprintf(err, errcap, "no DB pool"); return -1; }
    int csv = format && strcmp(format, "csv") == 0;

    MYSQL *conn = db_pool_acquire(pool);
    if (!conn) { if (err && errcap) snprintf(err, errcap, "DB unavailable"); return -1; }
    MYSQL_STMT *stmt = db_prepare(conn,
        "SELECT id,tenant_id,user_id,action,target_type,target_id,ip,"
        "CAST(diff AS CHAR) AS diff,created_at,prev_hash,row_hash "
        "FROM audit_log WHERE tenant_id=? ORDER BY id ASC");
    json_value_t *rows = NULL;
    int rc = stmt ? db_stmt_query(stmt, &rows, 1, &tenant_id) : -1;
    if (stmt) db_stmt_close(stmt);
    db_pool_release(pool, conn);
    if (rc != 0 || !rows || rows->type != JSON_ARRAY) {
        json_free(rows);
        if (err && errcap) snprintf(err, errcap, "cannot read audit_log");
        return -1;
    }

    exp_sb_t sb;
    exp_sb_init(&sb);
    if (!sb.buf) { json_free(rows); if (err && errcap) snprintf(err, errcap, "out of memory"); return -1; }
    if (csv) {
        exp_sb_adds(&sb, "id,tenant_id,user_id,action,target_type,target_id,ip,diff,created_at,prev_hash,row_hash\n");
    }
    for (size_t i = 0; i < rows->data.array.count; i++) {
        json_value_t *r = rows->data.array.items[i];
        long long id = (long long)json_get_number(r, "id", 0);
        int tid = (int)json_get_number(r, "tenant_id", 0);
        int uid = (int)json_get_number(r, "user_id", 0);
        const char *action = json_get_string(r, "action", "");
        const char *tt = json_get_string(r, "target_type", "");
        const char *ti = json_get_string(r, "target_id", "");
        const char *ip = json_get_string(r, "ip", "");
        const char *diff = json_get_string(r, "diff", "");
        const char *created = json_get_string(r, "created_at", "");
        const char *prev = json_get_string(r, "prev_hash", "");
        const char *rowh = json_get_string(r, "row_hash", "");
        if (csv) {
            exp_sb_addf(&sb, "%lld,%d,%d,", id, tid, uid);
            audit_csv_field(&sb, action); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, tt); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, ti); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, ip); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, diff); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, created); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, prev); exp_sb_addb(&sb, ",");
            audit_csv_field(&sb, rowh); exp_sb_addb(&sb, "\n");
        } else {
            json_value_t *o = json_object();
            json_object_set(o, "id", json_number((double)id));
            json_object_set(o, "tenant_id", json_number((double)tid));
            json_object_set(o, "user_id", uid > 0 ? json_number((double)uid) : json_null());
            json_object_set(o, "action", json_string(action));
            json_object_set(o, "target_type", json_string(tt));
            json_object_set(o, "target_id", ti && *ti ? json_string(ti) : json_null());
            json_object_set(o, "ip", ip && *ip ? json_string(ip) : json_null());
            json_object_set(o, "diff", diff && *diff ? json_parse(diff, strlen(diff), NULL) : json_null());
            json_object_set(o, "created_at", json_string(created));
            json_object_set(o, "prev_hash", prev && *prev ? json_string(prev) : json_null());
            json_object_set(o, "row_hash", rowh && *rowh ? json_string(rowh) : json_null());
            char *line = json_stringify(o, 0);
            json_free(o);
            if (line) { exp_sb_adds(&sb, line); exp_sb_addb(&sb, "\n"); free(line); }
        }
    }
    json_free(rows);

    unsigned char *sig = NULL;
    size_t siglen = 0;
    if (audit_sign_bytes(sb.buf, sb.len, &sig, &siglen, err, errcap) != 0) {
        free(sb.buf);
        return -1;
    }
    char *sig_b64 = audit_b64_encode(sig, siglen);
    free(sig);
    if (!sig_b64) { free(sb.buf); if (err && errcap) snprintf(err, errcap, "out of memory"); return -1; }
    if (out_text) *out_text = sb.buf;
    else free(sb.buf);
    if (out_len) *out_len = sb.len;
    if (out_sig_b64) *out_sig_b64 = sig_b64;
    else free(sig_b64);
    return 0;
}

int audit_verify_file(const char *export_path, const char *sig_path,
                      const char *pub_path, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    FILE *fp = fopen(export_path, "rb");
    if (!fp) { if (err && errcap) snprintf(err, errcap, "cannot open export"); return -1; }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz < 0) { fclose(fp); if (err && errcap) snprintf(err, errcap, "cannot size export"); return -1; }
    char *text = malloc((size_t)sz + 1);
    if (!text || fread(text, 1, (size_t)sz, fp) != (size_t)sz) {
        free(text); fclose(fp);
        if (err && errcap) snprintf(err, errcap, "cannot read export");
        return -1;
    }
    text[sz] = '\0';
    fclose(fp);

    fp = fopen(sig_path, "rb");
    if (!fp) { free(text); if (err && errcap) snprintf(err, errcap, "cannot open signature"); return -1; }
    fseek(fp, 0, SEEK_END);
    long ssz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char *sbuf = malloc((size_t)ssz + 1);
    if (!sbuf || fread(sbuf, 1, (size_t)ssz, fp) != (size_t)ssz) {
        free(sbuf); fclose(fp); free(text);
        if (err && errcap) snprintf(err, errcap, "cannot read signature");
        return -1;
    }
    sbuf[ssz] = '\0';
    fclose(fp);

    EVP_PKEY *pub = audit_load_public_key(pub_path);
    if (!pub) {
        free(text); free(sbuf);
        if (err && errcap) snprintf(err, errcap, "cannot read public key");
        return -1;
    }
    size_t siglen = 0;
    unsigned char *sig = audit_b64_decode(sbuf, &siglen);
    free(sbuf);
    if (!sig) { EVP_PKEY_free(pub); free(text); if (err && errcap) snprintf(err, errcap, "bad signature encoding"); return -1; }

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = (md && EVP_DigestVerifyInit(md, NULL, NULL, NULL, pub) == 1 &&
              EVP_DigestVerify(md, sig, siglen, (const unsigned char *)text, (size_t)sz) == 1);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pub);
    free(sig);
    if (!ok) { free(text); if (err && errcap) snprintf(err, errcap, "signature verification failed"); return -1; }
    free(text);
    return 0;
}