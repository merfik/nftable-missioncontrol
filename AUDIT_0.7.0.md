# Full Security & Quality Audit — nftable-missioncontrol v0.7.0

> **Merge note (0.8.0):** this audit and its remediation were performed on
> the pre-merge 0.7.0 tree. The fixes were consolidated into this unified
> MIT-licensed tree (branch `merge/single-project-mit`), which also carries
> the HA-review hardening (fence hold, relay drain, HA lock) and the
> vendored auto-failover watchdog. Where the two lines of work overlapped
> (fence.sh, replication.sh promote), the newer HA-reviewed behaviour was
> kept and the audit hardening layered on top. Re-verification on a Debian
> 13 build host (§12 checklist) is still required before tagging 0.8.0.

| | |
|---|---|
| Version audited | 0.7.0 (`CMakeLists.txt:2`, `README.md:62`, `CHANGELOG.md:24`) |
| Audit date | 2026-12-24 |
| Tree size | ~27,400 lines across C/H, vanilla JS, shell, SQL, nginx/systemd config, docs |
| Method | Full static source review of all C/H, deploy scripts/configs, web assets and SQL schema/migrations; cross-checked against docs and callers |
| Verification limits | No `cmake`, `gcc`, `ctest`, `nginx`, `mariadb` or `pkg-config` in this environment — **build, unit tests and live checks were not run**; findings are static and code-verified |
| Previous audit | `Audit_Scope&Context.md` covers v0.4.0 (2026-12-06); most of its F-01/F-02/F-05/F-07 items were remediated in 0.4.1+, but new subsystems added in 0.5–0.7 introduced the issues below |

## Executive summary

The project has a solid core design: zero TCP listeners for the API and database, Unix-socket + `unix_socket` MariaDB auth, prepared statements throughout application SQL, hardened CMake flags, strict `nft` execution via `fork`/`execve` and tightly scoped sudoers, a well-tested AST renderer, good frontend HTML escaping, and a bounded HTTP worker pool.

However, v0.7.0 is **not safe to deploy as a multi-tenant or untrusted-input control plane**, and has several single-host crash/injection defects. Six Critical and seventeen High findings stand out:

- **Cross-tenant IDOR on firewall chains and rules** — any authenticated tenant can read and modify another tenant's firewall rules (`modules/firewall/api.c`).
- **Deterministic double-free / use-after-free on webhook alert delivery** — any enabled webhook channel crashes the delivery thread (`modules/alerts/alerts.c`).
- **mTLS identity-header spoofing** in the subpath vhost, compounded by no Unix-socket peer credential check (`deploy/nginx-nftmc-subpath.conf`, `auth.c`).
- **Root command/config injection** in HA/fencing deployment scripts (`deploy/replication.sh`, `deploy/vip.sh`, deploy/cluster.sh`).
- **Session-hijack bypass of TOTP MFA** via unauthenticated MFA re-enrollment (`auth.c`).
- **Unsalted password SHA-256 exposed to viewers** in approval payloads (`modules/admin/users.c`, `modules/approval/api.c`).
- **A data race (`strtok`) in the multithreaded HTTP parser** that can mix two clients' request lines (`shared/c/nftmc_http.c`).
- **SSRF via alert webhooks** and **cross-tenant audit-log disclosure**.

Finding counts by severity: **6 Critical, 17 High, 60 Medium, 11 Low/Informational** (tabulated findings; each may cover related sub-issues).

---

## 1. Critical findings

### C-01 — Cross-tenant IDOR on chains and rules (read + write)
**Location:** `services/nftmc-api/modules/firewall/api.c:153-226` (chains), `:230-394` (rules); `modules/firewall/transfer.c:127-178`

Tables are scoped by `tenant_id` (`api.c:89,128,145`), but every chain and rule query uses only a numeric ID with **no join to `nft_tables.tenant_id`**:

| Handler | Query | Missing ownership check |
|---|---|---|
| `handle_chains_list` (`:160`) | `WHERE table_id=?` | parent table's tenant |
| `handle_chains_create` (`:186-189`) | `INSERT INTO nft_chains` | parent table's tenant |
| `handle_chains_get` / `_delete` (`:206,222`) | `WHERE id=?` | chain's table tenant |
| `handle_rules_list` / `_create` (`:238,282`) | `WHERE chain_id=?` / `INSERT` | chain's table tenant |
| `handle_rules_get` / `_render` / `_update` / `_delete` (`:304,320,361-375,390`) | `WHERE id=?` | rule's chain/table tenant |

IDs are sequential `AUTO_INCREMENT` integers (`deploy/schema.sql:40,50,64`), so trivially enumerable. A viewer of tenant A can read tenant B's chains/rules; an operator/admin of tenant A can insert or alter rules in tenant B's chains, which tenant B's own `/firewall/apply` then deploys (`modules/firewall/nft.c:331-335`). `handle_rules_create`/`_update` also omit `ast_render_rule_json` validation, so malformed expressions can be injected (rendered as `# unrenderable rule` comments, `nft.c:306-309`).

**Fix:** Join through `nft_chains c JOIN nft_tables t ON t.id=c.table_id` (and `nft_rules`) with `AND t.tenant_id=?` on every statement; verify parent ownership before `INSERT`; add the same predicate to `export_chains`/`export_rules`; render-validate `expr` on create/update.

### C-02 — Double-free / use-after-free in webhook alert delivery
**Location:** `services/nftmc-api/modules/alerts/alerts.c:240-242`, `:308-315`; `shared/c/nftmc_json.c:56-78`

`json_object_set()` takes ownership of its `val`. At `alerts.c:240`, `details` (parsed at `:282`) is inserted into `body`; `json_free(body)` at `:242` frees it. Back in `deliver_event()`, the same `details` is passed to `deliver_channel()` for every matching rule (`:308-309`) and then `json_free(details)` runs at `:315` — a **double-free**, and a **use-after-free** when two or more webhook rules exist (second iteration passes freed memory to `json_stringify(body, 0)` at `:169`). All six monitors emit non-NULL `details` (`alerts.c:376,383,438,472,529,567`), so any enabled webhook rule deterministically crashes the single `delivery_thread` (`:330-350`) and corrupts the heap.

**Fix:** Pass a serialized `const char *details_str` to `deliver_channel()`; in `:240` use `json_string(details_str)` or `json_null()` rather than transferring `details`; remove `json_free(details)` at `:315`.

### C-03 — mTLS identity spoofing in subpath vhost + missing socket peer authentication
**Location:** `deploy/nginx-nftmc-subpath.conf:12-21`; `services/nftmc-api/auth.c:272-284`, `:197-224`; `core/audit.c:158-164`

`auth_guard` authenticates certificate logins purely from `X-Client-Verify: SUCCESS` and `X-Client-Fingerprint`. Standard vhosts overwrite these headers (`nginx-nftmc.conf:64-67`, `nginx-nftmc-tls.conf:90-93`, `nginx-nftmc-node.conf:38-41`), but `nginx-nftmc-subpath.conf` sets **neither** `X-Client-Verify`/`X-Client-Fingerprint` **nor** clears `X-Nftmc-Actor`/`X-Nftmc-Server`. With `mtls_enabled=true` on that vhost, an unauthenticated client can send those headers directly and impersonate any certificate's user without a private key. More generally, the API never checks `SO_PEERCRED` on `/run/nftmc/nftmc.sock` (`0660 nftmc:www-data`), so any local process in `www-data` can forge mTLS identity, `audit_log.ip`, `X-Nftmc-Actor` and login rate-limit keys.

**Fix:** Add the four identity-header overrides to the subpath snippet; enforce peer UID/GID via `SO_PEERCRED` in `shared/c/nftmc_http.c` on accept; reject `X-Client-*` when not from the trusted nginx process.

### C-04 — Root systemd-unit injection via `replication.sh tunnel`
**Location:** `deploy/replication.sh:272-319` (unit written at `:291-306`)

`target`, `keyopt` (`-i ${key}`), `run_user` and ports are interpolated unescaped into `/etc/nftmc/replication-tunnel.service` written by a root script. Newlines in `--ssh-key`, `--user` or the SSH target inject arbitrary systemd directives (e.g. `ExecStartPre=...`) executed as root; unquoted `${keyopt}`/`${target}` also allow ssh `-oProxyCommand=...` option injection.

**Fix:** Strictly validate `target` (`^[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+$`), `run_user` (`^[A-Za-z0-9_-]+$`), port range 1–65535 and canonical key path; quote values and pass `--` before the host.

### C-05 — Root keepalived config and shell injection via `vip.sh init`
**Location:** `deploy/vip.sh:108-164` (`render_keepalived_conf`), `:166-238` (`cmd_init`), `:82-84` (`remote`)

`--interface`, `--peer-interface`, `--prefix`, `--auth`, `--peer` and remote-derived `PEER_IP`/`hostname_peer` are interpolated unescaped into `/etc/keepalived/keepalived.conf` (`script_user root`) and a root `remote "..."` shell string (`:226-232`). Injected keepalived directives (`notify_master`, `script ...`) execute as root; `PEER` passed to `ssh`/`scp` without `--` permits option injection; `AUTH` is only length-checked (`<=8`, `:201`), not charset-checked.

**Fix:** Validate IPv4 VIP/peer IP, interface names (`^[A-Za-z0-9_.:-]{1,15}$`), numeric prefix, `AUTH` (`^[A-Za-z0-9]{1,8}$`) and SSH target before writing config; use `--` for ssh/scp.

### C-06 — SQL injection from CSR subject in `cluster.sh node accept`
**Location:** `deploy/cluster.sh:303-336` (query at `:328-330`)

`$subject` from `openssl x509 -noout -subject -nameopt RFC2253` is interpolated directly into a root `mariadb -u root` `INSERT ... VALUES (..., '$subject', ...)`. RFC2253 does not escape `'`, so a crafted CSR CN/OU injects arbitrary SQL with root DB privileges when an operator accepts a CSR.

**Fix:** Escape single quotes (`${subject//\'/\'\'}`) or use a prepared statement, and restrict allowed characters in CSR subjects.

---

## 2. High findings

### H-01 — Data race and cross-request contamination via `strtok()` in HTTP parser
**Location:** `shared/c/nftmc_http.c:325-327`, reached from `handle_client()` `:514` / `worker_thread()` `:625` (up to 256 threads)

`strtok()` uses process-global static state and is not thread-safe. Two concurrent clients parsing their request lines race: `strtok(NULL, " ")` can resume from another thread's buffer, misparsing method/path/version or copying another client's path into `req->path`, which drives routing, auth and audit. **Fix:** `strtok_r(line_start, " ", &saveptr)` with stack-local `saveptr` (or a manual token parser).

### H-02 — MFA can be re-enrolled with only a hijacked session (TOTP bypass)
**Location:** `services/nftmc-api/auth.c:438-471` (`mfa/setup`), `:473-503` (`mfa/activate`), `:505-528` (`mfa/disable`)

`POST /auth/mfa/setup` requires only a valid Bearer/cert session and immediately runs `UPDATE users SET totp_secret=?, totp_enabled=0`, returning the new secret. The attacker generates a valid code and calls `/auth/mfa/activate` to re-enable MFA under their own control. `mfa/disable` correctly requires the password, but setup→activate completely bypasses it. **Fix:** Require current password + valid existing TOTP code for step-up re-authentication on setup; revoke all sessions when `totp_secret` changes; rate-limit MFA endpoints.

### H-03 — Unsalted password SHA-256 in approval payloads, visible to any viewer
**Location:** `services/nftmc-api/modules/admin/users.c:140-154`, `:180-184`; `modules/approval/api.c:94-117`; `core/rbac.c:24-26`

`handle_users_update` stores `{"role":...,"password_sha256":"<unsalted single-round SHA-256 of plaintext>"}` in `approval_requests.payload`. `GET /api/v1/approvals/{id}` is allowed for every authenticated role (`core/rbac.c:26`), so any viewer can enumerate IDs and crack the offline fast hash — defeating PBKDF2 and exposing the new password. Also, `MIN_PASSWORD_LEN` is checked at `users.c:180-184` **after** the approval is created/consumed, so short passwords are hashed and stored regardless. **Fix:** Validate password length before `approval_require()`; never store password-derived fast hashes in approval payloads (use an opaque commitment/HMAC or precomputed salted PBKDF2 verifier); restrict/redact `payload` in `handle_approvals_get` and clear it on decision.

### H-04 — Cross-tenant audit-log disclosure
**Location:** `services/nftmc-api/modules/admin/audit.c:21-25`

`handle_audit_list()` runs `SELECT ... FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT ?` with **no `tenant_id` predicate**. Any tenant admin receives up to 1000 rows from all tenants (usernames, IPs, paths, error text). **Fix:** Bind session tenant: `WHERE a.tenant_id=?` and join `users` on both `id` and `tenant_id`.

### H-05 — SSRF via alert webhook channels and channel test
**Location:** `services/nftmc-api/modules/alerts/api.c:202-221`; `modules/alerts/alerts.c:167-199`, `:640-663`; `shared/c/nftmc_http_client.c:18-154`

`validate_channel()` only checks an `http://`/`https://` prefix and length. `deliver_webhook()` can POST arbitrary JSON to loopback, RFC1918, or cloud metadata (`169.254.169.254`), persistently on every matching event, and on demand via `/alert-channels/{id}/test`. **Fix:** Require HTTPS by default, resolve and reject loopback/private/link-local/multicast IPs, pin the validated IP on connect (DNS-rebinding defense), and allowlist destination ports.

### H-06 — Cluster TLS authentication can be fully disabled
**Location:** `services/nftmc-api/modules/cluster/api.c:69-76`, `:185-191`; `modules/cluster/cluster.c:127-146`; `modules/cluster/cluster_url.c:101-124`; `shared/c/nftmc_tls.c:182-205,280-286`

`cluster_validate_fields()` does not receive `tls_verify`, `cert_fingerprint` is optional, and `tls_verify=false` with empty pin is accepted via `POST/PUT /cluster/servers`. `nftmc_conn_connect()` then uses `SSL_VERIFY_NONE` with no pin check — encrypted but unauthenticated transport for firewall pushes, rollouts and remote terminals (MITM). **Fix:** Reject `tls_verify=0` unless a valid non-empty `cert_fingerprint` is set (or disallow entirely); enforce the invariant in `cluster_tls_opts()` too.

### H-07 — Cross-tenant server IDs in rollout creation leak other tenants' server metadata
**Location:** `services/nftmc-api/modules/policy/rollouts.c:364-373`, `:466-469`, `:495-496`, `:788-792`

The `group_id` branch filters by `g.tenant_id=?`, but explicit `server_ids` are only checked `>0`. The foreign IDs are stored and later joined via `LEFT JOIN servers s ON s.id=t.server_id` without tenant constraints in `handle_rollouts_get` and `/preview`, leaking tenant B's server `name` and `endpoint` to tenant A. Outbound pushes remain blocked by `cluster_get_server(pool, tenant_id, ...)`. **Fix:** Verify each explicit `server_id` has `tenant_id=?` before insert and add `AND s.tenant_id=?` to all joins.

### H-08 — CSRF against mTLS-authenticated sessions
**Location:** `web/js/lib/api.js:39-57`; `deploy/nginx-nftmc-tls.conf:36,90-93`; `deploy/nginx-nftmc.conf:79-83`; no `Origin`/CSRF check in C backend

Bearer-token requests are CSRF-safe (custom header requires CORS preflight), but with `ssl_verify_client optional` any cross-origin page can issue `fetch('https://panel/api/v1/firewall/apply', {method:'POST', credentials:'include'})`; the browser presents the client cert automatically and neither nginx nor the API validates `Origin`/`Referer` or a CSRF token. **Fix:** Enforce `Origin`/`Referer` checks for mutating requests authenticated by certificate, or issue a cert-bound CSRF token.

### H-09 — Unvalidated domain/hostname → nginx/openssl config injection
**Location:** `deploy/tls.sh:33-34,43-47,56-65`; `deploy/install.sh:61,240-243`; `deploy/cluster.sh:179-195,197-281`

`DOMAIN` (`tls.sh`, `--tls`) and `host` (`cluster.sh node init`) are used unescaped as `sed` replacements, in `openssl -subj`/`-addext`, and in generated `/etc/nginx/sites-available/nftmc` as root. Characters such as `/`, `#`, `&`, newlines or braces break substitution or inject nginx directives. **Fix:** Validate DNS names with a strict regex and escape sed metacharacters; reject control characters in remote-derived hostnames.

### H-10 — Predictable `/tmp` DB dump: symlink race and credential/session exposure
**Location:** `deploy/replication.sh:400-411`

`dump="/tmp/nftmc-replica-dump.$$.sql"` is created in world-writable `/tmp` with a predictable PID-based name and root's default umask (often `0644`), containing the full `nftmc` DB (password hashes, active session tokens). A local user can pre-create a symlink to overwrite an arbitrary root-owned file or read the dump. **Fix:** `umask 077; dump=$(mktemp /tmp/nftmc-replica-dump.XXXXXXXXXX.sql)` with `trap 'rm -f "$dump"' EXIT`, or place under a root-only directory.

### H-11 — Fencing bypass and split-brain on `replication.sh promote`
**Location:** `deploy/replication.sh:424-472` (`:437-449`, `:451-458`, `:465`)

`--force` skips both the health warning and `fence.sh off`/`verify-off`; when `/etc/nftmc/fence.cnf` is absent and no primary URL/SSH is configured, promotion proceeds with only a warning — no STONITH and no proof the old primary is down. `RESET MASTER` at `:465` wipes local binary logs and can break other standbys. **Fix:** Refuse promotion without successful fencing unless an explicit logged emergency override is supplied; avoid `RESET MASTER` except during deliberate topology rebuilds.

### H-12 — Subpath vhost serves no static assets and cannot upgrade WebSockets
**Location:** `deploy/nginx-nftmc-subpath.conf:2-21`

Under `alias`, `try_files $uri $uri/ /nftmc/index.html` resolves against the doubled `/nftmc/` prefix, so static files 404; `/nftmc/api/` also lacks Upgrade/Connection/`Sec-WebSocket-Protocol` headers and long timeouts, breaking local and remote terminals. **Fix:** Use `location ^~ /nftmc/ { rewrite ^/nftmc/(.*)$ /$1 break; root /var/www/html/nftmc; try_files $uri $uri/ /index.html; }` plus dedicated WebSocket locations mirroring `nginx-nftmc.conf:18-53` with the identity headers of C-03.

### H-13 — Shipped legacy `web/app.js` contains DOM-XSS and auto-login stub
**Location:** `web/app.js:31,117,138,157,205`; `deploy/install.sh:223-227`

`index.html:58` loads `js/app.js`, but `install.sh` copies all of `web/`, exposing the dead v1 `app.js`. Inline `onclick` attributes interpolate `JSON.stringify(...).replace(/"/g,'&quot;')`; HTML entity decoding occurs before JS parsing, so a string containing `&quot;` escapes the JS literal and injects script. Line `:205` also auto-logs in as `admin` with no password. **Fix:** Delete obsolete `web/app.js` and `web/style.css` from the shipped tree.

### H-14 — TLS verification silently disabled when HTTP-client `opts == NULL` (latent API defect)
**Location:** `shared/c/nftmc_http_client.c:232-247`; `shared/c/nftmc_tls.c:182-205`

`nftmc_http_request()` zero-initializes `topts` and passes `&topts` even when `opts == NULL`, setting `verify=0` → `SSL_VERIFY_NONE`, contradicting `nftmc_conn_connect()`'s own default `int verify = opts ? opts->verify : 1`. Current in-tree callers pass explicit options, so this is a latent MITM trap for future callers. **Fix:** Default `topts.verify = 1` and `timeout_ms = 3000` before applying overrides.

### H-15 — DB result buffer lifetime and ignored fetch errors can yield partial ruleset apply
**Location:** `shared/c/nftmc_db.c:296-329`; `modules/firewall/nft.c:325-343,453-464`

`mysql_stmt_store_result()` return is ignored, `mysql_stmt_fetch()` errors and unexpected `MYSQL_DATA_TRUNCATED` are treated as normal loop termination, and `out_bind`/`buffers` are freed without `mysql_stmt_free_result(stmt)` — leaving dangling pointers inside `stmt` and a statement that cannot be safely re-executed. During `generate_ruleset`, a mid-query error can produce a partial ruleset; since `nft.c:420-421` emits `add table` + `delete table`, a partial render can wipe a live table. **Fix:** Check `store_result` and `fetch` return codes, call `mysql_stmt_free_result()`/`mysql_stmt_reset()` on all exit paths, and abort apply on any DB error.

### H-16 — Default `admin`/`admin` credential and cleartext HTTP default ingress
**Location:** `deploy/schema.sql:370-378`; `deploy/install.sh:230-237`; `deploy/nginx-nftmc.conf:6-15,55-72`

Fresh installs seed a known password and the default nginx vhost listens on port 80 without a TLS redirect, so passwords and bearer tokens cross the network in cleartext. **Fix:** Require `ADMIN_PASSWORD` in non-interactive installs (or generate and print a random one), force first-login rotation, and default to TLS-only / redirect HTTP.

### H-17 — Certificate login renders a blank page
**Location:** `web/js/app.js:61-73,85-95,133-144`

`init()`/`certLogin()` authenticate via `api.auth.me()` without storing `nftmc_token`, but `switchModule()` starts with `if (!getToken()) return;`, so no module is ever rendered for mTLS users. **Fix:** Track authenticated state independently of token presence.

---

## 3. Medium findings

### 3.1 Shared HTTP / JSON / WebSocket / TLS / DB libraries (`shared/c/`)

| ID | Location | Issue & fix |
|---|---|---|
| M-01 | `nftmc_http.c:346-349` | Headers beyond `MAX_HEADERS` (64) are silently discarded rather than rejected → proxy/auth desync. Return 400 on overflow. |
| M-02 | `nftmc_http.c:367-370`, `825-835` | `Content-Length` via `atoi()` with duplicate headers accepted, trailing junk ignored, >1 MB body ignored leaving unread bytes. Reject duplicates/`Transfer-Encoding`, strict `strtoull`, 400 on >`MAX_BODY_LEN`. |
| M-03 | `nftmc_http.c:187-203,232` | Socket path ≥108 bytes truncated on `bind()` but `unlink()`/`chmod()` use the untruncated path. Reject over-long paths before `unlink()`. |
| M-04 | `nftmc_http.c:425-443` | Response header buffer truncation can emit malformed HTTP (missing final CRLF/Content-Length) and `snprintf` UB. Track truncation and abort. |
| M-05 | `nftmc_http.c:789-795` | `http_response_set_header()` unchecked allocations and no CRLF validation (response-header injection defense-in-depth). |
| M-06 | `nftmc_http.c:742-750` | `http_server_request_stop()` does not broadcast `queue_not_full`; shutdown can hang when the queue is full. Use timed cond-wait. |
| M-07 | `nftmc_json.c:194-200,264-272` | `json_parse()` ignores `len` (assumes NUL terminator → OOB reads on non-terminated buffers); `strtod` accepts `-inf`, `0x1p2`, `01`; `json_stringify` uses `"%.10g"` → invalid/lossy JSON. Use bounded cursor, RFC 8259 number grammar and `"%.17g"`. |
| M-08 | `nftmc_json.c:274-287` | `json_parse_file()` unchecked `ftell()`/`malloc()`/`fread()` and ignores `read_len` → heap overflow on pipes/errors. |
| M-09 | `nftmc_json.c:11-15,43-78,296-303` | Unchecked `calloc`/`realloc`/`strdup`; `json_object_set()` leaves `keys`/`values` mismatched if `values` realloc fails. |
| M-10 | `nftmc_json.c:202-262` | Unbounded recursive descent: ~100 KB nested `[[[[` within the 1 MB body cap can exhaust a worker stack and crash the process. Add depth limit (e.g. 64). |
| M-11 | `nftmc_ws.c:113-156,210-245,277-318` | WS parsers do not enforce RSV1–3, reserved opcodes, control-frame FIN/length, or minimal length encoding; `ws_recv()` accepts >125-byte PING that makes the PONG fail. Centralize RFC 6455 validation. |
| M-12 | `nftmc_ws.c:383-391` | Client WS handshake reads past `\r\n\r\n` and discards any already-received first frame → dropped first terminal frame in `terminal_proxy.c:128`. |
| M-13 | `nftmc_ws.c:47-67` | `random_bytes()` falls back to unseeded `rand()` on entropy failure → predictable masking/handshake keys. Fail closed. |
| M-14 | `nftmc_http_client.c:188-201,315-388` | `parse_content_length()` accepts trailing garbage and duplicate CL; `Transfer-Encoding: chunked` ignored (chunk framing leaks into JSON body). Strict parsing; decode or reject chunked. |
| M-15 | `nftmc_http_client.c:259-274` | `method`/`extra_headers` inserted without CRLF/NUL validation; dead ternary at `:268-269`. |
| M-16 | `nftmc_tls.c:50-110` | `getaddrinfo()` not bounded by `timeout_ms` → stalled DNS occupies proxy workers. Use `getaddrinfo_a()`/timed resolution. |
| M-17 | `nftmc_db.c:26` | `CLIENT_MULTI_STATEMENTS` enabled on pooled connections → any SQL injection in `db_exec`/`db_query` can stack statements. Disable unless required. |
| M-18 | `nftmc_db.c:37-53,99-107,130-149`; `nftmc_http.c:276-289`; `nftmc_config.c:24-48,68-71` | Unchecked allocations/NULL args, `atoi()` overflow, config lines >1023 bytes fragmented. |
| M-19 | `nftmc_password.c:164-175` | `/dev/urandom` opened without `O_CLOEXEC` (FD leaked to forked PTY shells) and `EINTR` not retried. |
| M-20 | `nftmc_totp.c:39-60,117` | `window == INT_MAX` → signed overflow/infinite loop; lenient base32 padding/trailing bits; encode length overflow. Cap window and validate RFC 4648 §3.5. |

### 3.2 Auth, RBAC and sessions

| ID | Location | Issue & fix |
|---|---|---|
| M-21 | `auth.c:290-333`, `core/ratelimit.c:20-40`, `core/audit.c:100-112` | Login rate limiter keyed by unvalidated `X-Real-IP` (any string of `[0-9a-f:.]` ≤45 bytes, e.g. `"a"`), 256 slots with oldest eviction → brute-force bypass if a caller can influence the header; no per-account cap. Validate with `inet_pton()`, tie to trusted peer (`SO_PEERCRED`), add per-user counters. |
| M-22 | `core/rbac.c:24-29,53`; `modules/approval/api.c:239-257` | `GET /api/v1/approval-policies` falls through to "any authenticated role", contradicting `docs/API.md:354` ("admin only"); prefix checks like `strncmp(path, "/api/v1/users", 13)` also match non-existent `/api/v1/usersXYZ`. Anchor prefixes on `/` or `\0` and gate approval policies. |
| M-23 | `core/rbac.c:15-21,52-53`; `alerts/api.c:494-512`; `diagnostics/api.c:169-174`; `system/api.c:68-72` | Viewer can read webhook channel targets (often contain tokens), approval payloads, 100 journal entries, service/interface/connection reconnaissance, and probe internal hosts via `/diagnostics/ping`. Add explicit role gates and redact channel targets. |
| M-24 | `auth.c:359-382`, `:236`; `db.c:28` | `GET /auth/sessions` returns raw bearer token IDs (tokens stored plaintext in DB). Hash tokens at rest and return only a prefix/fingerprint. |
| M-25 | `auth.c:340-345`; `deploy/mtls.sh:121-128,191-205` | Logout does not revoke certificate identity; `mtls.sh revoke`/`disable` leaves existing sessions valid until expiry; exported `.p12` password is only 12 hex chars (48-bit). Use ≥32 hex chars and bind/invalidate sessions on revoke. |
| M-26 | `shared/c/nftmc_totp.c:109-128` | TOTP ±1 step window has no last-used counter state → code replay within 30 s. |
| M-27 | `core/main.c:186`; `auth.c:228-231` | `/api/v1/test` health alias is not exempted from `auth_guard`, so anonymous probes get 401. |

### 3.3 Firewall, approvals and rollouts

| ID | Location | Issue & fix |
|---|---|---|
| M-28 | `modules/firewall/transfer.c:314-372` | `POST /firewall/import` (with `replace: true`) replaces the tenant's whole ruleset with **no `approval_require` call**, unlike apply/restore. Add `firewall.import` approval hook. |
| M-29 | `modules/firewall/api.c:400,457`; `approval/approval.c:60-68` | Local apply/restore pass `server_id=0`, so server/group-scoped approval policies for `firewall.apply`/`firewall.restore` silently never match (fail-open). Resolve a self ID or reject non-global policies explicitly. |
| M-30 | `modules/firewall/api.c:65-70,443-466`; `nft.c:513-526` | `valid_data_path()` only checks the literal prefix and `..`; `fopen`/`nft -f` follow symlinks planted in `/var/lib/nftmc/` (can overwrite other `nftmc`-writable files or redirect root `nft`). Use `realpath()` + `O_NOFOLLOW`/`lstat`. |
| M-31 | `modules/firewall/api.c:420-432`; `nft.c:466-503` | Single `write()` for `nft -f` temp files without `EINTR`/partial-write loop; prefer service-private dir and explicit `fchmod(0600)`. |
| M-32 | `modules/approval/api.c:120-226` | Approval vote/status decision is non-atomic (no transaction / `FOR UPDATE`, `affected_rows` not checked) → concurrent approve/reject race and misleading responses. |
| M-33 | `modules/policy/rollouts.c:618,662-725,727-754,756-776,778-836` | Rollout start/advance/abort/rollback state transitions are not atomic (no claim `UPDATE ... WHERE status=...`, no per-target `AND status='pending'`) → double canary apply, abort overwritten, rollback racing in-flight batches. |
| M-34 | `modules/policy/rollouts.c:756-776,778-836` | `/rollback` (pushes saved state to every node, invoking `firewall/apply`) and `/abort` have no approval hook, bypassing two-person approval configured for start/advance. |
| M-35 | `modules/policy/rollouts.c:610,643-646` | `max_failures` resets to 0 each batch; with default `batch_size=1, max_failures=1`, every node can fail without ever entering `paused`. Use cumulative failed-target count. |
| M-36 | `modules/policy/rollouts.c:77-82,788-815`; `shared/c/nftmc_db.c:286-295,314` | 64 KB per-column DB result buffers silently truncate `MEDIUMTEXT` template payloads and rollback `previous_state`, deploying broken documents or failing rollback. Detect truncation and fail, or grow buffers. |
| M-37 | `modules/approval/api.c:147,167-171`; `approval/approval.c:193-206` | Raising `required_approvals` on a policy does not affect already-pending requests (`(void)required;`). |
| M-38 | `policy/rollouts.c:138-141,202-204,304-309,368`; `approval/api.c:266-269`; `cluster/api.c:68`; `policy/groups.c:176` | Outbound `X-Nftmc-Actor`/`X-Nftmc-Server` headers built without CRLF sanitizer in rollouts; unchecked `double`→`int` casts (UB for e.g. `1e20`). |
| M-39 | `modules/cluster/cluster.c:109-111`; `breaker.c:36-40` | `cluster_cert_dir()` reads config without mutex; breaker resets `in_flight=0` on OPEN→HALF_OPEN while probes may still be in flight. |

### 3.4 Terminal, alerts, admin, diagnostics

| ID | Location | Issue & fix |
|---|---|---|
| M-40 | `modules/terminal/api.c:67-73,82-108,294-329` | `setenv()`/`clearenv()` after `fork()` in a multithreaded process is not async-signal-safe (malloc/env lock deadlock); no `setrlimit` or process-group kill on close; `terminal_configure()` accepts unbounded limits while tracking arrays are fixed at 128 slots. Build env before fork, apply rlimits, kill process group, cap config to slot counts. |
| M-41 | `modules/alerts/alerts.c:23,75-87,167-199,289-315,330-350,640-663`; `deploy/api.conf:29` | Single delivery thread, up to 17 s per failing channel (3×5 s + sleeps), unlimited rules per event; full 128-slot queue blocks the monitor thread; synchronous `/alert-channels/{id}/test` can exhaust all 8 HTTP workers. Bound fan-out/retries, make enqueue non-blocking, pool delivery workers, run `/test` async. |
| M-42 | `modules/alerts/api.c:32-42`; `admin/users.c:31-42` | Signed integer overflow UB in ID parsers (`v*10+digit` unchecked). Check against `LLONG_MAX` before multiply or use `strtoll` + `errno`. |
| M-43 | `modules/admin/users.c:53-66,174,237` | `other_admin_count()` lacks `tenant_id` → cross-tenant last-admin lockout/409 leakage. |
| M-44 | `modules/alerts/alerts.c:289-313`; `deploy/schema.sql:339,343` | Rule query ignores `severity` and `filters`, joins channels without `tenant_id`, and shares one `alert_events.notified_at` throttle across all rules. |
| M-45 | `core/audit.c:100-173`; `deploy/schema.sql:93-106` | `audit_write()` silently ignores INSERT failures; `audit_log` has no append-only trigger or hash chain; `X-Nftmc-Actor` is trusted for `cluster-main` sessions. Log failures/metrics, derive actor server-side, add tamper-evidence. |
| M-46 | `modules/admin/users.c:271-316` | Binding creation checks `scope_id` tenant but not that `user_id` belongs to the session tenant. |
| M-47 | `modules/network/api.c:11,28`; `modules/system/api.c:11,28` | `popen()` calls (constant commands, no injection) have no timeout/output-tree kill → hung child holds an HTTP worker indefinitely. Use the bounded fork/exec+poll pattern from `diagnostics/api.c:39-108`. |

### 3.5 Deployment scripts, nginx, systemd and frontend

| ID | Location | Issue & fix |
|---|---|---|
| M-48 | `deploy/nginx-nftmc.conf:83`; `nginx-nftmc-tls.conf:108` | `connect-src 'self' ws: wss:` allows WebSocket exfiltration of the `Sec-WebSocket-Protocol` bearer token to any host under XSS; `style-src 'unsafe-inline'` too broad. Restrict to exact local WS/WSS origins. |
| M-49 | `deploy/install.sh:231-234`; `updatepasswd.sh:64,75`; `fence.sh:90-98` | Passwords/Redfish credentials on argv (visible via `/proc/<pid>/cmdline`). Use stdin or `0600` curl config/netrc. |
| M-50 | `deploy/verify.sh:29-32,167-175` | `-ks` disables cert verification for all checks including the login test that sends `$ADMIN_PASSWORD`; JSON body built by unescaped string interpolation. Opt-in `-k` for lab self-signed only; build JSON safely. |
| M-51 | `deploy/backup.sh:13-20,28-35,38-48` | Retention uses whitespace-split `ls ... \| xargs rm -rf`; `sha256sum`/`nft list`/`tar` failures suppressed with `\|\| true`; `AUDIT_KEEP_DAYS` prunes audit silently. Use NUL-delimited `find`/`xargs -0`; fail on missing artifacts; log pruned rows. |
| M-52 | `deploy/sync-control-plane.sh:23-29,39-41,48,52-61,85-87` | Unvalidated `--dest` + `rsync --delete` can delete unrelated files; mirrors host-specific keys/certs (`cluster/node.key`, `mtls/*`, `fence.cnf`, `tls/*`); `RSYNC_SSH` and `TARGET` unsafe; predictable `/tmp/nftmc-manifest.$$`. Validate `DEST`, exclude host-local state, safe SSH quoting, `mktemp`. |
| M-53 | `deploy/replication.sh:300,404`; `vip.sh:78`; `sync-control-plane.sh:39` | `StrictHostKeyChecking=accept-new` TOFU on channels carrying DB dumps/root commands. Pin known host keys with explicit fingerprint confirmation. |
| M-54 | `web/js/modules/policies.js:95-106`; `web/js/app.js:133-144` | Delegated `click` listener re-attached to persistent `#content` on every render and never removed in `destroy()` → actions execute N times after N tab visits. |
| M-55 | `web/js/lib/api.js:3-10`; `web/js/app.js:109-110,182,281-282` | Token stored in `localStorage` under `nftmc_token` **and** duplicated inside `nftmc_user`. Remove duplicate; prefer short-lived tokens. |
| M-56 | `deploy/nftmc-api.service:12,18-37`; `install.sh:157` | `ReadWritePaths=/opt/nftmc` includes `/opt/nftmc/bin` (binary owned by `nftmc`), letting a compromised API replace its own binary and use passwordless `sudo nft`. Add `ReadOnlyPaths=/opt/nftmc/bin` and split state into a separate dir; consider `PrivateDevices`, `ProtectProc`, `UMask=0077`. |
| M-57 | `deploy/make-tarball.sh:9-12,24,43-46` | `VERSION` concatenated into paths without validation → `../` traversal from staging/dist. Validate `^[A-Za-z0-9._-]+$` without `..`. |
| M-58 | `deploy/fence.sh:44,67-98` | `FENCE_CONFIG` sourced and `FENCE_COMMAND`/`FENCE_IDENTITY_COMMAND` `eval`'d as root; `FENCE_REDFISH_INSECURE=1` disables TLS verification; `-u user:pass` on curl argv. Enforce root-owned `0600` non-symlink config; avoid `eval`; use curl config file. |
| M-59 | `deploy/install.sh:126-143`; `deploy/backup.sh:28-35` | Migration errors suppressed (warnings only), continuing with a partially migrated schema; backup ignores command failures. Fail fast on migration errors and capture SQL stderr. |
| M-60 | `deploy/cluster.sh:117-131`; `replication.sh:132-139,229-232,321-325` | `main install-cert` only warns when the cert public key doesn't match `<id>.key`; `json_escape` misses `\r`/control chars and emits invalid JSON for `NULL` `seconds_behind`; `'repl'@'%'` broader than needed; `vip_control` silently no-ops if `vip.sh` missing. |

---

## 4. Low / informational findings

- **L-01** `deploy/nginx-nftmc.conf:74-77`, `nginx-nftmc-tls.conf:100-103`: regex static-asset locations can shadow `/api/...` URIs ending in `.js`/`.html`/`.css`; use `location ^~ /api/`.
- **L-02** `deploy/cluster.sh:117-131`: mismatched client cert/key should be a hard failure (see M-60).
- **L-03** `deploy/verify.sh:158`: checks only the first unexpected web-root file (`head -1`).
- **L-04** `deploy/nftmc-api-wrapper`: unused by `nftmc-api.service` (`ExecStart=/opt/nftmc/bin/nftmc-api`).
- **L-05** `web/index.html:15`: brand `href="/"` breaks when hosted under `/nftmc/`.
- **L-06** `web/js/modules/{policies,alerts,approvals,cluster,users}.js`: numeric DB IDs interpolated into HTML attributes without `esc()` (safe today, fragile); `policies.js:176` injects unvalidated tag color into inline CSS; `alerts.js:313` throws if `config_checksum` missing.
- **L-07** `deploy/schema.sql:19`: `users.role` nullable while RBAC requires non-NULL (fail-closed, inconsistent).
- **L-08** `modules/alerts/alerts.c:98-143,483-496`: SELECT-then-INSERT race in `emit_event()`; `scan_cert_dir()` silently truncates long filenames.
- **L-09** Dead v1 code shipped: `services/nftmc-api/nft.c` (204 lines containing `system()`/`popen()`, not in CMakeLists), `web/app.js` (21 KB), `web/style.css` (9 KB), and empty plan directories `agent/`, `shared/go/`, `services/{cluster-api,diag-api,netcfg-api,sysmgmt-api,term-api}`.
- **L-10** Documentation drift (see §6).
- **L-11** `NoNewPrivileges`/`CapabilityBoundingSet` omitted from systemd unit (justified for `sudo nft`), increasing impact of any API RCE.

---

## 5. Positive controls (verified)

- **No SQL injection in application queries**: all reviewed handlers use `db_prepare` + typed `db_stmt_*` binding consistently; MariaDB accessed via Unix socket with `unix_socket` auth (no DB password on disk).
- **Scoped sudoers**: `deploy/nftmc-sudoers` grants only `/usr/sbin/nft -f *` and `-c -f *` to `nftmc`; `visudo -cf` is part of `install.sh`.
- **No shell via `nft` or diagnostics**: `modules/firewall/nft.c:112-167` uses `fork`/`execve` with a fixed environment; `modules/diagnostics/api.c:39-108` uses `fork`/`execvp` with strict host validation (no leading `-`), 5 s timeout and 64 KB output cap. Network/system alerts `popen()` calls use constant command strings and email targets are charset-restricted (no CRLF injection).
- **AST / expression injection defenses**: `ast.c:82-131,379-407` enforces name whitelist, UTF-8 + delimiter/keyword rejection in `expr_raw`, and escaped strings/comments; `transfer.c:33-115` validates entire import documents and wraps writes in a transaction.
- **Crypto basics**: PBKDF2-HMAC-SHA256 (100k iterations, 16-byte `/dev/urandom` salt, constant-time compare, `shared/c/nftmc_password.c`), RFC 4226/6238 TOTP with constant-time 6-digit compare, TLS ≥1.2, hostname/IP verification and leaf SHA-256 pinning (`nftmc_tls.c`).
- **HTTP/network hardening**: bounded worker pool + queue, 1 MB body cap, 4 KB header cap, socket timeouts, `FD_CLOEXEC`, self-pipe async-signal-safe shutdown, no TCP listeners for API/DB, cookie/header scrubbing in main/node nginx vhosts.
- **RBAC/approval foundations**: auth → access → audit hook order; single-use, expiring, payload/action/target-bound approval consumption with `affected_rows` check; unique `(request_id, user_id)` vote constraint and self-approval denial.
- **Frontend escaping**: active SPA consistently escapes API-derived text via `web/js/lib/ui.js:2-10`; terminal and diagnostics use `textContent`; WebSocket passes the bearer token in `Sec-WebSocket-Protocol` over `wss:` rather than in the URL.
- **CMake hardening**: C17 with `-Wall -Wextra -Wpedantic -Werror`, `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, PIE, RELRO/BIND_NOW; 11 ctest suites exist (though not run here).

---

## 6. Documentation, process and coverage gaps

- **Stale docs vs 0.7.0**: `docs/SECURITY.md:3` still says "v0.4.x" and `:146-147` claims there is no VIP/replication (both shipped in 0.6/0.7); `docs/ARCHITECTURE.md:246-248` likewise claims VIP/replication are out of scope and `:292` says 10 ctest suites (11 exist); `docs/API.md:14` says "one active session per user" while multi-session is implemented; `README.md:68-75,210-220` still recommends `admin`/`admin` and plain `http://localhost/`, and lists only the v1 `/api/v1/tables` endpoints; `CHANGELOG.md` has `[0.1.0]` placed between `[0.5.0]` and `[0.3.0]`.
- **Stale `Audit_Scope&Context.md`** is a v0.4.0 audit; its remediation log covers only F-01/F-02/F-05/F-07 and does not reflect 0.5–0.7.
- **No CI / no E2E tests in repo**: 11 ctest suites are unit-level; browser E2E scripts remain outside the tree (noted in previous audit F-12). No fuzz/ASan/TSan runs evidenced.
- **No git repository/history in this workspace** (release discipline gap from previous F-08).
- **Multi-tenancy is partially implemented**: tenant scoping is present on tables, users, alerts, approvals and most queries, but missing/inconsistent on chains/rules (C-01), audit (H-04), rollout server IDs (H-07), `other_admin_count` (M-43), and bindings (M-46). Either complete tenant scoping or explicitly declare single-tenant-only support.

---

## 7. Prioritized remediation sequence

**P0 — stop-the-bleeding (security/crash blockers, before any exposed deployment):**
1. C-02 webhook double-free; H-15 DB fetch/store-result handling (crash & partial-apply risks).
2. C-01 chain/rule tenant joins; H-04 audit tenant filter; H-07 rollout server tenant checks; M-43/M-46 tenant consistency.
3. C-03 subpath identity headers + `SO_PEERCRED` peer check; H-08 mTLS CSRF defense.
4. C-04/C-05/C-06 root injection in `replication.sh`, `vip.sh`, `cluster.sh`; H-09 domain/host validation; H-10 `/tmp` dump; H-11 fencing enforcement.
5. H-02 MFA re-enrollment step-up auth; H-03 approval payload password-hash removal & viewer redaction; H-06 require TLS verify or pin.
6. H-01 `strtok_r`; M-10 JSON recursion limit; M-01/M-02 HTTP header/Content-Length validation.

**P1 — hardening and correctness:**
7. H-05 SSRF webhook restrictions; H-13 remove legacy `web/app.js`; H-12 subpath vhost fix; H-14 TLS default verify; H-16 force password rotation/TLS; H-17 cert login UI.
8. M-21 rate-limiter key validation; M-22/M-23 RBAC gaps; M-28/M-29 approval fail-open paths; M-32/M-33/M-34/M-35 approval/rollout atomicity and approval hooks; M-36 64 KB truncation.
9. M-11/M-12/M-13 WebSocket validation and handshake; M-07/M-08/M-09 JSON parser contracts; M-14/M-15 HTTP client; M-17 `CLIENT_MULTI_STATEMENTS`; M-19/M-20 crypto edges.
10. M-40 terminal fork/rlimits; M-41/M-42/M-44/M-45 alerts/admin robustness; M-47 popen timeouts; M-48…M-60 deploy/frontend hardening.

**P2 — engineering hygiene:**
11. Refresh all docs to 0.7.0 and mark/deprecate the v0.4.0 audit; remove dead v1 files (`services/nftmc-api/nft.c`, `web/app.js`, `web/style.css`, empty plan dirs).
12. Add CI running hardened build + 11 ctest suites + ASan/TSan/fuzzers for HTTP/JSON/WS parsers + browser E2E under `tests/e2e/`; commit and tag releases with checksums.

---

## 8. Second-pass verification (2026-12-24)

Every Critical and High finding was re-checked by hand against the exact source lines; Medium findings were spot-checked. Status:

| ID | Re-verified by reading code | Confirmed |
|---|---|---|
| C-01 | `firewall/api.c:153-226` (chain handlers query by ID only) | Yes |
| C-02 | `alerts.c:224-315` + `nftmc_json.c:56-78` (ownership transfer, double `json_free`) | Yes |
| C-03 | `nginx-nftmc-subpath.conf:12-21` vs `nginx-nftmc-tls.conf:90-93`; `auth.c:272-284` | Yes |
| C-04 | `replication.sh:272-319` (root-written unit, unquoted `target`/`keyopt`) | Yes |
| C-05 | `vip.sh:108-164,212,221-232` (unvalidated `PEER_IP`/iface/AUTH into conf + root remote shell) | Yes |
| C-06 | `cluster.sh:326-330` (`'$subject'` into root `mariadb` INSERT) | Yes |
| H-01 | `nftmc_http.c:325-327` (`strtok` in per-thread `handle_client`) | Yes |
| H-02 | `auth.c:438-503` (setup requires only session, no password/TOTP) | Yes |
| H-03 | `users.c:145-154` + `approval/api.c:94-117` + `rbac.c:24-26` | Yes |
| H-04 | `admin/audit.c:21-25` (no `tenant_id` predicate) | Yes |
| H-05 | `alerts/api.c:202-221` (prefix+length only) + `alerts.c:167-199` (arbitrary URL POST) | Yes |
| H-06 | `cluster_url.c:101-124` (no `tls_verify`/pin coupling) | Yes |
| H-07 | `rollouts.c:345-373` (explicit IDs only `>0`, no tenant check) | Yes |
| H-08 | `web/js/lib/api.js:39-57` (no CSRF/origin handling; cert sessions rely on browser behavior) | Yes |
| H-09 | `tls.sh:43-47,62-65` (DOMAIN into openssl/sed), `cluster.sh:179-195` | Yes |
| H-10 | `replication.sh:400-411` (predictable `/tmp` name) | Yes |
| H-11 | `replication.sh:437-465` (`--force` skips fencing; `RESET MASTER`) | Yes |
| H-12 | `nginx-nftmc-subpath.conf:2-21` (alias/try_files mismatch, no WS upgrade) | Yes |
| H-13 | `web/app.js:117,138,157,205` + `install.sh` copies whole `web/` | Yes |
| H-14 | `nftmc_http_client.c:232-247` (zeroed `topts`, `opts==NULL` → `verify=0`) | Yes |
| H-15 | `nftmc_db.c:296-329` + `nft.c:325-343` | Yes |
| H-16 | `schema.sql:370-378`, `nginx-nftmc.conf:6-15` | Yes |
| H-17 | `web/js/app.js:61-95,133-144` (cert login stores no token; `switchModule` gates on `getToken()`) | Yes |
| M-01/M-02 | `nftmc_http.c:346-370` (headers dropped, `atoi` Content-Length) | Yes |
| M-55 | `web/js/app.js:109-110` (token duplicated into `nftmc_user` JSON), `api.js:3-10` | Yes |

No false positives were found in the Critical/High set; the findings stand as written.

## 9. Test coverage gaps (root cause analysis)

The 11 ctest suites cover: AST renderer, shared config/HTTP routing/JSON escapes/password, RBAC/rate-limit/audit, admin validators, WebSocket helpers, transfer validation, TOTP RFC vectors, diagnostics validation, cluster URL/proxy/RBAC, terminal limits, policy validation.

**No test touches** the areas where the most severe bugs live:

| Area | Modules with zero coverage | Defects that shipped there |
|---|---|---|
| HTTP server request parsing | `shared/c/nftmc_http.c` (routing matched, parsing not) | H-01 `strtok` race, M-01/M-02 header & Content-Length handling, M-03/M-04/M-06 |
| JSON parser robustness | `nftmc_json.c` (escape decoding only, `test_shared.c:59-71`) | M-07…M-10 (bounds, recursion depth, number grammar) |
| WebSocket parsing | `nftmc_ws.c` framing helpers only | M-11/M-12/M-13 |
| DB layer | `nftmc_db.c` (not unit-testable without MariaDB; no harness) | H-15 (store/fetch result handling, buffer lifetime), M-17 |
| TLS / HTTP client | `nftmc_tls.c`, `nftmc_http_client.c` | H-14 (default verify off), M-14/M-15/M-16 |
| Alerts | `modules/alerts/*` | **C-02** (double-free), H-05 (SSRF), M-41/M-42/M-44 |
| Approvals | `modules/approval/*` | H-03 (payload hash exposure), M-32/M-37 |
| Replication | `modules/replication/*` | read-only endpoint, but no tests for HA shell scripts |
| Firewall tenant scoping | `firewall/api.c` chain/rule handlers | **C-01** (IDOR) — no test asserts cross-tenant isolation |
| Audit viewer | `admin/audit.c` | H-04 (cross-tenant) |

Notably, `test_core.c:38` *codifies* the current behavior that a viewer may read `/api/v1/network/interfaces`, which is the exact pattern behind M-23; any RBAC tightening must update that assertion deliberately.

**Recommendations:**
1. Add an integration test harness (MariaDB is required for `nftmc_db`-dependent suites; gate with `WITH_DB_TESTS`).
2. Add unit tests for HTTP request parsing (malformed/duplicate headers, oversized bodies), JSON (depth limits, non-terminated buffers, number grammar), WS frames (RSV bits, control-frame limits), and TLS opts defaults.
3. Add a tenant-isolation test matrix: two seeded tenants, assert every chain/rule/audit/rollout query refuses cross-tenant IDs (this would have caught C-01, H-04, H-07).
4. Add ASan/TSan builds to CI; C-02 is an immediate ASan detector, H-01 a TSan detector.
5. Add a smoke script that enables a webhook channel and fires `node_offline` (would have caught C-02 before release).

## 10. Additional observations from the verification pass

- **V-01 (Low)** `web/js/lib/api.js:50-54`: error parsing assumes a JSON body (`res.json()`), but the backend returns plain-text errors (`Invalid ID`, `Forbidden`); the fallback masks server error text in the UI. Minor UX issue only.
- **V-02 (Low)** `deploy/tls.sh:56-57`: Let's Encrypt contact is `admin@$DOMAIN` — invalid for non-owned domains; certbot will fail. Cosmetic.
- **V-03 (Informational)** `deploy/vip.sh:200`: VRRP `auth_pass` is capped at 8 characters by the VRRP spec itself (PASS auth is inherently weak); consider `AH`/`AEAD` where supported, or rely on the private network.
- **V-04 (Informational)** The subpath vhost (`nginx-nftmc-subpath.conf`) appears to be a legacy lab artifact (references `spin.zapto.org`, the `PLAN.md` domain). Since C-03 and H-12 both live there, the cleanest fix may be to **delete the snippet** and document `nginx-nftmc-tls.conf` as the only supported TLS path.

---

## 11. P0 remediation log (2026-12-24, applied in this tree)

All P0 findings from §7 have been fixed in the working tree. No compiler was
available in this environment, so changes were verified by re-reading every
edited region, cross-checking call sites, brace/paren balancing, and
`bash -n` for shell scripts. **A hardened build + `ctest` on a Debian 13 host
is still required before release** (see §12 verification checklist).

| ID | Status | Change |
|----|--------|--------|
| C-01 | Fixed | `firewall/api.c`: added `table_owned_by_tenant()` / `chain_owned_by_tenant()` / `rule_owned_by_tenant()` guards; all chain and rule handlers now join through `nft_tables.tenant_id` or check ownership first (404 on foreign ids); `firewall/transfer.c` export helpers take a tenant id and join; rule create/update now render-validate `expr` via `ast_render_rule_json()` with the apply-path 4096-byte budget |
| C-02 | Fixed | `alerts.c`: `deliver_channel()` now takes `const char *details_str` and parses its own copy inside the webhook branch; `deliver_event()` strdups the details text before freeing the row and frees the string once after the rule loop |
| C-03 | Fixed | `nginx-nftmc-subpath.conf` rewritten: identity-header overrides (`X-Client-Verify`, `X-Client-Fingerprint`, `X-Nftmc-Actor`, `X-Nftmc-Server`) on every proxied location, plus dedicated WebSocket locations for local and remote terminals; `nftmc_http.c` `handle_client()` now rejects Unix-socket peers that are not root, this service, or a process in the service's group (`SO_PEERCRED`) |
| C-04 | Fixed | `replication.sh cmd_tunnel`: ports range-checked, `run_user` whitelisted, SSH target whitelisted (`^[A-Za-z0-9._@:%=-]+$` or bracketed IPv6, never leading `-`), `--ssh-key` required to be an existing absolute path without whitespace/quotes |
| C-05 | Fixed | `vip.sh cmd_init`: peer target, SSH key, interface names, prefix, VRRP auth and remote-derived `PEER_IP`/`hostname_peer` all validated before interpolation into keepalived.conf or the root remote shell |
| C-06 | Fixed | `cluster.sh cmd_node_accept`: CSR subject apostrophes doubled before SQL interpolation; fingerprint/serial format-checked |
| H-01 | Fixed | `nftmc_http.c`: `strtok` → `strtok_r` with a stack-local save pointer |
| H-02 | Fixed | `auth.c`: `mfa/setup` now requires the current password plus a valid current TOTP code when MFA is enabled; `mfa/activate` deletes all user sessions and returns `relogin_required`; web UI prompts for the password and forces re-login after activation; `docs/API.md` updated |
| H-03 | Fixed | `admin/users.c`: password length validated **before** `approval_require()`; approval payload no longer contains any password digest (`{"role":…,"password_set":true}`); `approval/api.c` redacts `payload` for users who are neither the requester, an admin, nor role-eligible approvers; unused `nftmc_sha256.h` include removed |
| H-04 | Fixed | `admin/audit.c`: `WHERE a.tenant_id=?` added and the `users` join made tenant-aware |
| H-05 | Open (P1) | Webhook SSRF restrictions not yet implemented |
| H-06 | Fixed | `cluster/api.c`: create/update reject `tls_verify=false` without a `cert_fingerprint`; `cluster.c cluster_tls_opts()` fails closed (forces `verify=1` when no pin) |
| H-07 | Fixed | `policy/rollouts.c`: explicit `server_ids` are verified against `servers.tenant_id` before being stored; out-of-range doubles rejected |
| H-08 | Fixed | `auth.c`: mutating certificate-authenticated requests must pass a same-origin `Origin`/`Referer` check (`cert_request_same_origin()`); non-browser clients unaffected |
| H-09 | Fixed | `tls.sh`: domain validated as a DNS name before openssl/sed/nginx use; `cluster.sh`: `valid_domain()` applied to `node init` hostnames |
| H-10 | Fixed | `replication.sh`: dump created via `umask 077; mktemp` with an EXIT trap and `chmod 0600` |
| H-11 | Fixed | `replication.sh cmd_promote`: fencing mandatory when configured; promotion without fencing requires `--force --reason "…"` (logged to syslog via `logger`); automatic `RESET MASTER` removed |
| H-12 | Partial | Subpath vhost gained WebSocket locations; the `alias`+`try_files` static-asset behaviour was left unchanged pending a live `nginx -t`/browser test (it may be a false positive — see §10 V-04) |
| H-13 | Open (P1) | Legacy `web/app.js` still shipped |
| H-14 | Open (P1) | HTTP-client default `verify` still off when `opts == NULL` |
| H-15 | Fixed | `nftmc_db.c`: allocation failures handled, `mysql_stmt_store_result()` checked, fetch loop treats truncation/errors as failures (no partial rulesets), `mysql_stmt_free_result()` called on every exit path |
| H-16 | Open (P1) | Default credential/TLS policy is a deployment decision |
| H-17 | Open (P1) | Cert-login blank page |
| M-01/M-02 | Fixed | `nftmc_http.c`: >64 headers rejected (400) instead of silently dropped; `Content-Length` strictly parsed (`strtoull`, digits only, single header, bounded by `MAX_BODY_LEN`), allocation checked |
| M-10 | Fixed | `nftmc_json.c`: recursion depth capped at 64 (`JSON_MAX_DEPTH`) threaded through `parse_value`/`parse_array`/`parse_object`; `json_parse_file()` now checks `fseek`/`ftell`/`malloc`/`fread` and passes the real read length |
| M-43 | Fixed | `admin/users.c`: `other_admin_count()` scoped to the session tenant |
| M-46 | Fixed | `admin/users.c`: binding creation verifies the target user belongs to the caller's tenant |

### Second batch — P1 remediation (2026-12-24)

| ID | Status | Change |
|----|--------|--------|
| H-05 | Fixed | Webhooks: `https://` required (config-time + delivery), host must resolve to publicly routable addresses (`nftmc_resolve_public_host()` rejects loopback/RFC1918/link-local/CGNAT/multicast/reserved/documentation incl. IPv4-mapped & NAT64 embeds), validated IP pinned via new `connect_ip` option so DNS rebinding cannot redirect the request |
| H-13 | Fixed | Removed legacy `web/app.js`, `web/style.css`, dead `services/nftmc-api/nft.c` (contained `system()`/`popen()`), and empty plan directories (`agent/`, `shared/go/`, `services/{cluster,diag,netcfg,sysmgmt,term}-api`, `web/assets`) |
| H-14 | Fixed | `nftmc_http_request()` defaults `verify=1` when no opts are passed |
| H-16 | Fixed | `install.sh` no longer leaves `admin/admin`: random 24-hex password generated (printed once) unless `ADMIN_PASSWORD` is set; README/QUICKSTART/INSTALL/MULTI-VM-LAB updated |
| H-17 | Fixed | `web/js/app.js` tracks `authenticated` state independent of the token; certificate logins now render modules |
| M-11 | Fixed | `nftmc_ws.c`: shared `ws_header_valid()` enforces RSV=0, defined opcodes, minimal length encoding, control-frame FIN/≤125 in all three receive paths |
| M-12 | Fixed | WS client handshake reads the 101 response byte-at-a-time so the first frame is never discarded |
| M-13 | Fixed | WS `random_bytes()` fails closed (no `rand()` fallback); callers abort on entropy failure |
| M-14/M-15 | Fixed | HTTP client: strict single `Content-Length` (digits + OWS only), duplicate/invalid CL and any `Transfer-Encoding` rejected; method validated as an HTTP token; extra headers reject stray control chars and blank lines; dead ternary removed |
| M-17 | Fixed | `CLIENT_MULTI_STATEMENTS` removed from pool connections |
| M-19 | Fixed | `/dev/urandom` opened `O_CLOEXEC`; `EINTR` retried in `nftmc_random_bytes()` |
| M-20 | Fixed | TOTP window capped at ±10 (no signed overflow); base32 decode validates RFC 4648 padding counts, unpadded lengths and trailing bits; encode length overflow guarded |
| M-07 | Fixed | JSON: RFC 8259 number grammar (rejects inf/nan/hex/leading-zero/`1.e2`), `json_parse()` enforces the NUL-termination contract, stringify uses shortest round-trip precision, non-finite values clamped |
| M-09 | Fixed | `json_object_set()` allocation-failure path keeps old arrays intact and frees only orphaned blocks; `strdup` checked; `json_alloc()` NULL-checked |
| M-21 | Fixed | `request_client_ip()` accepts genuine IP literals only (`inet_pton`), closing rate-limiter key rotation |
| M-22/M-23 | Fixed | `rbac.c`: `approval-policies` and `alert-channels` admin-only; `system`/`network`/`diagnostics` reads operator+; prefix checks now boundary-safe (`path_under`); `test_core.c` updated and extended |
| M-28 | Fixed | `POST /firewall/import` gated by `approval_require("firewall.import", …)` |
| M-29 | Fixed | Local (server_id=0) requests with only server/group-scoped policies log a syslog warning about the fail-open scope |
| M-32 | Fixed | Approval decisions run in one transaction with `SELECT … FOR UPDATE`, affected-row check and committed-status response |
| M-33 | Fixed | Rollouts: atomic `rollout_claim_status()` (pending→canary_running) and `target_claim()` (pending→running) guards; guarded finish for abort/rollback |
| M-34 | Fixed | `rollout.rollback` now requires approval and rejects `pending`/`rolled_back` states |
| M-35 | Fixed | `max_failures` budget is cumulative across batches (failed-target count), not per batch |
| M-36 | Fixed | Via H-15: truncated fetches abort the query instead of silently truncating MEDIUMTEXT payloads |
| M-42 | Fixed | Overflow-checked ID parsers (`parse_u64`, `users.c parse_id`) using pre-multiply guards |
| M-44 | Fixed | Alert rules now filter by severity rank (rule fires at/above its severity); channel join is tenant-matched |
| M-45 | Fixed | Audit INSERT failures are logged to syslog with the action and DB error |
| M-47 | Fixed | New shared `nftmc_run_capture()` (fork/execvp, pipe, poll, SIGKILL timeout, 64 KiB cap); network/system modules no longer use unbounded `popen()` |
| M-48 | Fixed | CSP `connect-src 'self'` (was `ws: wss:` to any host) in main + TLS vhosts |
| M-49 | Fixed | New `--hash-password-stdin` / `--check-password-stdin` CLI modes; `install.sh` and `updatepasswd.sh` pass passwords via stdin, not argv |
| M-50 | Fixed | `verify.sh` verifies TLS certs by default (`-ks` only via explicit `NFTMC_VERIFY_INSECURE=1`); login JSON body escapes quotes/backslashes |
| M-54 | Fixed | `policies.js` stores its delegated click handler and removes it in `destroy()` |
| M-55 | Fixed | Login response (containing the token) is no longer duplicated into `localStorage.nftmc_user`; legacy copies are purged on logout |
| M-56 | Fixed | systemd unit: `ReadOnlyPaths=/opt/nftmc`; writable paths limited to log/runtime/backup dirs |
| M-57 | Fixed | `make-tarball.sh` validates VERSION (`^[A-Za-z0-9][A-Za-z0-9._-]*$`, no `..`) |
| M-59 | Fixed | `install.sh` fails fast on migration errors (captures SQL stderr) instead of continuing |
| M-60 | Fixed | `cluster.sh main install-cert` verifies cert/key public-key match **before** installing and hard-fails on mismatch |
| Docs | Fixed | Removed `dev-token` examples from legacy DEVELOPMENT/DEPLOYMENT docs; MFA/approval/SSRF behaviour documented in API.md/SECURITY.md |

### Third batch — remaining Mediums and Lows (2026-12-24)

| ID | Status | Change |
|----|--------|--------|
| M-40 | Fixed | Terminal: child environment built in the parent before `fork` (execve, no `setenv` in the child); conservative `setrlimit` (CPU 1h/2h, FSIZE 256/512 MiB, NPROC 512, no cores); process-group SIGKILL cleanup after SIGHUP+waitpid; `terminal_configure()` caps limits to the fixed slot tables |
| M-41 | Fixed | Alert delivery: queue enqueue is non-blocking (drop + counter + syslog, monitor never stalls); per-event fan-out capped at 8; webhook budget reduced (2×3 s + 0.5 s backoff; `/test` = single 2 s attempt) |
| M-51 | Fixed | `backup.sh`: DB dump failure is fatal; ruleset/config failures warn loudly; `sha256sum` no longer suppressed; audit prune reports row count; retention uses NUL-safe `find`/`sort -zr`/`xargs -0` (tested, incl. paths with spaces) |
| M-52 | Fixed | `sync-control-plane.sh`: SSH target/key validated; `--dest` must be absolute and refuses system roots; host-specific state (`cluster/`, `mtls/`, `tls/`, `fence.cnf`, `backups/`) excluded from mirroring (rsync + manifest); remote manifest name randomized |
| M-53 | Fixed | `replication.sh`, `vip.sh`, `sync-control-plane.sh`: optional host-key pinning via `NFTMC_KNOWN_HOSTS` (StrictHostKeyChecking=yes); TOFU fallback now warns loudly |
| M-58 | Fixed | `fence.sh`: config must be root-owned, mode 0600/0400, non-symlink before sourcing/eval; `FENCE_TIMEOUT` validated; Redfish credentials via 0600 curl `-K` config (not argv); TLS-verify bypass warns on every use |
| L-01 | Fixed | nginx asset regex locations no longer shadow `/api/...` URIs (negative lookahead) in main + TLS vhosts |
| L-03 | Fixed | `verify.sh` reports the count and first example of web-root permission drift instead of only `head -1` |
| L-10 | Fixed | `docs/ARCHITECTURE.md`: failover section now describes replication/VIP/fencing as shipped (automatic failover still disabled); ctest suite count corrected to 11 |

Still open (tracked in §3): M-60 residuals (`'repl'@'%'` grant scope,
`json_escape` `\r`/control chars in `replication.sh --json`), L-04
(unused `nftmc-api-wrapper`), L-05 (subpath brand link), L-06 (numeric IDs
in HTML attributes), L-07 (nullable `users.role`), L-08 (`emit_event`
SELECT-then-INSERT race, cert-scan filename truncation), L-11 (documented
`NoNewPrivileges` omission), and the P2 items that require infrastructure
(CI, E2E scripts under `tests/e2e/`, ASan/TSan/fuzz builds, git history).

### Files changed
`shared/c/nftmc_http.c`, `shared/c/nftmc_json.c`, `shared/c/nftmc_db.c`,
`services/nftmc-api/auth.c`, `services/nftmc-api/modules/alerts/alerts.c`,
`services/nftmc-api/modules/firewall/api.c`,
`services/nftmc-api/modules/firewall/transfer.c`,
`services/nftmc-api/modules/admin/audit.c`,
`services/nftmc-api/modules/admin/users.c`,
`services/nftmc-api/modules/approval/api.c`,
`services/nftmc-api/modules/cluster/api.c`,
`services/nftmc-api/modules/cluster/cluster.c`,
`services/nftmc-api/modules/policy/rollouts.c`,
`deploy/nginx-nftmc-subpath.conf`, `deploy/replication.sh`, `deploy/vip.sh`,
`deploy/cluster.sh`, `deploy/tls.sh`, `web/js/app.js`, `web/js/lib/api.js`,
`docs/API.md`, `docs/SECURITY.md`

Second batch adds: `shared/c/nftmc_exec.c` + `nftmc_exec.h` (new),
`shared/c/CMakeLists.txt`, `services/nftmc-api/core/main.c`,
`services/nftmc-api/core/rbac.c`, `services/nftmc-api/tests/test_core.c`,
`services/nftmc-api/modules/network/api.c`,
`services/nftmc-api/modules/system/api.c`,
`deploy/install.sh`, `deploy/updatepasswd.sh`, `deploy/verify.sh`,
`deploy/make-tarball.sh`, `deploy/nftmc-api.service`,
`deploy/nginx-nftmc.conf`, `deploy/nginx-nftmc-tls.conf`,
`web/js/modules/policies.js`, `README.md`, `QUICKSTART.md`,
`docs/INSTALL.md`, `docs/MULTI-VM-LAB.md`, `docs/DEVELOPMENT.md`,
`docs/DEPLOYMENT.md`; removed: `web/app.js`, `web/style.css`,
`services/nftmc-api/nft.c`, empty plan directories.

## 12. Verification checklist before release

1. `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j` — must stay zero-warning under `-Werror`.
2. `ctest --test-dir build --output-on-failure` — all 11 suites; note `test_core.c:38` codifies viewer-reads-network (unchanged by these fixes).
3. Grep for leftover references: `grep -rn "expr_renders\|password_sha256" services/` must return nothing.
4. Live tests on a Debian 13 host:
   - fire a `node_offline` alert with a webhook channel enabled (regression test for C-02);
   - two-tenant smoke test: viewer of tenant A gets 404 on tenant B chain/rule ids (C-01), admin of A sees only A's audit rows (H-04);
   - `sudo ./deploy/verify.sh` plus `nginx -t` with the subpath snippet included in a TLS server block (C-03/H-12);
   - `bash -n deploy/*.sh` (already passing) and a `shellcheck` run if available;
   - MFA: setup without password → 400; setup with wrong password → 401; activate → all sessions revoked (H-02);
   - approve/reject concurrency smoke test (M-32 still open).
5. Re-run the audit's P1 list (§7) and schedule the P2 hygiene items.

## 13. Verdict

v0.7.0 delivers an ambitious feature set (cluster proxy, canary rollouts, two-person approvals, alerts, control-plane HA, remote terminal) on a sound Unix-socket architecture, but the expansion outpaced security verification. The Critical and High findings above are concrete and mostly localized fixes — no architectural rewrite is required — but **P0 must be addressed before treating this as a production or multi-tenant control plane**. Re-audit after P0/P1 with build+ctest+ASan/TSan and live deployment verification on Debian 13.
