# Architecture

nftable-missioncontrol is an nftables control panel for Debian 13: a C17 API,
MariaDB for state, nginx as the only HTTP ingress, and `nft` executed through a
tightly scoped sudo rule. It can run as a **standalone main panel** or as a
**main panel plus managed nodes**: the main panel proxies selected API calls to
each node's own `nftmc-api` over mutual TLS. There is no agent process.

## Overview

```
Browser (HTTPS, optional client cert)
        │
        ▼
   nginx (www-data) ── Unix socket /run/nftmc/nftmc.sock ──► nftmc-api (main)
                                                                 │
                          ┌──────────────────┬───────────────────┼──────────────────┐
                          ▼                  ▼                   ▼                  ▼
                    MariaDB (socket)   sudo /usr/sbin/nft   /bin/bash PTY    cluster proxy
                                                                              │ HTTPS + client cert
                                                                              ▼
                                                                        nginx (node)
                                                                              │ Unix socket
                                                                              ▼
                                                                         nftmc-api (node)
                                                                              │
                                                                         local nft + MariaDB
```

Design principles:

- **No TCP for the API or database** - only nginx listens on the network.
- **Least privilege** - the API runs as unprivileged `nftmc`; the only elevated
  action is `nft` via exact sudoers rules.
- **Single source of truth** - firewall rules live in MariaDB and are rendered
  to nftables; apply is an explicit, validated action.
- **Pure rendering** - AST → nft translation has no DB or network access and
  is unit tested.
- **Outbound-only cluster traffic** - the main panel connects to each node's
  nginx; nodes never call back and need no inbound access to the main panel.
- **Node identity is a client certificate** - a node maps the main panel's
  client certificate to a dedicated `cluster-main` service user, reusing the
  existing mTLS `client_certs` mechanism.

## Repository layout

```
services/nftmc-api/
  core/            main.c, rbac.c, ratelimit.c, audit.c, metrics.c
  modules/
    firewall/      api.c (routes/CRUD), nft.c (DB→script, exec, validation),
                   ast.c + ast.h (AST renderer), render.c (chain/table),
                   transfer.c (import/export), firewall.h
    network/       interfaces + routes (read-only)
    system/        systemd units + journal (read-only)
    admin/         users.c, audit.c viewer
    terminal/      WebSocket PTY shell, session audit and limits
    cluster/       server registry, outbound proxy, health checker,
                   remote terminal relay, circuit breaker
    policy/        groups, tags, policy templates and canary rollouts
    approval/      scoped role evaluation and two-person approvals
    alerts/        health/cert/apply/drift monitor, dedupe store, delivery
    replication/   control-plane replication status endpoint
    diagnostics/   ping, ss, ip neigh, conntrack
  tests/           ctest suites
  auth.c           password/MFA/mTLS guard, sessions
  db.c             schema bootstrap
shared/c/          nftmc_json, nftmc_http, nftmc_db, nftmc_config,
                   nftmc_password, nftmc_totp, nftmc_ws, nftmc_sha1,
                   nftmc_sha256, nftmc_tls (TLS connections), nftmc_http_client,
                   nftmc_exec (bounded command capture)
ee/                optional extra modules (MIT, like the core; historical
                   name from the dissolved CE/EE split)
web/               vanilla JS SPA (no build step)
deploy/            installer, verify, cluster.sh, migrations, systemd/nginx/
                   sudoers, HA tooling (fence.sh, replication.sh, vip.sh,
                   auto-failover.sh - the watchdog is opt-in/disabled)
docs/              API, INSTALL, MANUAL-INSTALL, MTLS, this file, ...
```

## Module contract

Each module exposes:

```c
int  <module>_register_routes(http_server_t *srv, db_pool_t *pool);
int  <module>_init(db_pool_t *pool);   /* optional */
void <module>_shutdown(void);          /* optional */
```

`core/main.c` only loads configuration, creates the DB pool and HTTP server,
installs the global hooks (auth → access → audit) and calls the registrars.
Modules own their SQL, rendering and routes; `shared/c` only provides generic
JSON/HTTP/DB/config/crypto helpers.

## HTTP layer

`shared/c/nftmc_http.c` implements a small HTTP/1.1 server over a Unix socket:

- Poll-based accept loop feeding a bounded worker pool (`http_workers`,
  default 8; `http_queue` request backlog), with client read/write timeouts
  and a bounded listen backlog. Local mutating handlers are serialized by a
  mutation lock; node proxy and terminal traffic bypass it so a slow node
  cannot stall the panel.
- SIGTERM/SIGINT only wake the accept loop through a self-pipe (async-signal-
  safe); worker threads block those signals so cleanup runs on the main
  thread.
- Path routing with `{param}` segments and a trailing `*` wildcard that
  captures the remaining path (including `/`); a route method of `*` matches
  any HTTP method. The query string is split off and accessible via
  `http_get_query_param()`.
- Request hooks, applied in order:
  1. `http_auth_fn` - returns 401 (Bearer token, client certificate or
     WebSocket subprotocol token).
  2. `http_access_fn` - returns 403 (RBAC).
  3. route handler.
  4. `http_audit_fn` - records mutating requests (including 403/failed).
- **Stream routes** (`http_server_add_stream_route`) upgrade the connection
  (WebSocket `101`, RFC 6455 handshake) and hand the socket to a detached
  thread, so long-lived terminals do not block the API.
- **Cluster proxy** requests run on worker threads, isolated per node by a
  circuit breaker (open after repeated failures, half-open probe after a
  cooldown) and an in-flight cap (`cluster_max_inflight`), with a short
  connect/total timeout. A slow or unreachable node therefore cannot delay
  other API calls. Health probes run in parallel with a bounded pool and
  cache status for the registry.

## Authentication and authorization

- Passwords: PBKDF2-HMAC-SHA256, 100k iterations, random salt
  (`pbkdf2-sha256$iter$salt$hash`).
- Sessions: 64-hex random tokens in `sessions` (multiple per user, 24 h expiry,
  IP/user-agent metadata). Bearer tokens are validated on every request.
- Optional TOTP second factor (`users.totp_secret/totp_enabled`, RFC 6238).
- Optional mTLS: nginx verifies a client certificate against a private CA and
  forwards `X-Client-Verify`/`X-Client-Fingerprint`; the API trusts them only
  when `mtls_enabled = true`, and plain-HTTP vhosts force `NONE`.
- RBAC: `viewer` (read-only), `operator` (+ firewall mutations), `admin`
  (everything; `/users`, `/audit`, `/metrics`, `/terminal` are admin-only
  even for reads). Implemented in `core/rbac.c`. Scoped `role_bindings` can
  raise the effective role for one node or group; only node-targeted paths
  are scoped.
- Two-person approvals: a matching `approval_policies` row makes a
  high-impact handler return `428` with a pending request. A different user
  with sufficient effective role approves it, and the requester retries with
  `X-Approval-Id`. Requests are single-use and bound to the action, target
  and payload hash.
- Cluster access: any authenticated role may read the server registry.
  Mutations, `test`, `promote` and the remote terminal are admin-only.
  Proxied paths are authorised **on the main panel** as if they targeted the
  local API (`/api/v1/cluster/servers/{id}/proxy/<path>` delegates to
  `rbac_allowed(role, method, "/api/v1/<path>")`), then executed on the node
  as the node's `cluster-main` service user.
- Cluster audit attribution: the main panel sends `X-Nftmc-Actor` and
  `X-Nftmc-Server` headers. The node records them in `audit_log.diff` only
  when the request authenticated as `cluster-main`, so node mutations keep
  the real panel user in the audit trail.

## Data model (MariaDB `nftmc`)

| Table | Purpose |
|-------|---------|
| `tenants`, `users`, `sessions` | identity (users carry role + TOTP fields) |
| `client_certs` | mTLS certificate fingerprints mapped to users |
| `nft_tables`, `nft_chains`, `nft_rules` | firewall configuration (`nft_rules.expr` JSON AST, `expr_raw`, `expr_version`, `render_error`) |
| `audit_log` | append-only trail (actor, IP, action, target, status in `diff`) |
| `servers` | cluster registry: name, endpoint, certificate pin, role, priority, enabled, health (`status`, `last_seen`, `last_error`, `latency_ms`) |
| `terminal_sessions` | terminal audit: user, optional `server_id` (NULL = local), IP, start/end, byte counters, close reason |
| `server_groups`, `server_group_members` | named groups of nodes (rollout targets, future scoped permissions) |
| `tags`, `server_tags` | free-form labels on nodes |
| `policy_templates`, `policy_template_versions` | reusable, checksummed firewall documents with immutable versions |
| `rollouts`, `rollout_targets` | canary rollout state, per-target status and saved pre-apply state for rollback |
| `role_bindings` | extra roles scoped to a node or group (global role stays on `users`) |
| `approval_policies`, `approval_requests`, `approval_votes` | which actions need a second person, single-use bound approvals, and one vote per approver |
| `alert_channels`, `alert_rules`, `alert_events` | notification targets, which events to deliver, and the deduplicated event store |

Schema is created by `deploy/schema.sql`; `deploy/migrate_*.sql` are idempotent
upgrades applied by the installer (`migrate_v6_cluster.sql` adds the cluster
columns and `terminal_sessions`; `migrate_v7_groups_policies.sql` adds groups,
tags, templates and rollouts; `migrate_v8_rbac_approvals.sql` adds scoped
bindings and approvals; `migrate_v9_alerts.sql` adds alert tables and the
server drift baseline).

## Rule model and apply pipeline

A rule is either an AST (`expr`) or a raw override (`expr_raw`):

```json
{"statements":[{"type":"match","left":"tcp dport","op":"in","right":[22,80,443]},
               {"type":"accept"}],"comment":"web + ssh"}
```

Pipeline (`modules/firewall/nft.c`):

1. Load tables/chains/rules with prepared statements.
2. Render each rule: `expr_raw` if safe, else `ast_render_rule()`
   (`ast.c`/`render.c`, strict token validation).
3. Render `table … { chain … { … } }` blocks.
4. Write a temp file and run `nft -c -f` (dry run); on failure, map
   stderr line numbers back to rules and persist `render_error`.
5. Apply with `nft -f` - one nft transaction; managed tables are replaced
   (`add table` → `delete table` → redefine), which makes apply idempotent.

`nft` is executed with `fork`/`execve` (no shell) as `sudo -n /usr/sbin/nft …`.

## Cluster

The cluster is a **registry plus proxy**, not a distributed database:

- Every node runs its own `nftmc-api`, MariaDB and nftables. The main panel does
  not share its database with nodes.
- The `servers` table lists nodes (`endpoint` = `https://host[:port]`,
  optional SHA-256 certificate pin, role, priority, enabled, health).
- `modules/cluster/api.c` exposes the registry and a generic proxy route:
  `/api/v1/cluster/servers/{id}/proxy/<path>` maps to
  `https://<node>/api/v1/<path>`.
- Only `firewall/*`, `network/*`, `system/*`, `diagnostics/*`, `users/*`,
  `audit/*` and `metrics/*` may be proxied. `auth/*` and `cluster/*` are
  blocked, and traversal (`..`, `//`, backslash) is rejected.
- The proxy strips hop-by-hop, authentication and client-identity headers, and
  copies only the node's `Content-Type` and body back to the browser.
- A background thread probes `GET /api/v1/health` every
  `cluster_health_interval` seconds and updates `status`, `last_seen`,
  `last_error` and `latency_ms`. It never holds a DB connection during I/O.
- `POST /servers/{id}/test` probes on demand; `POST /servers/{id}/promote`
  makes one node `primary` and the rest `secondary` (manual promotion only).

### Node enrolment

`deploy/cluster.sh` manages certificates without opening a new port:

1. **Main:** `main add <name> <https-url> [pin]` inserts the server row and
   generates `/etc/nftmc/cluster/<id>.key` + `.csr` (key `0600 nftmc`).
2. **Node:** `node init [hostname]` creates the node client CA, a self-signed
   TLS server certificate and an HTTPS nginx vhost with
   `ssl_verify_client optional` (port 80 redirects to HTTPS), and prints the
   server certificate pin.
3. **Node:** `node accept <csr> <name>` signs the main CSR with the node CA,
   ensures the `cluster-main` admin user exists (locked password) and inserts
   the certificate fingerprint into `client_certs`.
4. **Main:** `main install-cert <id> <cert>` installs the signed client
   certificate next to the key. `main status` shows registry health and
   certificate expiry.

Node TLS is verified against the system store by default. A per-server SHA-256
pin can substitute for chain verification, which supports private/self-signed
nodes. Only the main panel initiates connections.

### Failover scope

Health reporting and manual promotion are implemented. Control-plane HA is
supported via `deploy/replication.sh` (MariaDB GTID replication over an SSH
tunnel, fenced manual promotion), `deploy/vip.sh` (keepalived VIP, moves only
between hosts whose `nftmc-api` is active) and `deploy/fence.sh` (power
fencing with command/Redfish/IPMI backends). **Automatic failover remains
disabled** until a STONITH orchestration and quorum design are integrated:
promotion is always a manual, fence-verified step. See
[HA-REPLICATION.md](HA-REPLICATION.md).

## Terminal

- **Local:** `GET /api/v1/terminal` (WebSocket) forks `/bin/bash -l` under
  `forkpty` as the unprivileged `nftmc` user. The PTY is non-blocking and
  multiplexed with the websocket via `poll()`.
- **Remote:** `GET /api/v1/cluster/servers/{id}/terminal` is a WebSocket stream
  route that connects to the node over TLS, performs a client handshake to the
  node's `/api/v1/terminal`, and relays frames in both directions, preserving
  opcodes. The browser token is validated by the main panel and never sent to
  the node.
- **Protocol:** JSON text frames `{"type":"input","data":"…"}` and
  `{"type":"resize","cols":80,"rows":24}` from the browser; binary frames
  carry PTY output back. Fragmented data messages are reassembled (1 MiB
  cap), ping/pong and close status codes are propagated, and pasted input is
  drained to the PTY through a bounded backlog instead of blocking writes.
- **Limits:** `terminal_max` (default 8 total) and `terminal_max_per_user`
  (default 2) are enforced with a mutex; `terminal_idle_seconds` (default 900)
  closes idle sessions.
- **Audit:** each session opens a `terminal_sessions` row (`server_id` NULL for
  local) and updates end time, byte counters, status and close reason.
- **Frontend:** a dependency-free ANSI screen, with bracketed-paste support,
  debounced window/container resize propagation, reconnect backoff, and a
  status badge (`connecting`, `connected`, `node offline`).

## Deployment layout

| Path | Contents |
|------|----------|
| `/opt/nftmc/bin` | `nftmc-api`, `backup.sh`, `cluster.sh` |
| `/etc/nftmc` | `api.conf`, optional `mtls/`, `tls/` |
| `/etc/nftmc/cluster` | cluster client keys/CSRs/certs (main), node TLS cert (node) |
| `/var/lib/nftmc` | backups |
| `/var/log/nftmc` | logs (logrotate) |
| `/run/nftmc/nftmc.sock` | API socket (0660 nftmc:www-data) |
| `/var/www/html/nftmc` | web frontend (main role) |

The systemd unit runs as `nftmc:www-data` with `ProtectSystem=full`,
`ProtectHome`, `PrivateTmp`, address-family and namespace restrictions.
`NoNewPrivileges` is intentionally not set because `sudo nft` is required.

## Build and tests

CMake builds `nftmc_shared`, one static library per module, `nftmc_core` and
the `nftmc-api` executable (`--target nftmc_firewall` builds a single module).
OpenSSL (`libssl-dev`) is required for outbound TLS in `nftmc_tls`/
`nftmc_http_client`. `ctest` runs 11 suites covering the AST renderer,
JSON/HTTP/config helpers, password hashing, TOTP RFC vectors, WebSocket
framing, RBAC/rate-limit/audit, admin validators, import validation,
diagnostics input handling, cluster URL/proxy/RBAC validation and terminal
concurrency limits.

## Frontend

Vanilla ES modules served statically: `app.js` (shell/login), `lib/`
(api with token handling and per-server path prefix, ui helpers), `modules/`
(firewall, network, services, logs, diagnostics, terminal, users, audit,
cluster). No build step, no CDN.

The header server selector lists `Local (this server)` plus registered nodes.
Selecting a node makes `lib/api.js` prefix ordinary API calls with
`/cluster/servers/<id>/proxy`; auth and cluster-management calls always stay on
the local panel. The selection is stored in `localStorage` (`nftmc_server`).
Switching servers destroys and re-renders the current module, so the terminal
reconnects to the selected node.
