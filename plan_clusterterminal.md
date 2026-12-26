Implementation Plan: Cluster + Terminal (aligned with docs/ARCHITECTURE.md)
1. Scope and key decisions
Based on your answers:
Area	Decision
Cluster transport	No agent. The main panel calls each node's existing nftmc-api through its nginx, authenticated by client certificates (mTLS).
Terminal	Keep the existing PTY/WebSocket terminal, add per-server remote terminal, session audit, idle timeout, per-user limits, and fix paste/ANSI gaps.
Failover	Health + manual promote only. No keepalived/VRRP or DB replication automation.
Documentation	Update docs/ARCHITECTURE.md (plus API.md, INSTALL.md, SECURITY.md, CHANGELOG.md) to match the implementation.
What exists today:
- Terminal is already implemented: modules/terminal/api.c, shared/c/nftmc_ws.c, web/js/modules/terminal.js, documented in ARCHITECTURE.md and API.md. It is local-only and admin-only.
- Cluster is only a stub: servers table in deploy/schema.sql and services/nftmc-api/db.c, placeholder web/js/modules/cluster.js, server <select> with a TODO in web/js/app.js, and an empty agent/ directory.
So the work is incremental: harden/extend terminal, then build the cluster module around it.
2. Target architecture
Browser
   │ HTTPS / WSS
   ▼
nginx on MAIN ── Unix socket ──► nftmc-api (main)
                                     │
                     ┌───────────────┼────────────────┐
                     ▼               ▼                ▼
                 MariaDB        local nft              cluster proxy
                                                       │ HTTPS + client cert
                                                       ▼
                                             nginx on NODE
                                                       │ Unix socket
                                                       ▼
                                                  nftmc-api (node)
                                                       │
                                                  local nft + MariaDB
Rules preserved from the current design:
- No new listening TCP ports on the API or DB. Only nginx listens.
- Main → node traffic is outbound TLS to the node's nginx (443).
- Node keeps its own MariaDB and nftables state.
- Node authentication reuses the existing client_certs mechanism: a dedicated cluster-main user (admin role, certificate-only) is mapped to the main panel's client certificate.
- Proxied actions are still RBAC-checked on the main panel using the logged-in user's role, and then on the node as the cluster service identity.
- Proxy calls are synchronous and run in the main API's single accept loop. Use short timeouts (3 s) and document this; the terminal uses a detached thread and is unaffected.
3. Phase 0 — Shared plumbing
Goal: make arbitrary-path proxying and outbound TLS/WebSocket possible.
3.1 HTTP routing
Files: shared/c/nftmc_http.c, shared/c/nftmc_http.h
- Add a trailing-wildcard route form, e.g. "/api/v1/cluster/servers/{id}/proxy/*".
- match_route_pattern() captures the remainder (including /) as the last route parameter.
- Allow "*" as the route method so one proxy handler covers GET/POST/PUT/DELETE/PATCH.
- Keep the exact-match behavior for existing routes unchanged.
- Add tests to services/nftmc-api/tests/test_shared.c (or a new test_http_route.c).
3.2 HTTP client + TLS
New files:
- shared/c/nftmc_http_client.h
- shared/c/nftmc_http_client.c
- shared/c/nftmc_tls.h
- shared/c/nftmc_tls.c
Responsibilities:
- nftmc_conn_t abstraction over plain fd and SSL* with read, write, close.
- Resolve and connect to https://host[:port] with connect/read/write timeouts.
- Client certificate + key loading, CA verification, optional SHA-256 certificate pinning.
- Minimal HTTP/1.1 client: method, path, selected headers, Content-Length body, response status/headers/body; hard limits (e.g. 2 MB body, 64 headers).
- No chunked transfer support; nodes' nginx/API return Content-Length (document this limitation).
- Build wiring: find_package(OpenSSL REQUIRED) in CMakeLists.txt, OpenSSL::SSL/OpenSSL::Crypto in shared/c/CMakeLists.txt, libssl-dev added to deploy/install.sh packages.
3.3 WebSocket client helpers
Files: shared/c/nftmc_ws.c, shared/c/nftmc_ws.h
- Add masked client-frame encoding and unmasked server-frame parsing.
- Add IO-abstraction variants (ws_send_io, ws_recv_io, ws_client_handshake_io) so the same code works over plain sockets and TLS.
- Keep existing fd-based functions for the local terminal; make them thin wrappers over the IO variants.
- Extend test_ws.c for masked encode / unmasked parse round-trips.
3.4 Configuration
Files: shared/c/nftmc_config.* (parser already generic), deploy/api.conf
New keys:
cluster_enabled          = true
cluster_health_interval  = 30
cluster_timeout_ms       = 3000
cluster_cert_dir         = /etc/nftmc/cluster
terminal_idle_seconds    = 900
terminal_max             = 8
terminal_max_per_user    = 2
Phase 0 acceptance
- Existing routes and tests still pass.
- A new unit test proves wildcard matching and remainder capture.
- HTTP client can reach a local test HTTPS server with a client cert.
- ctest still passes.
4. Phase 1 — Cluster backend module
New files under services/nftmc-api/modules/cluster/:
- cluster.h
- api.c — routes for server registry and test/health
- store.c — SQL for servers
- health.c — background health checker
- proxy.c — request forwarding
- terminal_proxy.c — WebSocket relay for remote terminal
Register in:
- services/nftmc-api/core/main.c — cluster_init, cluster_register_routes, cluster_shutdown
- services/nftmc-api/CMakeLists.txt — nftmc_cluster library + link
- services/nftmc-api/core/rbac.c — permissions
- services/nftmc-api/core/audit.c — audit description
4.1 Routes
All under /api/v1/cluster/:
Method	Path	Purpose
GET	/servers	list servers + status
POST	/servers	add server
GET	/servers/{id}	detail
PUT	/servers/{id}	update name/endpoint/enabled/priority/role/pin
DELETE	/servers/{id}	remove
POST	/servers/{id}/test	synchronously probe GET /api/v1/health
POST	/servers/{id}/promote	set primary/secondary
GET	/servers/{id}/proxy/*	forward to node (/api/v1/<rest>)
*	/servers/{id}/proxy/*	same, all methods
GET	/servers/{id}/terminal	stream route, WebSocket relay
Proxy target construction:
/api/v1/cluster/servers/2/proxy/firewall/tables?x=1
    → https://node.example/api/v1/firewall/tables?x=1
Validation:
- Endpoint must be https://host[:port], no userinfo/path/query; host validated; port 1–65535.
- Proxy suffix may only start with: firewall, network, system, diagnostics, users, audit, metrics.
- Explicitly block proxying to auth/* and cluster/*.
- Never forward Authorization, Cookie, X-Client-*, Host, or hop-by-hop headers.
- Copy only safe response headers (Content-Type); do not leak node cookies.
4.2 RBAC
Extend rbac_allowed():
- /api/v1/cluster/ reads: any authenticated role.
- /api/v1/cluster/servers mutations and test/promote: admin only.
- /api/v1/cluster/servers/{id}/terminal: admin only.
- /api/v1/cluster/servers/{id}/proxy/...: reconstruct /api/v1/<suffix> and delegate to rbac_allowed(role, method, reconstructed).
- Viewer gets read-only.
- Operator gets firewall mutations.
- Admin gets everything.
4.3 Audit
Extend audit_describe() in core/audit.c:
- /cluster/servers → target_type = "server", action create/update/delete.
- /cluster/servers/{id}/test → action probe.
- /cluster/servers/{id}/promote → action promote.
- Proxy requests are audited on main against the inner path (e.g. table, rule) with the server id added to diff.
- Forward X-Nftmc-Actor: <main username> and X-Nftmc-Server: <name> to the node. Node trusts these only when authenticated as the cluster service user, and uses them for its audit rows.
4.4 Health checker
- One detached thread started by cluster_init() when cluster_enabled.
- Every cluster_health_interval seconds, for each enabled server:
- GET /api/v1/health with cluster_timeout_ms.
- Update status, last_seen, last_error, latency_ms.
- Never hold a DB connection during network I/O; acquire/update/release per server.
- Stop flag + join in cluster_shutdown().
- Cap the registry at e.g. 64 servers.
4.5 Schema
Files: deploy/schema.sql, services/nftmc-api/db.c, new deploy/migrate_v6_cluster.sql (idempotent), installer migration list.
Extend servers:
tenant_id, name, endpoint, cert_fingerprint,
status, last_seen, last_error, latency_ms,
role ENUM('primary','secondary','standalone') DEFAULT 'secondary',
priority INT DEFAULT 100,
enabled TINYINT DEFAULT 1,
tls_verify TINYINT DEFAULT 1,
created_at, updated_at
New table:
terminal_sessions (
  id BIGINT PK,
  tenant_id, user_id,
  server_id INT NULL,          -- NULL = local
  client_ip VARCHAR(45),
  started_at, ended_at,
  bytes_in BIGINT, bytes_out BIGINT,
  status ENUM('open','closed','error') DEFAULT 'open',
  close_reason VARCHAR(64),
  FOREIGN KEY (tenant_id), (user_id), (server_id)
)
Phase 1 acceptance
- curl to /api/v1/cluster/servers works for an admin.
- Adding a server and POST /servers/{id}/test updates status.
- Proxying GET /server/{id}/proxy/network/interfaces returns node data.
- A viewer cannot POST through the proxy; an operator can mutate firewall routes but not users.
- Health thread stops cleanly on SIGTERM.
- Unit tests for endpoint validation, proxy target building, and RBAC delegation.
5. Phase 2 — Node enrollment and deployment
New file: deploy/cluster.sh
Commands:
- main add <name> <https-url> [fingerprint] — insert registry row, generate key/CSR in /etc/nftmc/cluster/<id>.key|csr (0600 nftmc).
- main status — show servers, health, cert expiry.
- main remove <id> — delete row and local cert files.
- node init — create cluster-main user (admin role, random locked password), install TLS + mTLS snippet for nginx.
- node accept <csr-file> <name> — sign the CSR with the node's client CA, insert into client_certs for cluster-main, output the cert.
- main install-cert <id> <cert-file> — install signed cert next to the key.
Files to change:
- deploy/install.sh — install cluster.sh; add libssl-dev; if --role node, keep API-only vhost but offer --cluster to install TLS + mTLS.
- deploy/nginx-nftmc-node.conf — add HTTPS server block with ssl_verify_client optional and the nftmc-mtls.conf snippet. Plain HTTP remains API-only but forces X-Client-Verify: NONE.
- deploy/tls.sh — support node role and an optional self-signed mode for private networks.
- deploy/verify.sh — check cluster cert files, node reachability, nginx config.
- deploy/uninstall.sh — remove /etc/nftmc/cluster.
Security defaults:
- Client key/cert 0600 nftmc:nftmc.
- Server TLS verified against system CA; optional per-server SHA-256 pin in servers.cert_fingerprint.
- Node cluster-main user cannot password-login (random hash, certificate-only).
- Only main initiates connections; nodes never call back.
Phase 2 acceptance
- Fresh main + node install enroll successfully using documented commands.
- cluster.sh main status shows the node online.
- Node nginx rejects requests without the client cert.
- Wrong/revoked cert produces 401 and a clear main-side error.
6. Phase 3 — Terminal hardening + remote terminal
Files: services/nftmc-api/modules/terminal/api.c, modules/cluster/terminal_proxy.c, web/js/modules/terminal.js, deploy/api.conf.
6.1 Local terminal hardening
- Configurable terminal_max (default 8) and terminal_max_per_user (default 2).
- Idle timeout (terminal_idle_seconds, default 900): close after inactivity, send a text reason before close.
- Use clearenv() + explicit HOME=/var/lib/nftmc, PATH, SHELL=/bin/bash, TERM=xterm-256color; keep NFTMC_CONFIG unset.
- Keep forkpty as unprivileged nftmc; close all inherited fds.
- Record a terminal_sessions row on open and update ended_at, bytes_in, bytes_out, status, close_reason on close.
- Add per-user counters behind a mutex.
- Bound input rate per poll cycle to avoid a single client starving others.
- Audit terminal open/close (actor, server id, IP, duration).
6.2 Remote terminal proxy
- Register GET /api/v1/cluster/servers/{id}/terminal as a stream route.
- Handler:
1. Validate server exists/enabled.
2. Connect to node over TLS and perform a client WebSocket handshake to /api/v1/terminal?cols=&rows=.
3. Relay browser text/binary frames to the node and node frames back; preserve opcodes.
4. Forward ping/pong/close; enforce idle timeout; close both sides on error.
5. Insert/update a terminal_sessions row with server_id set.
- Main accepts the browser token via the existing bearer.<token> subprotocol; no node token is exposed to the browser.
- If the node is unreachable, send a WebSocket text error and close with a clear reason.
6.3 Frontend terminal fixes
Files: web/js/modules/terminal.js
- Add a paste handler (current keydown handling drops pasted text).
- Keep the dependency-free ANSI screen; ignore SGR safely (already done) and add basic cursor save/restore if needed.
- Use the selected server: URL becomes /api/v1/cluster/servers/<id>/terminal or /api/v1/terminal.
- Show the server name in the card title.
- Add reconnect backoff and clearer status (offline, node error).
- Do not auto-reconnect after an intentional server switch.
Phase 3 acceptance
- Two tabs: local terminal and node terminal work independently.
- Idle terminal closes after the configured timeout with a visible reason.
- A third session for the same non-admin user is rejected when the per-user limit is 2.
- terminal_sessions rows have correct start/end and byte counts.
- Paste works in Firefox/Chromium.
- Node terminal works when the node's API is reachable only from main (not from the browser).
7. Phase 4 — Frontend cluster UI and server selector
Files:
- web/js/modules/cluster.js
- web/js/app.js
- web/js/lib/api.js
- web/index.html / web/css/app.css (small additions)
- web/js/modules/terminal.js
7.1 api.js
- Add activeServer state ('local' or numeric id) with setServer(id) / getServer().
- request() prefixes paths:
- local: /api/v1<path>
- remote: /api/v1/cluster/servers/<id>/proxy<path>
- Add api.cluster.*:
- list, create, get, update, remove, test, promote.
7.2 app.js server selector
- Load servers from api.cluster.list() after login.
- Populate <select id="server-select"> with Local (this server) plus each server, including a status marker.
- Persist selection in localStorage (nftmc_server).
- On change: api.setServer(id), destroy/re-render the current module, and reconnect the terminal if active.
- If the selected server becomes offline, show a warning and keep the selection so the user can retry.
7.3 cluster.js
Replace the stub with:
- Server table: name, endpoint, role (primary/secondary), status badge, latency, last seen, actions.
- Add/Edit modal: name, endpoint, TLS pin (optional), priority, enabled.
- Actions: Test, Promote/Demote, Delete (confirmation), Use in selector.
- Auto-refresh every 15 s while the module is visible; stop timer in destroy().
- Show last_error for offline/degraded nodes.
- Health and last-seen values come from the registry/health thread, not a synchronous call per render.
Phase 4 acceptance
- Switching the selector to a node makes Firewall, Network, Services, Logs, Diagnostics, Users, Audit and Terminal operate on the node through the proxy.
- Switching back to Local works without a page reload.
- Cluster view shows live status and supports add/edit/delete/test/promote.
- Non-admin users can view the server list but cannot mutate it.
- Terminal follows the selected server.
8. Phase 5 — Tests
Add or extend:
- services/nftmc-api/tests/test_shared.c — wildcard routing, query parsing.
- services/nftmc-api/tests/test_ws.c — masked client encode / unmasked server parse, IO wrapper.
- New test_cluster.c:
- endpoint URL validation
- proxy path allowlist
- proxy target construction
- RBAC delegation for proxied paths
- terminal query clamping / idle calculation
- New test_terminal.c:
- per-user counter logic
- idle-timeout calculation
- session close reasons
- Optional integration script deploy/cluster-verify.sh:
- start two API instances with temp configs, self-signed certs and Unix sockets
- add the second as a cluster server
- assert health, proxy GET, RBAC denial, terminal handshake failure/success
Update ctest count in ARCHITECTURE.md when suites are added.
9. Phase 6 — Documentation updates
docs/ARCHITECTURE.md (main deliverable)
- Overview diagram: add main ↔ node over HTTPS/mTLS; remove the implication that only one host exists.
- Design principles: add “cluster control traffic is outbound only to node nginx” and “node identity is a client certificate mapped to a cluster service user.”
- Repository layout: add modules/cluster/, shared/c/nftmc_http_client.*, shared/c/nftmc_tls.*; mark agent/ as unused or remove it.
- HTTP layer: document wildcard routes, method *, and the synchronous proxy limitation.
- Authentication: document cluster-main service user, client_certs reuse, X-Nftmc-Actor audit header, and RBAC delegation for proxied paths.
- Data model: update servers columns and add terminal_sessions.
- New “Cluster” section: registry, health, proxy path, manual promotion, certificate enrollment, security properties, out-of-scope HA.
- New “Terminal” section: local PTY, remote relay, session audit, idle timeout, limits, protocol frames.
- Deployment layout: /etc/nftmc/cluster/ certs.
- Build and tests: new nftmc_cluster library, OpenSSL dependency, new suites.
- Frontend: cluster is no longer a stub; server selector behavior.
Other docs
- docs/API.md — cluster endpoints, proxy rules, terminal server behavior, terminal_sessions if exposed.
- docs/INSTALL.md — node enrollment steps, TLS requirements, cluster.sh commands.
- docs/SECURITY.md — remove “cluster/agent not implemented”; document client-cert storage, pinning, outbound-only traffic, proxy allowlist, terminal limits.
- docs/DEPLOYMENT.md — update the “single-node only” limitation and add a cluster topology example.
- CHANGELOG.md — new 0.5.0 entry; move cluster out of “Planned.”
- PLAN.md — tick Phase 3/Phase 5 items that are now done (or annotate the reduced scope).
- README.md — feature list and quick-start mention of node enrollment.
- QUICKSTART.md — add “Add a node” section.
10. Suggested implementation order
1. Phase 0 (routing + HTTP/TLS/WS plumbing) — no user-visible change, unblocks everything.
2. Phase 1 + 4.1/4.2/4.3 (registry, proxy, RBAC, audit) — usable cluster without terminal relay.
3. Phase 2 (certificate enrollment/deploy) — makes cluster physically work.
4. Phase 4 (UI) — server selector and cluster view.
5. Phase 3 (terminal hardening + remote relay) — depends on Phase 0 WS client and cluster proxy.
6. Phase 5 (tests) — unit tests alongside each phase, integration at the end.
7. Phase 6 (docs) — update ARCHITECTURE.md last so it describes what was actually built.
Rough size: Phase 0 and Phase 3 are the highest-risk pieces (TLS/WebSocket relay and terminal lifecycle); Phase 1 is mostly CRUD/SQL; Phase 2 is shell/nginx work; Phase 4 is straightforward UI.
11. Risks and explicit non-goals
Risks:
- Blocking proxy in the single-threaded API loop. A slow node can stall the panel. Mitigation: 3 s timeouts, cached health status, document the limitation; a worker pool is a future change.
- Certificate lifecycle. Enrollment, renewal and revocation need clear operator commands; add cert expiry to cluster.sh status.
- Audit fidelity. Node actions run as cluster-main; forwarding X-Nftmc-Actor restores the real actor but must be trusted only for the cluster service identity.
- WS relay complexity. Masking/opcodes/close handling and TLS IO need dedicated tests.
- Node version skew. Health/version fields and proxy assumptions should degrade gracefully.
Non-goals for this plan:
- Keepalived/VRRP, VIP management, automatic failover.
- MariaDB/config replication.
- A Go agent or command-exec protocol.
- Terminal output recording (can be a follow-up; session metadata is included).
- Replacing the custom ANSI screen with xterm.js.
