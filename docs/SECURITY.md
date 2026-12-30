# Security

Security model of nftable-missioncontrol v2.0.1. For the rule-injection
details see [ARCHITECTURE.md](ARCHITECTURE.md) and [MTLS.md](MTLS.md).

## Threat model

Assets: the host firewall configuration, the panel database, and shell access
to the service account. Trust boundaries:

1. **Browser ⇄ nginx** - untrusted network; TLS is required in production.
2. **nginx ⇄ nftmc-api** - the API socket (`0660 nftmc:www-data`). nginx is
   the only intended HTTP client; processes in group `www-data` can talk to
   the API directly (same trust domain as nginx).
3. **nftmc-api ⇄ MariaDB** - Unix socket, `unix_socket` auth, no passwords.
4. **nftmc-api ⇄ nft** - the only privileged operation, via exact sudoers
   rules.
5. **nftmc-api ⇄ nftmc-dpi** - local control socket
   (`/run/nftmc-dpi/control.sock`, `0660 nftmc:nftmc`), line-delimited JSON.
   The daemon validates a deterministic, checksummed policy artifact before
   swapping it atomically and only quarantines canonicalized IP addresses.
6. **nftmc-dpi ⇄ kernel** - runs as unprivileged `nftmc-dpi` with only
   `CAP_NET_ADMIN` and `CAP_NET_RAW`; NFQUEUE steering uses queue `bypass`
   and bounded fail-open (`queue_fail_open=1`) plus internal and systemd
   watchdogs so the inspection path fails open, never closed.

## Authentication

- **Passwords**: PBKDF2-HMAC-SHA256, 100k iterations, 16-byte random salt,
  constant-time comparison. Stored as `pbkdf2-sha256$iter$salt$hash`.
- **Sessions**: 32 random bytes (hex) from `/dev/urandom`. The token itself is
  only ever returned to the client; the database stores its SHA-256 hash in
  `sessions.id`, so a DB read cannot be replayed as a bearer token. Rows carry
  expiry (24 h), IP and user agent, and `/auth/sessions` exposes only a
  non-reversible 8-hex-digit prefix for display. Multiple sessions per user;
  revoked on logout, password/role change and logout-all. Upgrading from a
  release that stored plaintext tokens invalidates every existing session
  (`deploy/migrate_v15_sessions_hashed_tokens.sql` clears the table).
- **Second factor (optional)**: TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30 s,
  ±1 step) with base32 secrets; required at login once activated. A code from
  a 30 s step that was already accepted is rejected (`users.totp_last_used`),
  so a captured code cannot be replayed within its validity window.
- **Brute force**: login failures are rate-limited per client IP and per
  account (5 attempts / 5 min window, 15 min lockout, `Retry-After: 900`), so
  neither rotating source IPs nor a single noisy IP can lock out everyone.
- **Client certificates (optional)**: nginx verifies certificates against a
  private CA (`mtls.sh`); the API maps the SHA-1 fingerprint to an active
  `client_certs` row. Only honoured when `mtls_enabled = true`. Plain HTTP
  vhosts force `X-Client-Verify: NONE` so identity headers cannot be spoofed.
  Every proxy vhost must override `X-Client-Verify`, `X-Client-Fingerprint`,
  `X-Nftmc-Actor` and `X-Nftmc-Server` (see `nginx-nftmc*.conf`). Because the
  browser presents certificates automatically, mutating certificate-authenticated
  requests are additionally checked for a matching `Origin`/`Referer`
  (same-origin) to block cross-site request forgery. The API also rejects Unix
  socket connections whose peer is neither root, this service, nor a process in
  the service's group (`SO_PEERCRED`).
- **Brute-force protection**: fixed-size in-memory limiter keyed by
  `X-Real-IP` (5 attempts / 5 min window → 15 min lockout, HTTP 429). Memory
  is bounded (256 slots, no allocation). It resets on service restart.

## Authorization (RBAC)

| Role | Permissions |
|------|-------------|
| `viewer` | read-only (GET/HEAD) |
| `operator` | viewer + firewall mutations (`/firewall/*`), session self-service |
| `admin` | everything |

`/users`, `/audit`, `/metrics` and `/terminal` are admin-only even for reads.
Cluster registry reads are available to every authenticated role; mutations,
`test`, `promote` and the remote terminal are admin-only. Proxied calls are
authorised on the main panel using the inner path. The policy lives in
`core/rbac.c` and is unit tested. Enforcement happens in the HTTP layer (403)
after authentication.

Scoped bindings (`role_bindings`) can raise a user's role for a specific
server or group; the effective role is the maximum of the global role and
matching bindings, and only node-targeted paths are scoped.

High-impact actions can additionally require one or more other approvers
(`approval_policies`, `approval_votes`). The first attempt returns `428` with
a pending approval id; distinct users with sufficient role approve it; the
requester retries with `X-Approval-Id`. Approvals are single-use, expiring and
bound to the action, target and payload hash. Requesters cannot approve their
own requests.

## Alerts

The alert monitor runs inside the panel and records node health, certificate
expiry, failed applies and configuration drift. Channels are admin-configured:
webhook targets can contain secrets, so keep tokens out of the database where
possible. The monitor uses the same per-node circuit breaker as the proxy and
never blocks request handling; delivery has a bounded queue and timeout.

## Auditing

Every mutating request (POST/PUT/PATCH/DELETE) is recorded in `audit_log`
with user, tenant, client IP, action, target, status and timestamp -
including 403 denials, failed logins, rate-limited logins and failed
`nft -c` validations. The audit viewer is `/api/v1/audit` (admin).
Limitations: read-only sensitive actions (terminal open, metrics) are not
audited, and the table currently has no retention policy. Audit events from
the DPI bridge (`dpi.quarantine`) are recorded as system-origin rows and
participate in the same hash chain.

## Privilege separation

- The API runs as `nftmc` (no capabilities, no root).
- `sudoers` allows only:
  `/usr/sbin/nft -f *` and `/usr/sbin/nft -c -f *`.
- systemd hardening: `ProtectSystem=full`, `ProtectHome`, `PrivateTmp`,
  `Protect{Kernel,Clock,Hostname,ControlGroups}*`, `RestrictRealtime`,
  `RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`.
  `NoNewPrivileges` cannot be set because of `sudo`.
- The web terminal runs `/bin/bash` as `nftmc` in a PTY, with all inherited
  file descriptors closed before exec and a cleared environment. Sessions are
  bounded globally and per user, idle sessions are closed, and open/close
  events are recorded in `terminal_sessions`.
- The DPI daemon runs as `nftmc-dpi` (member of `nftmc`) with
  `NoNewPrivileges=true`, `ProtectSystem=strict`, a private `/tmp`, and only
  `CAP_NET_ADMIN`/`CAP_NET_RAW`; it cannot write anywhere except its runtime
  directory. The apply-time DPI feature gate fails closed (`409
  dpi_daemon_required`) unless a daemon with a current protocol version
  answers on the control socket, and packaging/install never installs a
  `userspace-only` build as a service.

## Cluster security

- The main panel initiates outbound HTTPS to each node's nginx. Nodes never
  connect back and need no route to the main panel.
- `deploy/cluster.sh node init` writes a node vhost whose port 80 only serves
  ACME challenges and redirects everything else to HTTPS, so passwords and
  bearer tokens are never accepted in the clear.
- Node authentication reuses `client_certs`: the node's nginx forwards
  `X-Client-Verify`/`X-Client-Fingerprint` and the API maps the main panel's
  certificate to the `cluster-main` admin user. That user has a locked
  password and can only authenticate by certificate.
- Client keys are stored in `/etc/nftmc/cluster/<id>.key` with mode `0600`,
  owner `nftmc`. Node TLS is verified against the system trust store; an
  optional per-server SHA-256 pin can replace chain verification for private
  or self-signed nodes.
- The proxy allowlists `/firewall`, `/network`, `/system`, `/diagnostics`,
  `/users`, `/audit` and `/metrics`, blocks `/auth` and `/cluster`, rejects
  traversal, and does not forward the browser's credentials.
- Node audit rows record the real actor from the `X-Nftmc-Actor` header only
  when the request authenticated as `cluster-main`.

## Input handling

- All application SQL uses `mysql_stmt_*` prepared statements.
- Route IDs are strictly numeric; names match `[A-Za-z0-9_.-]{1,63}`.
- AST tokens are whitelisted; `expr_raw` is UTF-8 validated and rejects
  `; { } " \ #`, newlines and top-level keywords (`flush`, `delete`, `table`,
  `include`, …).
- Comments are escaped before entering the nft script.
- No shell: external commands use `fork`/`execve` with fixed argv; the only
  variable argument (ping host) is validated and may not start with `-`.
- Backup/restore paths are confined to `/var/lib/nftmc/`.
- JSON, HTTP and WebSocket parsers are custom, bounded and unit tested.

## Deployment hardening checklist

- [ ] HTTPS enabled (`deploy/tls.sh <domain>`) - the panel must not be used
      over plain HTTP.
- [ ] Admin password rotated from the installer-generated value (`deploy/updatepasswd.sh`).
- [ ] Optional: mTLS enabled (`mtls.sh enable`) and TOTP activated.
- [ ] `/etc/nftmc/mtls/ca.key` readable only by root.
- [ ] Cluster nodes enrolled with `deploy/cluster.sh`; client keys `0600`.
- [ ] Node TLS certificates pinned or issued by a trusted CA.
- [ ] Regular backups (`nftmc-backup.timer`) and off-site copies.
- [ ] MariaDB not exposed on TCP if the host does not need it.
- [ ] Panel reachable only from trusted networks (firewall / VPN).

## Known limitations

- No account lockout UI, no password policy beyond an 8-character minimum.
- Tokens are stored in browser `localStorage`; a strict CSP is deployed but
  XSS would still expose them.
- Cluster failover is health reporting plus manual promotion; VIP movement
  and database replication exist (`deploy/vip.sh`, `deploy/replication.sh`)
  but automatic failover remains disabled pending STONITH/quorum design.
- There are no seeded default credentials: the installer generates a random
  admin password (printed once) unless `ADMIN_PASSWORD` is provided.

## Reporting a vulnerability

Do not open a public issue. Send details to the maintainer
(mike.cyganik@gmail.com) with reproduction steps and affected version.
