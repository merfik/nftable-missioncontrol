# Audit: Scope & Context - nftable-missioncontrol v0.4.0

| | |
|---|---|
| Version audited | 0.4.0 (`CMakeLists.txt`, `CHANGELOG.md`) |
| Date | 2026-12-06 |
| Host | Debian 13 (trixie), single host |
| Artifact | `dist/nftable-missioncontrol-0.4.0.tar.gz` (153 KB, sha256 `3e08cb7d…96fe3`) |
| Runtime state | `nftmc-api` active, `verify.sh` 22/22, `ctest` 8/8 |
| Method | Static review of the tree + live checks on the installed service (read-only) |

## 1. Scope

What v0.4.0 actually is: a **single-host nftables control panel**.

- **Backend**: C17 on a Unix domain socket, MariaDB over `unix_socket`, nginx as the
  only HTTP ingress, `nft` through tightly scoped sudo.
- **Frontend**: vanilla JS SPA (no build step, no CDN).
- **Size**: ~7,832 lines of C/H (`services/` + `shared/c/`), ~1,441 lines of JS
  (`web/js/`), 8 ctest suites.

Delivered capabilities:

| Area | Scope |
|------|-------|
| Firewall | Tables/chains/rules CRUD; AST v1 (32 statement types) + raw override; `nft -c` gate; idempotent atomic apply; backup/restore; JSON/nft export; validated transactional import |
| Auth | PBKDF2 password login; multi-session Bearer tokens; RBAC (viewer/operator/admin); audit trail; bounded login rate limit; optional mTLS; TOTP MFA |
| Admin | Users CRUD; audit viewer; Prometheus metrics |
| Ops | WebSocket terminal (PTY as `nftmc`); diagnostics (ping/ss/neigh/conntrack); network/system read APIs |
| Deploy | `install.sh` (main/node), `verify.sh`, `updatepasswd.sh`, `uninstall.sh`, `mtls.sh`, `tls.sh`, `backup.sh`; 5 idempotent migrations; main/node nginx vhosts; docs; release tarball |

## 2. Context

- **Against `PLAN.md`** (mission-control vision): v0.4.0 is one vertical slice.
  Not implemented: cluster/agent, HA/keepalived, WireGuard management,
  multi-server orchestration, WebAuthn/passkeys. The "Cluster" tab is a stub.
  The `node` install role is an API-only nginx vhost - there is no agent yet.
- **Against `AGENT.md`**: complies on Unix-socket-only API/MariaDB access,
  prepared statements, `/opt/<app>` layout, unprivileged service user, scoped
  sudo bridge, no forbidden package managers. Deviations: global MariaDB
  networking is left to the host (shared box); sudoers still wildcards the
  file argument of `nft -f`/`nft -c -f` (inherent to applying generated files).
- **Against deployment reality**: installed on this host and validated end to
  end; the 0.4.0 tarball was extracted and deployed from a scratch directory.

## 3. Positives

- Zero-warning Release build under `-Wall -Wextra -Wpedantic -Werror` with
  `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, PIE/`-pie`.
- Installed binary verified: `DYN (PIE)`, `BIND_NOW`, `GNU_RELRO`, non-executable
  stack.
- No TCP listener for `nftmc-api` or MariaDB (`ss -tln`).
- Prepared statements for all application SQL; strict route-id validation.
- Atomic, idempotent nft apply (table replace inside one nft transaction).
- 8 unit suites (AST, shared helpers, TOTP RFC vectors, WebSocket framing,
  RBAC/rate-limit/audit, admin validators, transfer validation, diagnostics),
  plus browser E2E runs during development.
- Deploy scripts exercised for main, node, uninstall (keep-data),
  reinstall and tarball deployment.

## 4. Findings

| ID | Severity | Finding | Evidence | Recommendation |
|----|----------|---------|----------|----------------|
| F-01 | High | Panel served over plain HTTP: passwords and Bearer tokens cross the network in cleartext; mTLS impossible without TLS | `nginx` site listens on 80; `deploy/tls.sh` not applied on this host | Enable HTTPS: `sudo ./deploy/tls.sh <domain>` |
| F-02 | High | Default credentials in use | `admin`/`admin` until `updatepasswd.sh` is run | Run `updatepasswd.sh`; consider forcing change on first login |
| F-03 | Medium | Documentation drift: v1-era docs remain | `docs/ARCHITECTURE.md` (`src/`, line 49), `docs/SECURITY.md` (`dev-token`), `docs/DEPLOYMENT.md` (`dev-token`), `docs/DEVELOPMENT.md` (`src/`, `dev-token`); README lines 144/235 reference the v1 wrapper and `/api/v1/tables` | Refresh or archive the v1 docs; keep `docs/API.md` as the source of truth |
| F-04 | Medium | Legacy `src/` v1 tree (8 files, 88K) still shipped in the repo/tarball | `src/` present, not built | Delete or move to an `archive/` branch |
| F-05 | Medium | No runtime version reporting | `nftmc-api --version` absent; 0 occurrences of `0.4.0` in the binary | Add a CMake-generated version define and `--version` |
| F-06 | Medium | systemd hardening thinner than documented | Installed unit: only `ProtectSystem=full` + `ReadWritePaths`; docs/ARCHITECTURE lists many more | Add compatible options: `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `LockPersonality=yes`, `RestrictRealtime=yes`, `SystemCallArchitectures=native` |
| F-07 | Medium | No CSP while tokens live in `localStorage` | nginx sends X-Frame-Options/nosniff/Referrer-Policy but no `Content-Security-Policy` | Add `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:` |
| F-08 | Medium | Weak release/history practice | 1 git commit total; 44 uncommitted/untracked entries; release exists only as tarball + backups | Commit and tag v0.4.0; store the tarball checksum with the tag |
| F-09 | Low | `audit_log` has no retention policy and grows forever | No prune job in `backup.sh`/schema | Add a retention job (e.g. keep 180 days) |
| F-10 | Low | Audit coverage gaps | Terminal open (GET upgrade) and metrics reads are not audited | Audit stream-route opens as an event |
| F-11 | Low | Login rate limiter is per-process memory | Resets on restart; keyed by `X-Real-IP` only | Persist counters or add fail2ban integration |
| F-12 | Low | No CI; browser E2E scripts live outside the repo | `~/agent-tools/e2e-*.mjs` | Move E2E scripts under `tests/e2e/` with a README |
| F-13 | Low | `uninstall.sh --purge` path untested | Documented during development | Test against a snapshot |
| F-14 | Low | Node vhost is HTTP-only | `nginx-nftmc-node.conf` has no TLS | Same TLS treatment as main |

## 5. Recommended sequence

1. **F-01/F-02** - enable TLS, rotate the admin password (biggest risk reduction).
2. **F-07/F-06** - CSP header and systemd hardening (small, mechanical).
3. **F-05/F-03/F-04** - `--version`, doc refresh, retire `src/`.
4. **F-08** - commit + tag, keep the tarball checksum in the release notes.
5. **F-09…F-14** - retention, audit coverage, CI/E2E, purge test, node TLS.

## 6. Verdict

For its declared scope - a single-host firewall control panel with a real API,
RBAC, audit trail and tested deployment - v0.4.0 is coherent and well verified.
The main gap is **context**: transport security (TLS), release/version
discipline, documentation freshness and systemd hardening lag behind the code.
None of the findings requires architectural changes; they are configuration and
process fixes.

## 7. Remediation log

Applied on 2026-12-06 after the audit:

| ID | Status | What was done |
|----|--------|---------------|
| F-01 | Resolved (lab) | `deploy/tls.sh --self-signed localhost` enabled the HTTPS vhost (HTTP now 301-redirects). For a trusted certificate on a public host: `deploy/tls.sh <domain>` with Let's Encrypt. |
| F-02 | Resolved | Admin password rotated with `deploy/updatepasswd.sh` (old `admin` now returns 401; new password held by the operator). |
| F-05 | Resolved | `nftmc-api --version` prints `nftmc-api 0.4.0` (CMake-generated define). |
| F-07 | Resolved | `Content-Security-Policy` added to all nginx vhosts (plus HSTS on TLS); `verify.sh` checks for it. |

Post-remediation state: `verify.sh` **24/24**, terminal E2E re-run over `wss://`
(login, WebSocket, echo, `whoami` = nftmc) passed, `ctest` 8/8.

Still open: F-03, F-04, F-06, F-08…F-14.
