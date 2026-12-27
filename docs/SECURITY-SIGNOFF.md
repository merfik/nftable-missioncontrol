# v1.0.0 security sign-off

Review of the attack surface touched by the v1.0.0 GA milestone. Findings are
recorded here; anything that could not be fully exercised on the lab is called
out explicitly.

## 1. Fuzz / adversarial parsing

- **Named sets + AST renderer**: `test_set_fuzz` (deterministic corpus + random
  mutations of definitions, flags, names and `@set` references) runs in CI.
- **Threat-intel feed parsers**: `test_feed_fuzz` (new) exercises
  `feed_parse_elements`, `feed_allowlist_normalize`, `feed_source_validate`,
  `feed_basic_auth_header` and `feed_build_document` with a malformed corpus
  and ~6000 random mutations. All inputs return 0/-1 with bounded output; no
  crashes, no unbounded allocation, element counts respect the configured cap.
  ASan/UBSan clean.
- Fixed one test-harness bug found by the fuzzer (division by zero on an
  emptied mutation buffer) — production code was unaffected.

## 2. Debian maintainer scripts

- `postinst` only creates the `nftmc` user/directories; it never starts
  services or touches data. `prerm` stops/disables the service on remove.
- `dpkg --purge` removes package-owned files but **preserves** `/etc/nftmc`,
  `/var/lib/nftmc`, the database and nginx/systemd units installed by
  `install.sh`, so a reinstall keeps the existing setup and an accidental purge
  does not destroy data. `docs/DEBIAN-PACKAGE.md` documents the manual clean
  removal separately.
- `install.sh` runs under `set -euo pipefail`, requires root, validates the
  target OS, and the migration runner is version-gated with an automatic
  pre-upgrade backup (5 kept).

## 3. Audit-signing key handling

- Private key `/etc/nftmc/audit-signing.key` is `0640 root:nftmc`; the API
  process (running as `nftmc`) can sign but the key is never returned by any
  endpoint and never written to exports/logs.
- The public key (`0644`) is safe to distribute; verification works offline
  with `nftmc-api --audit-verify`.
- **Threat model**: an on-host signing key protects the audit log against
  **database tampering**, not against full host compromise (an attacker with
  root can re-sign). Rotate periodically and keep past exports + the public
  key offline. `deploy/gen-audit-key.sh` refuses to overwrite an existing key.

## 4. Feed credentials and egress

- Feed `auth_password` is stored server-side and **never** returned by
  `/api/v1/feeds` (the response omits it; the edit modal leaves it blank to
  keep the current value).
- The abuse.ch `Auth-Key` header value is validated for CR/LF/control
  characters before being placed on the wire (header-injection guard), and
  only the `Auth-Key` header name is accepted.
- URL feeds are HTTPS-only, resolved to a **public** address and pinned
  (`nftmc_resolve_public_host` + `connect_ip`), redirects are rejected, and
  response bodies are capped (`max_response_len`) — SSRF and resource-exhaustion
  guards.

## 5. Residual risk / lab-only items

- The 12-node chaos matrix and soak (docs/FAILOVER-SLO.md) have not been run
  on the full tier3-dc rig from this environment; the SLO, probe harness and
  procedure are landed and ready to execute.
- Feed provider terms-of-service compliance (Spamhaus, abuse.ch) is an
  operational responsibility of whoever configures the feeds; the code does
  not bypass authentication or rate limits.

**Sign-off:** the parsing, packaging, key-handling and credential surfaces
reviewed above meet the v1.0.0 bar; the HA gate remains pending the lab
chaos/soak run tracked in #12.
