# API Reference

Base URL: `http://localhost/api/v1` (proxied by nginx to
`/run/nftmc/nftmc.sock`).

## Authentication

All endpoints except `/health` and `/auth/login` require a Bearer token:

```bash
Authorization: Bearer <token>
```

Tokens are created by `POST /auth/login` (24 h expiry, multiple sessions per
user are allowed). Roles:

| Role | Permissions |
|------|-------------|
| `viewer` | read-only (GET/HEAD) |
| `operator` | viewer + firewall changes (`/firewall/*`) |
| `admin` | everything, including `/users` and `/audit` |

### Login

**POST** `/auth/login`

```json
{"username": "admin", "password": "<random-or-configured>"}
```

**200:**

```json
{"token": "64 hex chars", "user_id": 1, "username": "admin", "role": "admin", "tenant_id": 1, "expires_in": 86400}
```

**401** invalid credentials, **429** too many attempts (rate-limited per IP and per account; `Retry-After: 900`).

The installer generates a random admin password (printed once) unless
`ADMIN_PASSWORD` is set. There is no shipped default credential.

### Logout

**POST** `/auth/logout` (Bearer) → `204`, deletes the session.

### Current user

**GET** `/auth/me` (Bearer or client certificate) →
`{"username","role","tenant_id","auth"}` where `auth` is `password` or
`client_cert`.

### MFA (TOTP)

| Method | Path | Body / result |
|--------|------|---------------|
| GET | `/auth/mfa` | `{"enabled":bool}` |
| POST | `/auth/mfa/setup` | `{"password":"...","code":"123456"?}` → `{"secret","uri"}` (stores a pending secret). Step-up required: the current password is always required, and a valid current TOTP code is required when MFA is already enabled. |
| POST | `/auth/mfa/activate` | `{"code":"123456"}` → `{"enabled":true,"relogin_required":true}`. Activating revokes **all** sessions for the user. |
| POST | `/auth/mfa/disable` | `{"password":"..."}` → `204` |

When MFA is enabled, `/auth/login` requires a `code` field; without it the API
returns `401 {"error":"mfa_required"}`. Secrets are base32 (RFC 4648), codes are
standard 6-digit TOTP (SHA-1, 30 s period, ±1 step window). Ops helper:
`nftmc-api --totp <base32-secret>`.

## Health

**GET** `/health` → `{"status":"ok","service":"nftmc-api"}` (no auth). Liveness only.

**GET** `/health/deep` → checks MariaDB as well (no auth):
`{"status":"ok","service":"nftmc-api","db":"ok"}` with HTTP 200, or
`{"status":"degraded","db":"unavailable"}` with HTTP 503. Use this URL for
failover/fencing health checks so a panel with a dead database is not
considered healthy.

## Firewall

All paths are under `/api/v1/firewall/`. Mutations require `operator` or
`admin`; reads require any authenticated role.

### Tables

| Method | Path | Body |
|--------|------|------|
| GET | `/tables` | — |
| POST | `/tables` | `{"family":"inet","name":"filter"}` |
| GET | `/tables/{id}` | — |
| DELETE | `/tables/{id}` | — |

`family` is one of `ip, ip6, inet, arp, bridge, netdev`; names match
`[A-Za-z0-9_.-]{1,63}`. Tables are scoped to the session tenant.

### Chains

| Method | Path | Body |
|--------|------|------|
| GET | `/tables/{table_id}/chains` | — |
| POST | `/tables/{table_id}/chains` | `{"name","type","hook","priority","policy"}` |
| GET | `/chains/{id}` | — |
| DELETE | `/chains/{id}` | — |

`type`: `filter|route|nat`; `hook`: `prerouting|input|forward|output|postrouting|ingress|egress`
(empty for a regular chain); `policy`: `accept|drop`.

### Rules

| Method | Path | Body |
|--------|------|------|
| GET | `/chains/{chain_id}/rules` | — |
| POST | `/chains/{chain_id}/rules` | `{"index","expr"}` or `{"expr_raw","comment"}` |
| GET | `/rules/{id}` | — |
| PUT | `/rules/{id}` | `{"index","expr"}` / `{"expr_raw"}` / `{"comment"}` |
| DELETE | `/rules/{id}` | — |
| GET | `/rules/{id}/render` | — → `{"success","nft","error"}` |

`expr` is an AST object (see below), or use `expr_raw` for a single raw nft
statement (no `;`, newlines, braces, quotes or `flush/delete/table/...`
keywords). `index` < 0 appends to the end. Updates bump `expr_version`.

**AST v1** — `{"statements":[...], "comment":"optional"}`. Statement types:
`match, action, counter, log, limit, queue, reject, drop, accept, jump, goto,
return, dnat, snat, masquerade, redirect, set, map, meter, ct, meta, payload,
fib, osf, socket, tproxy, dup, fwd, notrack, flow, reset, synproxy`.

Example:

```json
{"statements":[
  {"type":"match","left":"tcp dport","op":"in","right":[22,80,443]},
  {"type":"accept"}
],"comment":"web + ssh"}
```

### Named sets

| Method | Path | Body |
|--------|------|------|
| GET | `/tables/{table_id}/sets` | — |
| POST | `/tables/{table_id}/sets` | `{"name","type","flags","timeout","elements"}` |
| GET | `/sets/{id}` | — (includes `elements`) |
| PUT | `/sets/{id}` | partial definition patch |
| DELETE | `/sets/{id}` | — |
| GET | `/sets/{set_id}/elements` | — |
| POST | `/sets/{set_id}/elements` | `{"value","timeout"}` or `{"elements":[...]}` |
| PUT | `/sets/{set_id}/elements/{element_id}` | `{"value","timeout"}` |
| DELETE | `/sets/{set_id}/elements/{element_id}` | — |

`type` is one of `ipv4_addr`, `ipv6_addr`, `inet_service`, `inet_proto`,
`ether_addr`. `flags` accepts an array or comma-separated string
(`interval`, `timeout`); `timeout` is the optional default timeout in seconds
(1..31536000). `elements` is an array of `{"value":"10.0.0.1","timeout":300}`
objects (per-element timeouts require the `timeout` flag; `timeout` may be
omitted or `null`). Definitions are validated and canonicalized exactly like
imports (rejecting duplicates after normalization, overlapping `interval`
ranges, more than 65536 elements and values over 127 bytes; set names reject
nft reserved keywords). List entries contain `id`, `table_id`, `name`, `type`,
`flags`, `timeout`, `revision`, `render_error`, `element_count`, `created_at`,
`updated_at`; `GET /sets/{id}` adds `elements` (each with a row `id` for the
element endpoints).

Create returns `201 {"id","revision","element_count"}`; set update returns
`{"id","revision","element_count"}` and merges only provided fields (`name`,
`type`, `flags`, `timeout`, `elements`; explicit `null` clears flags/timeout/
elements). Element add returns `201 {"revision","added"}` (the `elements` array
form is all-or-nothing and capped at 65536 entries), element update returns
`{"revision","element":{...}}`; deletes return `204`. Every mutation checks
tenant ownership, validates the resulting full set, bumps `revision`, clears
`render_error` and writes a checksummed immutable snapshot to
`nft_set_revisions` inside the same transaction. Duplicate set names or
elements return `409`; unknown or cross-tenant sets/tables return `404`.
In the rule AST, `{"@set":"blocked4"}` as a match `right` value (for example
with `op:"in"` or `"!="`) renders `@blocked4`; inline `{"set":[...]}` remains
unchanged.

#### System-owned sets (v2.0+)

Some sets belong to nftmc itself, not to tenant configuration. The
`nftmc-dpi` quarantine feedback loop (ROADMAP-2.0 Milestone 2) provisions
`dpi_quarantine4` / `dpi_quarantine6` — timed elements holding sources
flagged by the DPI daemon — and they are tagged `nft_sets.system_owned`.
Semantics:

- **Names reserved**: `dpi_quarantine4` / `dpi_quarantine6` can never be
  tenant-created, updated or imported (`403` / import rejection).
- **Read-only for tenants**: mutating a system-owned set (definition,
  elements) returns `403 {"...":"System-owned set is read-only"}`; reads
  stay available.
- **Excluded from configuration flow**: system-owned sets do not appear in
  export/transfer documents, so set diffs, rollouts and rollbacks never see
  or move them. They are node-local operational state (node databases are
  not replicated).
- **Read-only view**: `GET /tables/{table_id}/sets?system=true` lists the
  system-owned sets of a table (default list excludes them; set objects
  carry `system_owned`).
- **Still rendered**: system-owned sets are part of their table's nft
  definition and render into the ruleset like any other set (rules reference
  them as `@dpi_quarantine4`).

The quarantine feedback loop itself (daemon verdict → element insertion with
timeout + its own audit trail) is implemented by the `nftmc-dpi` daemon (see
[NFTMC-DPI.md](NFTMC-DPI.md)).

### Export / import

| Method | Path | Body |
|--------|------|------|
| GET | `/export` | — (`?format=nft` returns the nft script instead of JSON) |
| POST | `/import` | export document, optionally `{"replace": true}` |

The JSON export is a version 2 document containing
`{version:2, tenant_id, tables:[{family,name,sets:[{name,type,flags,timeout,revision,elements:[{value,timeout}]}],chains:[{name,type,hook,priority,policy,rules:[{index,expr,expr_raw,comment}]}]}]}`.
Import validates the whole document first (names, families, set types/flags/
elements, chain attributes, every rule must render), then applies it in a
single DB transaction; `replace: true` deletes the tenant's tables first.
Versions 1 (pre-named-sets) and 2 are accepted. Imported sets upsert by name,
store a new immutable revision snapshot in `nft_set_revisions`, and record
`created_by`. Response:
`{"success":true,"replaced":bool,"tables":N,"chains":N,"rules":N,"sets":N}`.
Set definitions reject overlapping intervals locally for `interval` sets
(adjacent ranges stay valid), duplicate values after normalization, more than
65536 elements and values longer than 127 bytes. API request bodies and
panel/node HTTP client transfers are capped at 16 MiB (shipped nginx vhosts
set `client_max_body_size 16m`).

### Apply / backup / restore / rollback

| Method | Path | Body |
|--------|------|------|
| POST | `/apply` | `{"dry_run": true}` |
| GET | `/apply-history` | — |
| POST | `/rollback` | `{}` or `{"history_id": N}` |
| POST | `/backup` | `{"file":"/var/lib/nftmc/backup.nft"}` |
| POST | `/restore` | `{"file":"/var/lib/nftmc/backup.nft"}` |

`/apply` always validates with `nft -c -f` first; on failure it returns `400`
with the nft error and stores it in `nft_rules.render_error` or
`nft_sets.render_error` for the offending rule/set line. A successful apply
replaces each managed tables atomically (idempotent) and records a snapshot of
the applied configuration in `firewall_apply_history` (`apply_history_id`).
Every apply response includes `set_diffs`: named-set changes relative to the
most recent history snapshot, each with `family`, `table`, `set`,
`change` (`added`/`removed`/`updated`), `definition_changed`,
`added`/`removed`/`changed` element counts and the incremental reconciliation
`script` (`add element ...` / `delete element ...` commands). With
`{"dry_run":true}` the response additionally includes the rendered `script`
and nothing is applied or recorded.

`GET /apply-history` lists up to 100 tenant snapshots (newest first) with
`id`, `checksum`, `created_by`, `username` and `created_at`.
`POST /rollback` restores a snapshot: `history_id` selects one explicitly,
otherwise the snapshot preceding the most recent history entry is used. The
snapshot is imported (replacing tenant config), validated with `nft -c -f` and
applied atomically; if validation or apply fails the previous database state
is restored and the call returns `400`/`500` with `restored_db`. On success a
new history snapshot records the rollback. Rollback is gateable via the
`firewall.rollback` approval action. `/backup` writes the rendered nft script
(including named set blocks and elements) and `/restore` validates/applies
that full script, so sets survive backup/restore. Backup/restore paths must be
under `/var/lib/nftmc/`.

### AST v2 DPI statements & split compilation (v2.0+)

Rules may carry AST v2 statements describing inspection intent (schemas in
`services/nftmc-api/modules/firewall/dpi.h`; strictly validated — exact key
sets, charset/length caps, wildcard or regcomp-checked regexes):

| Type | Purpose | Kernel effect on apply |
|------|---------|------------------------|
| `dpi` mode `queue` | NFQUEUE steering | `ct mark set <id> queue num <N> bypass` |
| `dpi` mode `tproxy` | TPROXY to the local DPI listener | `ct mark set <id> tproxy to :<port> meta mark set 0x1` (+ `ip daddr != @tls_bypass4` / `ip6 daddr != @tls_bypass6` guard when the table family matches; in `inet` the exclusions ride in the policy artifact for userspace enforcement) |
| `tls_inspect` | TLS inspection policy (SNI pattern/regex or bypass) | none (userspace) |
| `l7_match` | layer-7 match (`==`/`!=`/`=~`/`!~`) | none (userspace) |
| `quarantine` | quarantine action (host/flow, drop/mark) | none (userspace; system-owned set) |

A rule with v2 statements compiles into **two artifacts from one deterministic
pass**: the kernel steering text in the rendered nft script, and a policy
entry `{mark, rule_id, table, chain, chain_id, statements}`. Steering marks
are assigned per tenant from the reserved band (`0x01000000` upward, render
order — see [FIREWALL-MARKS.md](FIREWALL-MARKS.md)).

- `POST /apply` with `{"dry_run":true}` returns the kernel `script` plus
  `dpi_policy` (the finalized policy document) and `dpi_policy_checksum`
  (SHA-256 over the `version,tenant_id,count,rules` projection).
- A live apply persists the artifact to `/var/lib/nftmc/dpi/dpi_policy.json`
  (0640, `nftmc`) for the daemon; a write failure is reported as `dpi_warning`
  (the apply itself succeeded).
- `GET /firewall/export?format=dpi_policy` returns the same document;
  `?format=nft` the kernel script. Both carry identical marks.
- Rules without kernel statements (userspace-only v2) render as a
  comment-only line (`# dpi policy-only rule id=N`) — valid nft, honest error
  attribution.

### DPI feature gate (v2.0+)

Because applying DPI statements steers traffic into the userspace inspection
path, a **live** `/apply` or `/rollback` of a ruleset containing such
statements is refused with `409 {"error":"dpi_daemon_required"}` until an
`nftmc-dpi` daemon has registered on its control socket with at least the
minimum protocol version. `{"dry_run":true}` is always allowed (it renders
without touching the dataplane). The gate fails closed: missing socket,
timeout, malformed answer or an older protocol all count as "not registered".

Registration protocol (AF_UNIX, line-based JSON): the control plane connects
to `dpi_control_socket` and sends `{"hello":1}`; the daemon answers
`{"name":"nftmc-dpi","proto":N}`. Configuration (`/etc/nftmc/api.conf`):

| Key | Default | Meaning |
|-----|---------|---------|
| `dpi_control_socket` | `/run/nftmc-dpi/control.sock` | daemon control socket to probe |
| `dpi_proto_min` | `1` | minimum daemon protocol version accepted |
| `dpi_probe_timeout_ms` | `250` | probe answer timeout |

The `nftmc-dpi` daemon ships with the v2.0 release packages and is installed
by `deploy/install.sh` when built with NFQUEUE support. If no daemon is
installed or running, the gate stays closed for live DPI applies by design
(no black-holing steering rules nothing can execute).

### Quarantine feedback loop (v2.0+)

With the daemon running, the full loop is live:

1. A live `POST /apply` persists `/var/lib/nftmc/dpi/dpi_policy.json` **and
   pushes the document to the daemon** over the control socket (a failed
   push with a non-empty policy is reported as `dpi_push_warning`; the apply
   itself succeeded).
2. The daemon's NFQUEUE worker drops/marks flows per the policy and pushes
   quarantine verdicts (source IP + timeout) back over the control socket.
3. The API's bridge session (one persistent control connection — idle gaps
   never reconnect it; only EOF/error does) audits every event
   (`dpi.quarantine`, hash-chained, system origin) and — when
   `dpi_quarantine_table` is configured (a table of family `inet`, `ip` or
   `ip6` created in the DB) — inserts the IP as a **timed element** into the
   system-owned `@dpi_quarantine4`/`@dpi_quarantine6` set of that table
   (re-quarantining refreshes its timeout) **and pushes it immediately to
   kernel nftables** via an atomic `nft -f` batch (`add table` / `add set`
   with `flags timeout` / `add element { <ip> timeout <N>s }` through the
   existing `sudoers` rule), deduplicating kernel pushes per IP over a short
   cooldown. Because the elements are also in `nft_set_elements`, subsequent
   full applies re-render them from the DB. The sets stay excluded from
   tenant diffs, rollouts and rollback; the read-only view is
   `GET /tables/{id}/sets?system=true` (or `GET /api/v1/firewall/tables/{id}/sets?system=true`).

To actually drop quarantined traffic in the kernel (and keep subsequent
packets from that host out of NFQUEUE), put an ordinary AST rule referencing
the set in a `filter` chain on `hook forward` with a priority numerically
lower than the steering chain (e.g. `-10` vs `0`), before steering takes
effect:

```json
{"statements":[
  {"type":"match","left":"ip saddr","op":"in","right":{"@set":"dpi_quarantine4"}},
  {"type":"drop"}
]}
```

(and the `ip6 saddr` / `@dpi_quarantine6` equivalent for IPv6).

Bridge configuration (`/etc/nftmc/api.conf`):

| Key | Default | Meaning |
|-----|---------|---------|
| `dpi_control_socket` | `/run/nftmc-dpi/control.sock` | shared with the gate: probe, policy push, quarantine session |
| `dpi_quarantine_table` | *(empty)* | table hosting the system quarantine sets; empty = events audited but not inserted |
| `dpi_quarantine_timeout` | `3600` | default element timeout (seconds) when an event carries none |

## Threat-intel feeds (admin only)

| Method | Path | Body |
|--------|------|------|
| GET | `/feeds` | — |
| POST | `/feeds` | `{"name","kind","source","set_type","set_name","trust","enabled","refresh_seconds","timeout_seconds","max_elements","auth_username","auth_password"}` |
| GET | `/feeds/{id}` | — |
| PUT | `/feeds/{id}` | partial feed patch |
| DELETE | `/feeds/{id}` | — |
| POST | `/feeds/{id}/fetch` | `{}` |
| GET | `/feeds/{id}/revisions` | — |
| GET | `/feeds/{id}/revisions/{rev}` | — |
| POST | `/feeds/{id}/rollback` | `{"revision": N}` |
| POST | `/feeds/{id}/apply` | `{"group_id","canary_server_id"?,"mode"?,"batch_size"?,"max_failures"?,"auto_rollback"?}` |
| GET | `/feeds/allowlists` | — |
| POST | `/feeds/allowlists` | `{"cidr"}` |
| DELETE | `/feeds/allowlists/{id}` | — |

`kind` is `url`, `file` or `resolver`. URL feeds must use `https://`, resolve
to a public address (SSRF guard) and never follow redirects; file feeds are
confined to `/var/lib/nftmc/`. Resolver feeds take one or more comma/
whitespace-separated domains, resolve them at fetch time and keep only public
addresses of the feed's `set_type` family; they are labelled `trust:"domain"`
(lower-trust than direct IP feeds because shared/CDN hosts can over-block).
Re-resolution frequency is the feed's `refresh_seconds`; DNS TTLs are not
imported as per-element timeouts.

### Provider connectors

Feeds are plain `url` feeds; two presets cover the current providers:

- **Spamhaus DROP** (free for any use; eDROP was merged into DROP in April
  2024): `{"kind":"url","source":"https://www.spamhaus.org/drop/drop.txt",
  "set_type":"ipv4_addr"}`. The list is `CIDR ; description` text; inline
  `;`/`#` comments are stripped by the parser.
- **abuse.ch Feodo Tracker / URLhaus**: authentication has been mandatory
  since 30 June 2025 via a personal `Auth-Key` from <https://auth.abuse.ch>.
  Configure `{"auth_header":"Auth-Key","auth_password":"<key>"}`; only the
  `Auth-Key` header name is accepted and the value is validated for CR/LF
  injection. Example: `https://feodotracker.abuse.ch/downloads/ipblocklist.txt`.

The HTTP client supports chunked transfer encoding and bounded response
bodies, and conditional GET (`ETag` / `If-Modified-Since`) avoids re-downloading
unchanged lists. `set_type` is `ipv4_addr` or `ipv6_addr`;
`trust` is `ip` or `domain` (domain-resolved feeds are labelled lower-trust).
`refresh_seconds` 60..86400, `timeout_seconds` 1..300, `max_elements`
1..65536. `auth_username`/`auth_password` support basic-auth feeds; the
password is never returned by the API.

`POST /feeds/{id}/fetch` downloads the feed, parses it through the pure feed
parser (canonical IPv4/IPv6 normalization, duplicate removal, never-block
allowlist filtering, element cap) and stores an immutable
`threat_feed_revisions` snapshot. A fetch or parse failure records a `failed`
revision and keeps `current_revision` on the last good revision, so rollouts
never apply an empty or broken feed. Successful fetches return
`{"revision","elements","accepted","duplicates","allowlisted","rejected","checksum"}`;
`304 Not Modified` responses return `{"not_modified":true}` without a new
revision. `POST /feeds/{id}/rollback` pins `current_revision` to an existing
good revision.

`POST /feeds/{id}/apply` builds a version-2 `firewall_baseline` document from
the current good revision (one named set, always with the `interval` flag so
CIDR elements are valid), stores it as a new version of the feed's
`feed-<id>` policy template and creates a pending canary rollout for
`group_id` through the existing rollout engine. The response is
`{"rollout_id","template_id","template_version","revision"}`; start/advance/
abort/rollback the rollout with the normal `/rollouts/{id}/...` endpoints.
Tenant never-block allowlists (`/feeds/allowlists`) add extra CIDRs on top of
the built-in ranges; feed fetches drop any element overlapping the combined
list. Apply is gated with the `feed.apply` approval action. Note: rolling back to a
previous state whose document contains no tables restores the database but
does not flush an already-applied live ruleset (a pre-existing apply
reconciliation limitation). All feed endpoints are admin-only (feed
configuration may embed credentials).

## Users (admin only)

| Method | Path | Body |
|--------|------|------|
| GET | `/users` | — |
| POST | `/users` | `{"username","password","role"}` |
| GET | `/users/{id}` | — |
| PUT | `/users/{id}` | `{"role"}` and/or `{"password"}` |
| DELETE | `/users/{id}` | — |

Passwords need ≥ 8 characters. Changing a role or password revokes that
user's sessions. The last admin and your own account cannot be deleted.

## Audit (admin only)

**GET** `/audit?limit=N` (1–1000, default 100) → newest-first array of
`{id, tenant_id, user_id, username, action, target_type, target_id, ip, diff, created_at}`.

`diff.status` holds the HTTP status of the audited request (e.g. `403`, `400`
for a failed nft validation, `429` for rate-limited logins).

Since v1.0.0 the audit log is **hash chained**: each row stores `prev_hash`
and `row_hash` (SHA-256 over the previous hash plus the row's id, actor,
action, targets, IP, diff and timestamp), so tampering with or reordering rows
breaks the chain. Rows written before the upgrade are chained by
`nftmc-api --audit-backfill`.

**GET** `/audit/export?format=jsonl|csv` → a signed, hash-chained export of
the tenant's audit log:

```json
{"format":"jsonl","algorithm":"Ed25519",
 "export":"<the exact signed bytes>","signature":"<base64 detached signature>",
 "key":"/etc/nftmc/audit-signing.key"}
```

The signature is an Ed25519 detached signature over the `export` bytes, made
with the on-host key `/etc/nftmc/audit-signing.key` (generate with
`deploy/gen-audit-key.sh`; the private key is readable only by the `nftmc`
service user). Verify offline with the public key:

```bash
nftmc-api --audit-verify export.jsonl export.sig /etc/nftmc/audit-signing.pub
```

The on-host signing key protects the audit log against **database tampering**,
not against full host compromise; rotate it periodically and keep past exports
plus the public key offline.

## Metrics (admin only)

**GET** `/metrics` → Prometheus text exposition format (`text/plain`,
version 0.0.4):

```
nftmc_http_requests_total 123
nftmc_http_responses_total{class="2xx"} 100
nftmc_http_responses_total{class="4xx"} 23
nftmc_http_auth_rejected_total 5
nftmc_http_access_denied_total 2
nftmc_auth_login_failures_total 4
nftmc_auth_login_rate_limited_total 1
nftmc_auth_cert_logins_total 0
nftmc_uptime_seconds 86400
```

Example scrape config:

```yaml
scrape_configs:
  - job_name: nftmc
    scheme: http
    authorization:
      credentials: <admin session token>
    static_configs:
      - targets: ["panel.example.com"]
    metrics_path: /api/v1/metrics
```

## Cluster

A cluster node runs its own `nftmc-api` and is reached by the main panel over
HTTPS with a client certificate. Manage enrolment with `deploy/cluster.sh`.

### Server registry

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/cluster/servers` | any authenticated | List servers with health fields |
| POST | `/cluster/servers` | admin | Add a server |
| GET | `/cluster/servers/{id}` | any authenticated | Server detail |
| PUT | `/cluster/servers/{id}` | admin | Update name/endpoint/pin/role/priority/enabled/TLS verify |
| DELETE | `/cluster/servers/{id}` | admin | Remove a server |
| POST | `/cluster/servers/{id}/test` | admin | Probe `GET /api/v1/health` now |
| POST | `/cluster/servers/{id}/promote` | admin | Make this node primary, demote others |

Server fields: `name`, `endpoint` (`https://host[:port]` only),
`cert_fingerprint` (optional SHA-256 pin), `role`
(`primary`/`secondary`/`standalone`), `priority` (0-1000), `enabled`,
`tls_verify`, and read-only `status`, `last_seen`, `last_error`, `latency_ms`.

### Proxying node APIs

**ANY** `/cluster/servers/{id}/proxy/<path>?<query>` forwards to
`https://<endpoint>/api/v1/<path>?<query>`.

- Allowed first segments: `firewall`, `network`, `system`, `diagnostics`,
  `users`, `audit`, `metrics`.
- `auth/*` and `cluster/*` cannot be proxied. `..`, `//` and `\` are rejected.
- The main panel applies RBAC to the inner path: viewers get reads, operators
  keep firewall mutations, admins get everything.
- The browser's `Authorization`/`Cookie` headers are not forwarded.
- Node failures return `502` with a plain-text reason.

### Remote terminal

**GET** `/cluster/servers/{id}/terminal?cols=80&rows=24` upgrades to a
WebSocket and relays to the node's `/api/v1/terminal`. The browser token is
validated by the main panel; the node sees only the cluster client
certificate. Frame format matches the local terminal: opcodes, fragmented
messages, ping/pong and close status codes are preserved in both directions,
and large payloads are re-fragmented above 16 KiB per frame. Admin only.

## Groups, tags and policies

Group, tag and template mutations are admin-only; reads and rollout previews
are available to any authenticated user. All objects are tenant-scoped.

### Groups

| Method | Path | Description |
|--------|------|-------------|
| GET | `/groups` | List groups with `server_count` |
| POST | `/groups` | Create (`name`, `description`) |
| GET | `/groups/{id}` | Group detail |
| PUT | `/groups/{id}` | Update name/description |
| DELETE | `/groups/{id}` | Delete group and memberships |
| GET | `/groups/{id}/servers` | Servers in the group |
| POST | `/groups/{id}/servers` | Add member (`server_id`) |
| DELETE | `/groups/{id}/servers/{serverId}` | Remove member |

### Tags

| Method | Path | Description |
|--------|------|-------------|
| GET | `/tags` | List tags |
| POST | `/tags` | Create (`name`, `color`) |
| PUT | `/tags/{id}` | Update |
| DELETE | `/tags/{id}` | Delete |
| GET | `/cluster/servers/{id}/tags` | Tags assigned to a server |
| PUT | `/cluster/servers/{id}/tags` | Replace assignment (`tag_ids` array) |

### Policy templates

| Method | Path | Description |
|--------|------|-------------|
| GET | `/policy-templates` | List templates |
| POST | `/policy-templates` | Create (`name`, `kind`, `description`, `payload`) |
| GET | `/policy-templates/{id}` | Template plus current payload/checksum |
| PUT | `/policy-templates/{id}` | Rename / change description |
| DELETE | `/policy-templates/{id}` | Delete template and versions |
| GET | `/policy-templates/{id}/versions` | Version history |
| POST | `/policy-templates/{id}/versions` | Add version (`payload`) |

`kind` is `firewall_baseline` (import the payload document, then apply) or
`firewall_apply` (apply the node's current database ruleset; payload
`{"apply":true}`). For `firewall_baseline` the payload is the document returned
by `GET /firewall/export` (version 2, including named set definitions and
elements; version 1 documents are still accepted), plus optional booleans:
`replace` (default false) and `apply` (default true). Versions are immutable
and checksummed; payloads larger than 64 KiB are fully supported.

### Rollouts

| Method | Path | Description |
|--------|------|-------------|
| GET | `/rollouts` | List with target/applied/failed counts |
| POST | `/rollouts` | Create for a template and group (`group_id` or `server_ids`, `canary_server_id`, `mode`, `batch_size`, `max_failures`, `auto_rollback`) |
| GET | `/rollouts/{id}` | Rollout detail with per-target status |
| GET | `/rollouts/{id}/preview` | Live per-node diff against the template |
| POST | `/rollouts/{id}/start` | Apply to the canary |
| POST | `/rollouts/{id}/advance` | Apply the next batch |
| POST | `/rollouts/{id}/abort` | Abort; pending targets are skipped |
| POST | `/rollouts/{id}/rollback` | Restore the saved pre-rollout state |

Rollouts with `auto_rollback: true` automatically re-push every applied
target's saved pre-rollout state when the cumulative failure budget
(`max_failures`) is exceeded, finishing as `rolled_back` (or `failed` if a
rollback itself fails); without it the rollout pauses for manual rollback.
Note: rolling back to a saved state whose document contains no tables
restores the node database but does not flush an already-applied live
ruleset (a pre-existing apply reconciliation limitation).

Rollout states: `pending`, `canary_running`, `canary_ok`, `rolling`, `paused`,
`failed`, `completed`, `aborted`, `rolled_back`. Target states: `pending`,
`running`, `applied`, `failed`, `skipped`, `rolled_back`, `rollback_failed`.
Each target apply snapshots the node's export first, then calls the node's
`firewall/import` and (unless disabled) `firewall/apply`. Node exports include
named sets and elements, so rollout apply pushes set definitions/elements and
rollback restores the saved pre-rollout sets. Preview diffs report
`tables_*`, `chains_*`, `rules_*`, `sets_added`/`sets_removed`/`sets_changed`
and `set_elements_added`/`set_elements_removed`/`set_elements_changed` per
target and in `summary` (same shape as `POST /firewall/apply` set diffs).
Set comparisons normalize flag order and element ordering before diffing.

## Scoped roles and approvals

The role on the user record is the global role. `role_bindings` grant a role
for one node or one group; the effective role for a node request is the
highest of the global role and the matching bindings. Scoped roles apply to
`/cluster/servers/{id}/...` requests (proxy, terminal and registry mutations).

### Role bindings (admin only)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/users/{id}/bindings` | List bindings with scope names |
| POST | `/users/{id}/bindings` | Add `{"role":"operator","scope_type":"group","scope_id":3}` |
| DELETE | `/users/{id}/bindings/{bindingId}` | Remove a binding |

`scope_type` is `global` (`scope_id` 0), `group` or `server`.

### Approval requests

When an enabled approval policy matches a high-impact action:

1. Call the action normally. Without `X-Approval-Id` the API returns `428`
   and creates (or reuses) a pending request:
   `{"error":"approval_required","approval_id":1,"action":"firewall.apply", ...}`
2. A different user with a sufficient role approves it:
   `POST /approvals/{id}/approve`.
3. Retry the **same** action with `X-Approval-Id: <id>`. The approval is
   single-use, expiring and bound to the action, target and payload hash.

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/approvals?status=pending` | any authenticated | List requests (100 max) |
| GET | `/approvals/{id}` | any authenticated | Request detail with payload |
| POST | `/approvals/{id}/approve` | role-checked | Vote approve (`{"comment":"..."}`); returns `{status, approvals, required}` |
| POST | `/approvals/{id}/reject` | role-checked | Vote reject (closes the request) |

Requesters can never approve their own requests. The approver's effective
role must be at least the policy's `approver_role`.

The `payload` of a request is only returned in full to the requester, to
admins, and to users whose effective role meets the policy's `approver_role`;
everybody else receives `{"redacted":true,...}`. Approval payloads must never
contain secrets (password digests, tokens): they are stored in the database
and readable by eligible approvers.

### Approval policies (admin only)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/approval-policies` | List policies |
| POST | `/approval-policies` | Create (`action`, `scope_type`, `scope_id`, `approver_role`, `expires_minutes`, `required_approvals`, `enabled`) |
| PUT | `/approval-policies/{id}` | Replace policy fields |
| DELETE | `/approval-policies/{id}` | Delete |

Only actions with a matching enabled policy are guarded. `required_approvals`
is 1-5: each approver may vote once, and the request is approved when enough
distinct approvers have approved. Recommended actions:
`firewall.apply`, `firewall.rollback`, `firewall.restore`, `cluster.server.delete`,
`cluster.server.promote`, `rollout.start`, `rollout.advance`, `users.update`,
`replication.promote`.

## Alerts

The main panel's monitor thread records events for node health, certificate
expiry, failed firewall applies and configuration drift. Delivery runs on a
separate worker and never blocks request handling.

### Events

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/alerts/events?state=open` | any authenticated | List events (200 max) |
| GET | `/alerts/events/{id}` | any authenticated | Event detail with parsed `details` |
| POST | `/alerts/events/{id}/ack` | admin | Acknowledge |
| POST | `/alerts/events/{id}/resolve` | admin | Resolve |
| GET | `/alerts/summary` | any authenticated | Counts by severity and state |
| POST | `/alerts/servers/{id}/baseline` | admin | Store the node's current export checksum as the drift baseline |

Event types: `node_offline`, `node_degraded`, `cert_expiring`, `apply_failed`,
`drift`, `replication_lag` (reserved). Events are deduplicated by
`(tenant_id, dedupe_key)`; repeated events update `last_seen`, and only a
resolved event that reopens triggers another notification.

### Channels

| Method | Path | Description |
|--------|------|-------------|
| GET | `/alert-channels` | List channels |
| POST | `/alert-channels` | Create (`name`, `kind`, `target`, `enabled`) |
| PUT | `/alert-channels/{id}` | Update |
| DELETE | `/alert-channels/{id}` | Delete |
| POST | `/alert-channels/{id}/test` | Send a test notification |

`kind` is `journal` (syslog), `webhook` (http/https URL) or `email` (address,
delivered through `/usr/sbin/sendmail` when installed).

### Rules

| Method | Path | Description |
|--------|------|-------------|
| GET | `/alert-rules` | List rules with channel names |
| POST | `/alert-rules` | Create (`event_type`, `severity`, `channel_id`, `min_interval_seconds`, `enabled`) |
| PUT | `/alert-rules/{id}` | Update |
| DELETE | `/alert-rules/{id}` | Delete |

Without a matching enabled rule, events are recorded but not delivered.

## Replication

| Method | Path | Access | Description |
|--------|------|--------|-------------|
| GET | `/replication/status` | any authenticated | Local MariaDB replication state |

Returns `role` (`primary`/`standby`/`standalone`), `server_id`, `read_only`,
`log_bin`, `binlog_format`, GTID positions, replica IO/SQL state,
`seconds_behind_master`, and the raw `master`/`replica` rows. See
[HA-REPLICATION.md](HA-REPLICATION.md) for the standby setup, SSH tunnel and
fenced promotion runbook.

## Terminal (admin only)

**GET** `/api/v1/terminal?cols=80&rows=24` upgrades to a WebSocket
(`Sec-WebSocket-Protocol: bearer.<token>`, since browsers cannot set
Authorization headers on WebSocket; mTLS also works). The shell runs as the
unprivileged `nftmc` user (`/bin/bash -l`). Limits and idle timeout are
configurable (`terminal_max`, `terminal_max_per_user`,
`terminal_idle_seconds`). Sessions are recorded in `terminal_sessions`.

- Client → server (text JSON): `{"type":"input","data":"ls\n"}`,
  `{"type":"resize","cols":120,"rows":30}`. Data messages may be fragmented;
  the server reassembles them up to 1 MiB. Pasted input is queued and drained
  to the PTY as it becomes writable (bounded 4 MiB backlog), so multi-KB and
  multi-MB pastes are not dropped.
- Server → client (binary frames): raw PTY output (UTF-8 stream), re-fragmented
  above 16 KiB per frame when needed.
- The web UI enables bracketed paste mode and wraps paste payloads in
  `ESC[200~ … ESC[201~`; resize events are debounced and sent on window and
  container resizes.
- CLOSE frames carry RFC 6455 status codes: 1000 normal/idle/shell exit,
  1002 protocol error, 1008 policy rejection, 1011 internal error. The close
  reason is also stored in `terminal_sessions.close_reason`.

## Diagnostics

| Method | Path | Description |
|--------|------|-------------|
| GET | `/diagnostics/ping?host=<ip-or-name>` | Runs `ping -c 2`; host is strictly validated (no option injection) |
| GET | `/diagnostics/sockets` | `ss -tuna` |
| GET | `/diagnostics/neighbors` | `ip neigh show` |
| GET | `/diagnostics/conntrack` | `conntrack -L` (reports "command not found" if absent) |

All return `{"success":bool,"exit_code":N,"output":"..."}` (ping also echoes `host`).

## Network / System

| Method | Path | Description |
|--------|------|-------------|
| GET | `/network/interfaces` | `ip -j addr show` |
| GET | `/network/routes` | `ip -j route show` |
| GET | `/system/services` | `systemctl` unit list |
| GET | `/system/logs` | last 100 journal entries |

## Errors

Plain-text bodies (`Invalid ID`, `Forbidden`, `Table already exists or DB
error`, …) with standard status codes: `400` validation, `401`
unauthenticated, `403` forbidden, `404` not found, `409` conflict, `429`
rate-limited, `500` server error.
