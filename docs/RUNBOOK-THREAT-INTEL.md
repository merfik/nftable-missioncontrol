# Threat-intel operator runbook (v0.10.0)

Operational guide for the threat-intel feed subsystem introduced in v0.9.5
and completed in v0.10.0. All feed endpoints are **admin-only**; feed
configuration can embed credentials, so the API never returns passwords.

## 1. Concepts

- **Feed** (`threat_feeds`): a named source of IP indicators. Kinds:
  - `url` — HTTPS feed (Spamhaus DROP, abuse.ch, custom URLs)
  - `file` — local file under `/var/lib/nftmc/`
  - `resolver` — one or more domains resolved at fetch time (lower trust)
- **Revision** (`threat_feed_revisions`): an immutable, checksummed snapshot of
  the parsed elements for one fetch. A failed fetch records a `failed`
  revision and **keeps the last good `current_revision`**, so rollouts never
  apply an empty or broken feed.
- **Never-block allowlist**: built-in ranges (loopback, private, link-local,
  CGNAT, multicast, reserved) plus tenant CIDRs (`/feeds/allowlists`). Feed
  elements overlapping the combined list are dropped at parse time.
- **Apply**: builds a version-2 `firewall_baseline` document containing one
  `interval` named set with the current good revision's elements, versions the
  feed's `feed-<id>` policy template and creates a **pending canary rollout**
  for a server group. Nodes receive the set over the existing outbound-only
  mTLS proxy — no node egress, no agent.

## 2. Provider setup

### Spamhaus DROP (free)

eDROP was merged into DROP in April 2024; fetch the combined list.

```json
{"name":"spamhaus-drop","kind":"url",
 "source":"https://www.spamhaus.org/drop/drop.txt",
 "set_type":"ipv4_addr"}
```

The list is `CIDR ; description` text; inline `;`/`#` comments are stripped by
the parser.

### abuse.ch Feodo Tracker / URLhaus

Authentication has been **mandatory since 30 June 2025** via a personal
`Auth-Key` from <https://auth.abuse.ch>. Store the key in `auth_password` and
set `auth_header` to `Auth-Key` (the only accepted header name; the value is
validated for CR/LF injection).

```json
{"name":"feodo-c2","kind":"url",
 "source":"https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
 "set_type":"ipv4_addr","auth_header":"Auth-Key",
 "auth_password":"<auth-key>"}
```

### Domain resolver feeds

```json
{"name":"resolver-example","kind":"resolver",
 "source":"malware-example.com, another.example",
 "set_type":"ipv4_addr","trust":"domain"}
```

Resolver feeds are labelled lower-trust (shared/CDN hosts can over-block).
Re-resolution frequency is `refresh_seconds`; DNS TTLs are not imported as
per-element timeouts.

## 3. Day-2 operations

### Fetch and inspect

- **Fetch**: Feeds tab → *Fetch*, or `POST /api/v1/feeds/{id}/fetch`.
  Response reports `revision`, `elements`, `allowlisted`, `rejected`
  (or `not_modified` on a 304).
- **Revisions**: Feeds tab → *Revisions* shows status, element counts, Δ
  versus the previous good revision, checksums and errors. *View* renders the
  element snapshot; *Rollback* pins `current_revision` to an older good
  revision.
- **Freshness**: the feeds table badges each feed `fresh` / `stale` / `never`
  based on `last_fetch_at` vs `refresh_seconds`, plus an `error` badge when
  `last_error` is set.

### Apply through rollouts

1. Feeds tab → *Apply*, choose the target server group and mode.
2. A pending canary rollout is created; start/advance/abort/rollback it from
   the **Policies** page (`/rollouts/{id}/...`).
3. With `auto_rollback: true`, exceeding the failure budget
   (`max_failures`) automatically re-pushes each applied node's saved
   pre-rollout state and finishes `rolled_back` (or `failed`).

### Allowlists

Feeds tab → *Never-block allowlist* adds/removes tenant CIDRs. Changes apply
to the **next fetch** (parsing time), not to already-stored revisions.

## 4. Upgrades

v0.10.0 adds `deploy/migrate_v13_rollout_auto_rollback.sql` (the
`rollouts.auto_rollback` column). `deploy/install.sh` runs all migrations in
order; on an existing database run:

```bash
sudo mariadb -u root nftmc < deploy/migrate_v13_rollout_auto_rollback.sql
```

The migration is idempotent (`ADD COLUMN IF NOT EXISTS`).

## 5. Troubleshooting

| Symptom | Likely cause / fix |
|---------|--------------------|
| `fetch failed: address is not publicly routable` | The URL host resolves to a private/link-local address (SSRF guard). Use a public endpoint. |
| `URL feeds must use https://` | Plaintext HTTP is rejected for feeds. |
| `unsupported Transfer-Encoding` | The server used a non-chunked encoding; the client supports `chunked` and `Content-Length`. |
| `feed HTTP status 401/403` (abuse.ch) | Missing/invalid `Auth-Key`. Regenerate the key at auth.abuse.ch and update `auth_password`. |
| `not_modified` on every fetch | The feed uses conditional GET correctly; the list has not changed. |
| Rollback leaves a stale live ruleset | Rolling back to a saved document with **no tables** restores the node DB but does not flush the live ruleset (pre-existing apply reconciliation limitation). Delete/flush manually if needed. |
| Feed parses 0 elements | Check `rejected`/`allowlisted` counters; inline comments are stripped, but malformed lines are rejected. Inspect the revision snapshot. |

## 6. Telemetry

Per-element hit counters are **not supported** by nftables; see
[`TELEMETRY.md`](TELEMETRY.md) for the design spike, a 50k-element polling
benchmark and the overhead budget. For aggregate set-usage visibility, add a
`counter` statement to rules that reference the set.
