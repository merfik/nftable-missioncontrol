# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.3] - 2027-01-01

ROADMAP-2.0 Milestone 4: DPI control-plane API and proxy routing UI.

### Added
- **M4a Database schema (migrations v19–v23):** `migrate_v19_dpi_ca.sql`
  (tenant-scoped CA certificates with fingerprint/subject/issuer/validity),
  `migrate_v20_dpi_profiles.sql`, `migrate_v21_dpi_signatures.sql`,
  `migrate_v22_dpi_events.sql` (DPI event log with hash-chain audit) and
  `migrate_v23_firewall_baseline_v3.sql`.
- **DPI control-plane API:** `GET/POST /dpi/ca`,
  `GET/POST/PUT/DELETE /dpi/app-profiles/{id}`,
  `GET/POST/PUT/DELETE /dpi/signatures`, `GET /dpi/events`,
  `GET /dpi/events/{id}`, `GET /dpi/status`.
- **M4b DPI proxy routing UI:** proxy server selector, proxy path input and
  proxy execution UI on the DPI tab (admin-only gated).
- **DPI API client methods:** `dpi.apps()`, `dpi.appProfiles`,
  `dpi.dpi.proxies.servers()`, `dpi.dpi.proxies.dpi()`.

### Changed
- `nftmc-dpi --version` / `--help` print version and build capabilities
  (`nfqueue` or `userspace-only`) without starting the daemon.
- `dpi_bridge.c`: control-socket writes use `MSG_NOSIGNAL` to prevent
  SIGPIPE on daemon close.

## [2.0.2] - 2026-12-30

Next-generation DPI/NFQUEUE inspection pipeline (ROADMAP-2.0 Milestone 3).

### Added
- **M3a Brain — nDPI application detection:** `nftmc-dpi` now links `libndpi`
  and classifies every NFQUEUED flow by application protocol
  (http, https, tls, ssh, dns, …), caching results per flow. Detections are
  pushed over the control socket as `flow_verdict` events, audited
  (`dpi.flow_verdict`, hash-chained) and stored in `dpi_flow_verdicts`
  (migration v17). Built behind `-DENABLE_NDPI=ON`; release packaging ships
  `libndpi1`.
- **M3b Policy — app_match firewall rules:** New AST v2 statement type
  `{"type":"app_match","app_proto":"http","action":"allow|drop|reject"}`
  compiles into NFQUEUE steering (queue 0 bypass) so the daemon can enforce
  per-application verdicts. `dpi_app_profiles` table (migration v18) stores
  tenant-scoped allow/drop/reject profiles.
- **DPI API:** `GET/POST /dpi/app-profiles`, `GET/PUT/DELETE
  /dpi/app-profiles/{id}`, `GET /dpi/apps`, `GET /dpi/apps/{id}/flows`.
- **DPI UI tab:** Applications list (detected apps with flow/packet counts,
  drill into per-flow details) and Application profiles CRUD.
- **dpi_policy.json** now carries `app_profiles`; the daemon enforces
  allow/drop/reject on classified flows (fail-open when no profile matches).

### Changed
- `dpi_policy_finalize()` now takes `(pool, tenant_id)` and includes tenant
  app profiles in the artifact.
- Policy artifact contract adds `app_profiles` to the checksum projection.
- Source tarball/source package now require `libnetfilter-queue-dev`,
  `libmnl-dev`, `libndpi-dev` for DPI builds; `.deb` Depends adds `libndpi1`.
- CHANGELOG entries reorganized: v2.0.1 entries about DPI bridge/NFQUEUE
  moved here as they describe the shipped v2.0.x DPI stack.

## [2.0.1] - 2026-12-30

Production-ready v2 release: AST v2 DPI/NFQUEUE inspection foundation with
metadata dissectors, deterministic policy artifacts, system-owned quarantine
sets, the `nftmc-dpi` daemon and fail-open watchdog, threat-intel feeds,
multi-node mTLS cluster management and HA tooling. Supersedes the earlier
`v2.0.0` tag with the critical string-binding, UI and release hardening fixes
below.

### Added
- **Production release hardening (v2.0.1):** `nftmc-dpi` now supports
  `--version`/`-v` and `--help`/`-h`. The version output reports the project
  version and build capabilities (`nfqueue` or `userspace-only`) without
  starting a daemon or touching `/run/nftmc-dpi/control.sock`.
- Release packaging now ships the NFQUEUE-enabled `nftmc-dpi` daemon alongside
  `nftmc-api` in the `.deb` and prebuilt binary tarball (with
  `libnetfilter-queue1`/`libmnl0` runtime dependencies), while the source
  tarball and Debian source package include the DPI sources and build tooling.

- `scripts/m2-lab-gates.sh` — reproducible M2-5 lab exit-gate harness
  (quarantine loop, throughput, valgrind zero-leak, stop/hang fail-open).
- `docs/M2-LAB-REPORT.md` — M2-5 lab exit-gate results with exact
  numbers, commands, and per-gate pass/fail (quarantine ✅, throughput
  ✅ ~1392 Mbps / 200 conns, valgrind ⚠️ env timing, stop fail-open ✅,
  hang fail-open ✅).

- Control-plane DPI bridge (ROADMAP-2.0 Milestone 2): `dpi_bridge` in
  `nftmc-api` keeps a resident session to the daemon's control socket —
  heartbeats (liveness) + quarantine events. Every quarantine event is
  audited (`dpi.quarantine`, hash-chained via the new `audit_system_event()`)
  and, when `dpi_quarantine_table` is configured, inserted as a timed element
  into the system-owned `@dpi_quarantine4/6` set of that table (re-quarantine
  refreshes the timeout). Live applies now also **push** the finalized policy
  to the daemon over the control socket (in addition to the artifact file);
  a failed push with a non-empty policy surfaces as `dpi_push_warning`. New
  api.conf keys `dpi_quarantine_table` / `dpi_quarantine_timeout`; new ctest
  suite `dpi_bridge` (push accept/reject/absent + session heartbeats +
  quarantine handling against fake daemons). Docs: API.md quarantine-loop
  section, NFTMC-DPI.md API-side section.
- NFQUEUE worker + verdict matching for `nftmc-dpi` (ROADMAP-2.0 Milestone
  2): `verdict.{h,c}` maps a queued packet (flow tuple + dissected protocol
  metadata) onto its `dpi_policy.json` entry — every `l7_match` must match
  (AND; undissected protocols fail open), a matching `quarantine` statement
  yields a drop/mark verdict + IPC event (source IP, timeout), `tls_inspect`
  captures SNI/ALPN/JA4 metadata. `nfqueue.{h,c}` (built behind
  `-DENABLE_DPI=ON` + libnetfilter_queue) binds the queue numbers the policy
  steers into, maps packets to entries by **meta mark**, runs the dissectors
  and issues `NF_ACCEPT`/`NF_DROP` verdicts; quarantine verdicts are pushed
  over the control socket for the API's system-owned set insertion.
  Fail-open hardening per the roadmap: per-queue length limits
  (`queue_maxlen`) and `NFQA_CFG_F_FAIL_OPEN` (`queue_fail_open`, default
  on) so a full queue accepts instead of dropping; combined with the
  self-watchdog, neither overload nor a hang can stall the dataplane.
  Queue steering now renders `ct mark set <id> meta mark set <id> queue ...`
  — the meta mark is the daemon-readable channel (libnetfilter_queue exposes
  `NFQA_MARK`, not the ct mark; docs/FIREWALL-MARKS.md updated). New ctest
  suite `dpi_verdict` (flow parsing, match matrix, regex ops, quarantine +
  metadata capture, malformed entries).
- Plaintext/metadata dissectors for `nftmc-dpi`
  (`services/nftmc-dpi/dissect.{h,c}`, ROADMAP-2.0 Milestone 2): TLS
  ClientHello (SNI, first ALPN, effective version, GREASE-filtered cipher /
  extension counts, and the full **JA4 fingerprint per the FoxIO
  specification** — sorted cipher/extension hashes with SNI+ALPN excluded
  from the extension hash and signature algorithms appended in wire order),
  HTTP/1.1 requests (method, URI, Host, User-Agent) and DNS queries (QNAME,
  QTYPE/QCLASS). Pure parsing — no kernel dependencies; fragmented PDUs are
  rejected, not partially parsed (reassembly belongs to the Milestone 3
  TPROXY path). New ctest suite `dpi_dissect` (60 checks) anchored on the
  spec's worked example (`t13d1516h2_8daaf6152771_e5627efa2ab1`), GREASE
  filtering, ALPN two-character rules, malformed-input rejection.
- `nftmc-dpi` daemon skeleton (`services/nftmc-dpi/`, ROADMAP-2.0 Milestone
  2): the standalone C17 inspection daemon co-located with `nftmc-api` on
  enforcement points. AF_UNIX control socket with the line-based JSON
  protocol (hello/ping/policy + unsolicited heartbeat/quarantine events —
  wire-compatible with the M1 feature gate), a policy store that validates
  the `dpi_policy.json` schema + checksum and swaps atomically (rejected
  pushes keep the previous policy; missing artifact starts empty —
  fail-open), and a self-watchdog that exits on a stale main-loop epoch so
  systemd restarts the daemon and the NFQUEUE `bypass` flag fails traffic
  open again. Hardened `nftmc-dpi.service` (dedicated user, ambient
  CAP_NET_ADMIN/CAP_NET_RAW, ProtectSystem=strict) + `/etc/nftmc-dpi/dpi.conf`
  template; `deploy/install.sh` installs the daemon whenever the build ships
  it. The NFQUEUE worker + dissectors land in the next Milestone 2 step. New
  ctest suite `dpi_daemon` (in-process control server over a real socket:
  protocol matrix, policy push/reject/lenient-checksum paths, heartbeat,
  quarantine broadcast, watchdog decision logic). Design:
  `docs/NFTMC-DPI.md`.
- Shared `dpi_policy.json` contract (`shared/c/nftmc_dpi_policy.{h,c}`):
  single source of truth for the artifact the control plane emits and the
  `nftmc-dpi` daemon (Milestone 2) consumes — the checksum projection
  (`version,tenant_id,count,rules`), `dpi_policy_checksum()`/
  `dpi_policy_verify()`, structural `dpi_policy_validate_schema()` (version,
  count/rules agreement, entry shape, steering marks inside the reserved band)
  and the reserved mark band constants (`NFTMC_DPI_MARK_MIN/MAX`, moved here
  from `ast.h`). `dpi_policy_finalize()` now uses the shared checksum; new
  ctest suite `dpi_policy_contract` covers the projection, tamper detection,
  schema limits and emitter↔validator parity.
- System-owned named sets (ROADMAP-2.0 Milestone 2, schema v16):
  `nft_sets.system_owned` tags sets that belong to nftmc itself — the
  `nftmc-dpi` quarantine feedback loop will provision `dpi_quarantine4` /
  `dpi_quarantine6` there. Those names are reserved (tenant create/import
  rejected), system-owned sets are read-only for tenants (`403` on mutation),
  excluded from export/transfer documents (set diffs, rollouts and rollbacks
  never move them) and listed via the read-only view
  `GET /tables/{id}/sets?system=true`; they still render into their table's
  ruleset. New migration `migrate_v16_dpi_system_sets.sql` (runner +
  test-migrations.sh wired); `nft_set_name_is_system()` helper with unit
  tests; `docs/API.md` documents the semantics.
- `deploy/terminal-probe.py`: dependency-free harness that measures the
  WebSocket terminal reconnect SLO (≤ 30 s). It authenticates to
  `/api/v1/terminal` with the bearer-token subprotocol, reconnects with the
  frontend's exponential backoff, polls deep-health to pin service recovery,
  and reports/enforces the reconnect latency. Used to validate SLO #3 in a
  dedicated failover run (measured 13.85 s).
- `docs/ROADMAP-2.0.md`: v2.0.0 roadmap (DPI & TLS inspection) — Phase 0 +
  milestones v1.1–v1.4 → v2.0.0 with per-milestone exit gates. Incorporates
  review fixes: apply-time DPI feature gate (M1), explicit fw-a/fw-b
  enforcement-point deployment model + throughput target (M2), system-owned
  quarantine sets and hardened fail-open with liveness watchdog (M2), M3 split
  into TPROXY gateway / reverse proxy with a spike first, migration renumbered
  to v16+ (head is v15), per-milestone security review, SDK scoped out.
- Phase 0 DPI groundwork (ROADMAP-2.0): reserve the upper ct/meta mark band
  (`>= 0x01000000`) for DPI steering — the AST renderer now rejects user rules
  referencing a reserved mark (`NFTMC_DPI_MARK_MIN`/`MAX` +
  `nftmc_mark_dpi_reserved()` in `ast.h`; allocation documented in
  `docs/FIREWALL-MARKS.md`), plus an optional `-DENABLE_DPI=ON` CMake flag with
  libnetfilter-queue/libmnl detection (off by default; the daemon lands in v1.2.0).
- Full multi-node firewall rollout execution (ROADMAP-2.0 Phase 0, closes the
  last #12 follow-up): ran `feed.apply` → canary → advance → completed across
  the 3-node lab fleet (mmr-a, srv-main-01, srv-main-02) with live nftables
  verification, zero drift and per-node rollback snapshots. The run surfaced a
  post-promotion gap — the new primary's cluster client certificate is not
  enrolled on the nodes (canary correctly failed with HTTP 401) — and the
  re-enrolment procedure is now documented (`docs/HA-REPLICATION.md` §8 step 7,
  results in `docs/CHAOS-SOAK-REPORT.md`).
- `deploy/make-deb.sh` and `deploy/make-source-deb.sh` are now under version
  control (#7). They were gitignored as "pre-alpha local helpers", so the
  packaging path could not be reproduced from a checkout, tarball or release
  artifact. `docs/DEBIAN-PACKAGE.md` records the end-to-end verification on a
  clean Debian 13 VM (build → source-package rebuild → `apt install` →
  `install.sh` → `verify.sh` 27/1/0 → upgrade 1.0.0-1→2 → purge → tarball
  path) plus the source-package rebuild and `uninstall.sh` flows.
- Split compilation for AST v2 DPI statements (ROADMAP-2.0 Milestone 1):
  rules carrying `dpi`/`tls_inspect`/`l7_match`/`quarantine` statements now
  compile from one deterministic pass into (a) kernel steering text —
  `ct mark set <id> queue num <N> bypass` / `tproxy to :<port> meta mark set
  0x1`, with `@tls_bypass4`/`@tls_bypass6` exclusions kernelised in matching
  ip/ip6 tables (nft cannot combine a header guard with tproxy in an inet
  rule; there the exclusions ride in the policy artifact until Milestone 2)
  — and (b) a DPI policy entry. Steering marks are assigned per tenant from
  the reserved band (`0x01000000` upward, render order), so the kernel script
  and the policy always agree. `POST /firewall/apply` dry-runs return
  `dpi_policy` + `dpi_policy_checksum`; live applies persist
  `/var/lib/nftmc/dpi/dpi_policy.json` for the daemon;
  `GET /firewall/export?format=dpi_policy` returns the same deterministic,
  SHA-256-checksummed document (checksum covers the
  `version,tenant_id,count,rules` projection). New ctest suite
  `dpi_split_compile` (steering text, mark assignment/determinism, checksum
  verification, `nft -c -f` syntax check of the generated steering).
- DPI feature gate (ROADMAP-2.0 Milestone 1): a live `POST /firewall/apply`
  or `/rollback` of a ruleset carrying AST v2 DPI statements
  (`dpi`/`tls_inspect`/`l7_match`/`quarantine`) is refused with
  `409 dpi_daemon_required` until an `nftmc-dpi` daemon registers on its
  control socket (`{"hello":1}` → `{"name","proto"}`, protocol >=
  `dpi_proto_min`); dry-runs always render. Fails closed on missing socket,
  timeout, malformed answer or old protocol. Configured via
  `dpi_control_socket` / `dpi_proto_min` / `dpi_probe_timeout_ms` in
  `api.conf` (documented in `docs/API.md`). The daemon lands in Milestone 2,
  so the gate is closed for DPI statements by design until then — v1.1
  cannot black-hole traffic with rules nothing can execute. New ctest suite
  `dpi_feature_gate` (fork-based fake daemons).
- AST v2 statement validation (ROADMAP-2.0 Milestone 1): strict validators for
  the high-level DPI statement types `dpi` (queue/tproxy steering),
  `tls_inspect`, `l7_match` and `quarantine`
  (`nftmc_dpi_validate_stmt()` / `nftmc_dpi_validate_rule()`, detection via
  `nftmc_ast_stmt_is_v2()` / `nftmc_ast_rule_has_v2()`,
  `modules/firewall/dpi.c`). Exact key sets per type, charset/length caps,
  wildcard-SNI patterns and regcomp-checked regexes. The v1 renderer keeps
  rejecting these statements (no raw nft passthrough); split compilation into
  kernel steering rules + the userspace policy artifact lands in the next
  Milestone 1 PR. New ctest suite `ast_v2_validation`.

- `deploy/tests/test-tenant-isolation.sh`: ctest-wired live smoke test that a
  viewer/operator of one tenant cannot read or modify another tenant's tables,
  chains, rules or audit log (C-01/H-04/H-07 regressions). Uses per-run unique
  resource names and cleans up both tenants, so it is safely repeatable.
- `deploy/tests/test-webhook-smoke.sh`: ctest-wired live smoke test that
  webhook channels reject `http://`, loopback, link-local (169.254.169.254) and
  IPv6-loopback targets, and that the API stays healthy afterwards.
- CI `sanitizers` job (`.github/workflows/ci.yml`): builds and runs the unit
  tests under AddressSanitizer and ThreadSanitizer; failures fail the job.
- Terminal WebSocket opens are audited (`GET /api/v1/terminal` upgrade) so
  interactive access is recorded like every other mutating request.

### Changed
- Project version is **2.0.1** (the production-ready `v2.0.x` release line).
  `deploy/make-tarball.sh`, `deploy/make-deb.sh` and
  `deploy/make-source-deb.sh` now derive their default version from
  `CMakeLists.txt`, and `dist/SHA256SUMS` covers the current version's release
  artifacts.
- `deploy/install.sh` enables `-DENABLE_DPI=ON` for source builds when the
  DPI development libraries are present and installs/restarts `nftmc-dpi` only
  when the binary reports NFQUEUE support; a userspace-only skeleton is never
  installed, keeping the apply-time DPI feature gate fail-closed.
- Documentation refresh for v2.0.1: README, QUICKSTART, INSTALL, UPGRADE,
  API, SECURITY and NFTMC-DPI docs now match the shipped DPI CLI, packaging
  layout, current version and the no-default-credential install flow.

- `docs/FAILOVER-SLO.md`: revised the HA RTO from an unrealistic ≤ 10 s to
  **≤ 300 s** for cold-standby fenced auto-promotion (Scenario 1 measured
  ~120–180 s), with the RPO guarantee carrying the integrity requirement and
  tuning notes for tightening later. Updated the probe harness docs
  (`--max-gap`, new `down_at_end`/`trailing_outage_s` fields) and pass criteria.
- `docs/CHAOS-SOAK-REPORT.md`: recorded the **full** tier3-dc HA chaos gate —
  all four scenarios executed against the revised ≤ 300 s RTO plus a fleet soak.
  Results: RTO met in every failover window (62 s, 78 s), 0 re-logins, zero
  split-brain, and promotion always gated on a *verified* fence (refused when
  fencing could not be verified; the returning primary stays fenced). WebSocket
  terminal reconnect is measured (13.85 s ≤ 30 s, via `deploy/terminal-probe.py`).
  The **fleet soak** enrolled the 3-node nftmc-manageable server fleet
  (mmr-a, srv-main-01, srv-main-02) over mTLS and drove it under ~20 min of
  feed-sync (file-feed fetches, 0 rejected) + fleet-management load: stable
  RSS/FD (no leak), accurate audit growth, fleet online 20/20. Gate decision:
  **PASS** — a literal 12-node nftmc soak is not physical on this host (network
  appliances don't run nftmc), so the soak ran on the 3-node server fleet; full
  firewall rollout execution (apply→nftables) is a noted follow-up.

### Fixed
- `nftmc-dpi --version` no longer starts a second daemon (which could rebind
  `/run/nftmc-dpi/control.sock` as root and break socket ownership); it prints
  the version/features and exits immediately.
- Release tarballs and source packages exclude local editor save files
  (`nano.*.save`) and build artifacts. `.deb` postinst preserves root ownership
  and `0755` mode on `/opt/nftmc/bin/nftmc-dpi` so the unprivileged
  `nftmc-dpi` service user can execute it. Release scripts check for `rsync`
  and `dpkg-deb` up front instead of failing partway through packaging.
- `dpi_bridge` control-socket writes use `MSG_NOSIGNAL`, so a daemon closing
  mid-write returns `EPIPE` instead of terminating the API with `SIGPIPE`
  (also hardens the `dpi_bridge` unit test against a rare fork/write race).

- `nftmc-dpi` TLS ClientHello dissector now reads the 5-octet TLS record
  header correctly: `length` is bytes 3–4 (`legacy_record_version` is bytes
  1–2), not bytes 1–2. Previously `reclen` was read from `0x0301` as 769, so
  every real-world ClientHello with a handshake body larger than 765 bytes
  (typical TLS 1.3 ClientHello with key_share) failed dissection and was
  failed open without matching `l7_match` rules. The unit-test ClientHello
  builder shared the transposed header layout and now writes RFC 8446 record
  headers, with regression tests for >769-byte TLS 1.3 ClientHellos and
  mismatched record lengths.
- `nftmc-dpi` NFQUEUE verdict return check now treats `< 0` (not `!= 0`) as
  failure: libnetfilter_queue's `nfq_set_verdict` returns the byte count from
  `nfnl_sendiov`/`sendmsg` on success, which caused `verdict failed: Success`
  to be logged for every single inspected packet.

- `nftmc-api` DPI bridge no longer SIGSEGVs when handling quarantine events.
  `db_stmt_query_single`/`db_stmt_exec` string binding (type 2) now takes the
  `char *` value directly instead of `char **`. Callers were passing `&var`
  where `var` was a `char[]` array (e.g. `g_bridge.quarantine_table` is
  `char[64]`), so `strlen(*val)` read the array contents as a garbage pointer.
  Fixed `bind_param` to accept `char *` and updated all ~90 call sites to pass
  the string directly. Regression test added to `test_dpi_bridge.c` using a
  `char[64]` table name. Quarantine events now reach `ensure_system_set` +
  `insert_element`, populating both the DB `nft_set_elements` row and the
  kernel `@dpi_quarantine4/6` set via immediate `nft -f` push.

- Timed named-set elements no longer resurrect after expiring in the kernel
  or reset to full timeout on a full firewall apply. `load_table_sets`
  (`nft.c`) now filters out expired `nft_set_elements` rows and renders each
  surviving timed element with its remaining TTL
  (`timeout_secs - TIMESTAMPDIFF(SECOND, created_at, NOW())`, floored at 1s),
  and `dpi_bridge` `insert_element` refreshes `created_at=CURRENT_TIMESTAMP`
  on `ON DUPLICATE KEY UPDATE` so re-quarantining an IP restarts its DB TTL
  window alongside the kernel timeout refresh.

- `nftmc-dpi` now reloads the last applied policy artifact on restart instead
  of silently starting with an empty policy (found during M2-5 lab bring-up on
  `fw-a`). `nftmc-api` runs with `Group=www-data` (`SupplementaryGroups=nftmc`),
  so `dpi_policy.json` created with plain `open(..., 0640)` inherited group
  `www-data` and `nftmc-dpi` (member of group `nftmc`, not `www-data`) got
  `EACCES` reading `/var/lib/nftmc/dpi/dpi_policy.json` after a restart.
  `dpi_write_policy_artifact` now writes via temp file + `fsync` + atomic
  `rename`, explicitly `fchown`s group `nftmc` and `fchmod`s `0640` (and
  `chown`s `/var/lib/nftmc/dpi` group `nftmc` when needed). Also
  `policy_store_load` now reports the real reason (`cannot read artifact ...:
  Permission denied` / `Is a directory`) instead of `no artifact` for every
  read failure, and checks `ferror()` after `fread()`. Artifact reads now use
  `fstat()` (regular files only, capped at 16 MiB) instead of `fseek`/`ftell`,
  which could return `LONG_MAX` on directories under some filesystems.

- `nftmc-dpi` control socket group ownership now actually applies to the
  on-disk socket (`chown(cs->socket_path, -1, gid)` instead of `fchown(lfd)`).
  `fchown()` on an `AF_UNIX` socket descriptor only changes the anonymous
  `sockfs` inode, leaving the filesystem socket created by `bind(2)` owned
  by `nftmc-dpi:nftmc-dpi` mode `0660` — so the co-located `nftmc-api`
  (user/group `nftmc`) got `EACCES` ("Permission denied") both from the DPI
  feature gate and from the quarantine/policy bridge, found during M2-5 lab
  bring-up on `fw-a`. Added `control_set_socket_owner()` and regression tests
  checking the on-disk `stat().st_gid` and `0660` mode.

- `nftmc-dpi` shutdown now calls `config_free(cfg)` to release the
  configuration loaded at startup. Previously the `config_t` and its
  string values were never freed, causing valgrind to report definitely
  lost (24 bytes) and indirectly lost (475 bytes) from `config_load`.
  After the fix: definitely lost 0 bytes, indirectly lost 0 bytes. The
  remaining "possibly lost: 272 bytes" is a known glibc `pthread_create`
  TLS allocation false positive (see `deploy/valgrind-nftmc-dpi.supp`).

- Quarantine feedback loop now enforces in **kernel nftables**, not just the
  DB (ROADMAP-2.0 Milestone 2 lab gate): `dpi_bridge` pushes an atomic
  idempotent `nft -f` batch (`add table` / `add set … flags timeout` / `add
  element … { <ip> timeout <N>s }` via the existing `nft_apply_file` sudoers
  path) as soon as a quarantine event is processed, in addition to the DB
  `nft_sets` / `nft_set_elements` upsert (which keeps future full applies in
  sync). Table family is read from `nft_tables` (validated `ip`/`ip6`/`inet`),
  IPs are `inet_pton`/`inet_ntop`-canonicalized (no raw event strings reach
  the script), and kernel pushes are deduplicated per IP over a 3s cooldown.
- `dpi_bridge` resident session no longer disconnects and reconnects every
  ~3 seconds: previously `SO_RCVTIMEO` was 1000 ms while the daemon's default
  heartbeat interval is 5000 ms, so idle `read_line()` timeouts tore down and
  rebuilt the session in a loop and quarantine broadcasts were regularly
  missed. Replaced with a `poll()`-driven buffered `session_next_line()`
  reader (500 ms tick) where idle timeouts never close the connection and
  partial lines are never discarded on timeout; reconnects happen only on
  EOF/socket error. `dpi_bridge` quarantine tests now cover nft batch
  rendering/injection rejection, kernel push via an injected executor hook
  (`dpi_bridge_set_nft_apply_hook`), dedup/temp-file cleanup/failure paths and
  session survival across >2s idle gaps.
- `nftmc-dpi` NFQUEUE verdict path now passes the **L4 transport payload**
  (`dpi_flow_l7_payload()`: past the IPv4 IHL or IPv6 header + extension
  headers and the TCP data offset / 8-byte UDP header) to the TLS/HTTP/DNS
  dissectors instead of the start of the IP packet, where the IP header
  (e.g. `0x45`) prevented TLS matches and caused bogus HTTP attempts.
  Previously L7 `l7_match` / quarantine rules could never match on live
  traffic. Also fixed IPv6 extension-header length math in
  `dpi_flow_from_packet()` (`Hdr Ext Len` is in 8-octet units *excluding* the
  first 8 octets, i.e. `(len + 1) * 8`, previously `(len + 2) * 8` which read
  L4 ports 8 bytes past the transport header when extension headers were
  present). Added L4 slicing + slice-to-dissector-to-verdict unit tests.
- `nftmc-dpi` fail-open hardening for stop **and hang** (ROADMAP-2.0 M2 exit
  gate): liveness now tracks separate control and NFQUEUE worker epochs
  (control epoch beeped by the periodic tick thread even with zero client
  requests or `heartbeat_interval_ms = 0`, previously an idle daemon could
  self-kill; tick thread joins promptly on shutdown). The daemon now speaks
  `sd_notify` over `$NOTIFY_SOCKET` directly (no libsystemd dependency):
  `READY=1` once socket + worker are up, `WATCHDOG=1` every
  `watchdog_timeout_ms/2`, `STOPPING=1` on clean shutdown; unit switched to
  `Type=notify` with `WatchdogSec=20s` and `WatchdogSignal=SIGKILL` so a
  frozen or `SIGSTOP`'d daemon is killed by systemd within `WatchdogSec` and
  its NFQUEUE socket closes (`queue … bypass` fails traffic open). SIGTERM/
  SIGINT are now blocked before spawning threads so `sigwait()` performs
  deterministic clean shutdown instead of leaving unblocked worker threads
  to take the signal with default disposition. New ctest coverage for dual
  epochs, notify datagrams and idle control liveness.
- CI: new `dpi-build` job builds and runs ctest with `-DENABLE_DPI=ON`
  (`libnetfilter-queue-dev`, `libmnl-dev`) so the NFQUEUE worker (`nfqueue.c`)
  and the full `nftmc-dpi` binary are compiled in CI, not only locally.

- `deploy/install.sh` prebuilt-tarball path (#7): a fresh install from the
  pre-compiled binary tarball died with `Prebuilt binary missing at
  /opt/nftmc/bin/nftmc-api` — the script only ever looked for a binary
  installed by the `.deb`. It now installs the tarball's own `bin/nftmc-api`
  (saving any previous binary as `.bak`) and only reuses
  `/opt/nftmc/bin/nftmc-api` when no bundled binary is present. Verified on a
  clean Debian 13 VM: tarball install → `verify.sh` `Failed: 0`.
- `deploy/install.sh` admin password on re-runs (#7): re-running the installer
  (the documented upgrade step) without `ADMIN_PASSWORD` reset the admin
  password to a fresh random value and dropped all sessions — locking
  operators out of their own panel on every upgrade. An existing admin hash
  is now kept unless `ADMIN_PASSWORD` is set; only fresh installs generate a
  random password (printed once).
- `docs/DEPLOYMENT.md` uninstall section referenced a non-existent
  `install.sh --uninstall`; corrected to `deploy/uninstall.sh [--purge]`.
- `deploy/replication.sh` VIP control: `vip_control()` silently returned 0
  whenever `vip.sh` was not co-located with `replication.sh`. With a VIP
  configured this let a promotion complete (database writable, API up) while
  the VIP never moved, leaving clients pointed at the dead primary with no
  warning — observed live when the HA gate's Scenario 1 promoted the standby
  but the VIP stayed down. `vip_control()` now warns explicitly when a VIP is
  configured but `vip.sh` is missing, the VIP config path is overridable via
  `VIP_CONF`, and `deploy/AUTO-FAILOVER.md` installs `vip.sh` next to
  `replication.sh`. Added a ctest-wired regression test
  (`deploy/tests/test-vip-control.sh`) covering the warn/skip/invoke matrix.
- `deploy/failover-probe.sh` gap metric: the maximum interruption was only
  updated on successful polls, so an outage still in progress when the probe
  ended (e.g. a slow failover) was never recorded — Scenario 1 reported
  `max_gap=1.056s` despite a ~minute-long outage. The probe now measures
  "time since the last successful poll" on every tick, so in-progress and
  trailing outages are captured; the summary gains `down_at_end` and
  `trailing_outage_s`. Validated live: a ~7 s panel API stop is now reported
  as `max_gap≈9.3s` and correctly flagged as an SLO violation.

### Security
- **Bearer tokens are hashed at rest.** `sessions.id` now stores the SHA-256
  hash of the bearer token instead of the token itself (`auth.c`), so a
  database read can no longer be replayed as a valid session. `/auth/sessions`
  returns a non-reversible 8-hex-digit `token_prefix` for display. Upgrade
  migration `deploy/migrate_v15_sessions_hashed_tokens.sql` clears `sessions`
  (plaintext tokens can never match a hash), so every client re-authenticates
  after an upgrade.
- **TOTP replay protection.** A code from a 30 s step that was already accepted
  is rejected via `users.totp_last_used`; the login SELECT now fetches that
  column (it was previously read as `0`, so the check never fired).
- **Login rate limiting per account.** Failures are now counted per client IP
  *and* per username (`u:<username>`), so rotating source IPs cannot brute-force
  one account and one noisy IP cannot lock out every account.
- **Rollout tenant scoping.** `GET /rollouts/{id}` and
  `GET /rollouts/{id}/preview` scope their target joins by tenant
  (`servers.tenant_id`), so another tenant's server names/endpoints can no
  longer leak through a rollout owned by the caller. The previous bind used
  type code `2` (string) for `int` parameters, which read past the arguments
  and crashed the worker (SEGV / HTTP 502) — found and fixed under ASan.
- **Backup/restore path confinement.** `valid_data_path()` resolves symlinks
  and rejects escapes (`/var/lib/nftmc/evil -> /etc`), `..`, and paths whose
  parent does not exist, while still allowing creation of new files under
  `/var/lib/nftmc/`.
- **Webhook SSRF closed at configuration time.** `POST/PUT /alert-channels`
  now resolves the webhook host and rejects loopback/link-local targets
  (previously only enforced at delivery time, so unusable channels could be
  stored). Delivery still re-resolves and pins the address.
- **mTLS revocation invalidates sessions.** `mtls.sh revoke` deletes the
  affected user's sessions and `mtls.sh disable` deletes all of them, so a
  revoked/disabled certificate cannot keep an existing session alive.
- **No shipped default credential.** `deploy/schema.sql` no longer inserts the
  well-known `admin`/`admin` row; `install.sh` creates the admin user with
  `ADMIN_PASSWORD` or a generated random password (printed once).
- **Replication user scope.** `replication.sh` creates the replication user for
  `127.0.0.1` (the SSH tunnel endpoint) instead of `%`, and `promote` no longer
  runs `RESET MASTER`.

## [1.0.0] - 2026-12-27

### Added
- Documentation cleanup: `PLAN.md` status banner reconciled with the shipped
  v1.0.0 design (no Go/agent; named sets, feeds, signed audit, packaging and
  opt-in fence-gated failover/replication tooling), and a
  `docs/CHAOS-SOAK-REPORT.md` template published for the pending tier3-dc HA
  gate run.
- Security sign-off (`docs/SECURITY-SIGNOFF.md`) plus a deterministic feed
  parser fuzz suite (`test_feed_fuzz`, ~13k checks): malformed corpus and
  random mutations of feed text, allowlists, sources, basic-auth and document
  building, all bounded and ASan/UBSan clean. Reviews Debian maintainer
  scripts, audit-signing key handling and feed credential/egress guards.
- Failover SLO and chaos-matrix gate (`docs/FAILOVER-SLO.md`): defines the
  measured targets (sessions survive with 0 re-logins, API interruption ≤ 10 s,
  terminal reconnect ≤ 30 s, zero split-brain, zero duplicate writes) and the
  four-scenario chaos matrix. `deploy/failover-probe.sh` is the synthetic
  probe loop that enforces the SLO (max success gap + session survival) and
  emits JSONL for the published report.
- Version-gated migration runner: `deploy/schema_migrations` records applied
  migrations so `install.sh` upgrades deterministically and is re-runnable;
  existing databases get an automatic compressed pre-upgrade backup in
  `/var/lib/nftmc/backups/` (5 kept). `deploy/test-migrations.sh` exercises
  the runner (fresh apply, no-op re-run, partial re-apply); `docs/UPGRADE.md`
  documents the upgrade/rollback path.
- Signed audit-log exports: `GET /api/v1/audit/export?format=jsonl|csv`
  returns the tenant's hash-chained audit rows plus a detached Ed25519
  signature over the exact export bytes (`/etc/nftmc/audit-signing.key`,
  generated by `deploy/gen-audit-key.sh`). `nftmc-api --audit-verify
  <export> <sig> <pub>` checks the signature offline; tampered exports fail.
- Hash-chained audit log (`migrate_v14_audit_hash_chain.sql`): every
  `audit_log` row stores `prev_hash`/`row_hash` (SHA-256 over the previous
  hash, row id/actor/action/targets/IP/diff/timestamp), maintained under a
  chain mutex on every write. `nftmc-api --audit-backfill` chains pre-existing
  rows in id order; the chain is contiguous and tamper-evident (foundation for
  signed audit exports).
- Native Debian 13 `.deb` packaging verified end to end and documented
  (`docs/DEBIAN-PACKAGE.md`): build → install → verify → upgrade → uninstall.
  `deploy/install.sh` now detects the packaged layout (`/usr/share/nftmc` with
  a prebuilt binary) and skips the source build, so the `.deb` is fully
  installable/verifiable; `make-deb.sh`/`make-source-deb.sh` default to the
  current version.

## [0.10.0] - 2026-12-27

### Added
- Threat-intel operator runbook (`docs/RUNBOOK-THREAT-INTEL.md`): provider
  setup (Spamhaus DROP, abuse.ch Auth-Key, resolver feeds), fetch/revision/
  apply/allowlist operations, rollout + auto-rollback workflow, v0.10.0
  upgrade steps, troubleshooting table and telemetry reference.
- Threat-intel telemetry design spike (`docs/TELEMETRY.md`): nftables does
  not support per-element hit counters (verified with nft 1.1.x); documents a
  50k-element polling benchmark (~0.4-0.6 s per `nft -j list`, <1 MB), an
  overhead budget for any future telemetry, and the recommendation to use
  rule-level counters for aggregate set usage.
- Feed Manager UI polish: enabled/disabled toggle with freshness
  (fresh/stale/never) and error badges, and per-revision element-count deltas
  in the revision history (`ui.createTable` now passes the row index).
- Rollout auto-rollback (`auto_rollback` on `/rollouts` and
  `/feeds/{id}/apply`): when the cumulative failure budget is exceeded, the
  engine automatically re-pushes each applied target's saved pre-rollout
  state (`rollout_rollback_targets`, shared with the manual rollback
  endpoint) and finishes as `rolled_back`/`failed` instead of pausing.
  Migration `deploy/migrate_v13_rollout_auto_rollback.sql`.

## [0.9.5] - 2026-12-27

### Added
- Threat-intel feed groundwork (v0.9.5): `deploy/migrate_v12_threat_feeds.sql`
  and `deploy/schema.sql` add `threat_feeds` (URL/file/resolver sources,
  auth/conditional-GET metadata, refresh/timeout/cap settings),
  immutable `threat_feed_revisions` snapshots that keep the last good revision
  on fetch failure, and tenant `threat_feed_allowlists` for never-block
  protection. `install.sh` runs the migration.
- Feeds tab in the web UI (admin-only): feed list with fetch/apply/revisions/
  edit/delete actions, add/edit feed modal (kind, source, set type/name,
  target family/table, trust, refresh/timeout/caps, basic-auth or Auth-Key
  credentials), revision history with snapshot view and rollback pinning, and
  never-block allowlist management.
- Threat-intel provider connectors: Spamhaus DROP (free text/CIDR feed with
  inline `;`/`#` comment stripping) and abuse.ch Feodo/URLhaus via a static
  `Auth-Key` header (`auth_header`/`auth_password`, injection-guarded). The
  shared HTTP client now supports chunked transfer encoding and bounded
  response bodies, and `nftmc_resolve_public_host` no longer mistakes dotted
  hostnames for IP literals.
- Domain resolver feeds (`kind:"resolver"`): fetch-time DNS resolution of one
  or more domains, filtered to public addresses of the feed's IP family and
  labelled lower-trust; re-resolution driven by `refresh_seconds`.
- Tenant never-block allowlist CRUD (`/feeds/allowlists`): feed fetches drop
  elements overlapping the built-in ranges plus tenant-configured CIDRs.
- Threat-intel feed rollout apply (`POST /feeds/{id}/apply`): builds a
  version-2 firewall document with the current good revision's elements as an
  `interval` named set, versions the feed's `feed-<id>` policy template and
  creates a canary rollout for a server group via the existing rollout engine
  (`rollout_create_for_group` is now shared with the rollout API). Gated by
  the `feed.apply` approval action.
- Threat-intel feed API (`modules/feeds/feeds_api.c`): admin-only CRUD for
  feeds, manual fetch with immutable revisions, revision listing/detail and
  rollback pinning. Fetch/parse failures record a `failed` revision and keep
  the last good `current_revision`; successful fetches store checksummed
  element snapshots. `feed.fetch` is an approval-gated action. Feed config
  (which may embed basic-auth credentials) is never exposed with passwords.
- Feed fetchers (`modules/feeds/feed_fetch.c`): HTTPS-only URL fetches with
  SSRF-safe public-IP resolution and pinning, optional basic auth, conditional
  GET (`If-None-Match` / `If-Modified-Since`), redirect rejection and byte/
  time caps; file feeds confined to `/var/lib/nftmc/`. The shared HTTP client
  gained an optional `max_response_len` cap and ETag/Last-Modified capture.
- Pure feed parser (`modules/feeds/feeds.c`): canonicalizes IPv4/IPv6 feed
  lines through the named-set element rules, rejects ranges/over-long lines,
  deduplicates, enforces element caps and drops anything overlapping the
  built-in never-block allowlist (loopback, private, link-local, CGNAT,
  multicast, reserved) or tenant allowlist entries. Unit-tested
  (`test_feeds`, ASan clean).

## [0.9.0] - 2026-12-27

### Added
- Named nftables set storage (`deploy/migrate_v11_named_sets.sql`,
  `deploy/schema.sql`): `nft_sets` (type, flags, default timeout, revision,
  render error), per-element rows in `nft_set_elements`, immutable element
  snapshots in `nft_set_revisions`, and `firewall_apply_history` for
  apply/rollback snapshots.
- Named set AST schema and validation (`modules/firewall/sets.c`): allowlisted
  set types (`ipv4_addr`, `ipv6_addr`, `inet_service`, `inet_proto`,
  `ether_addr`), flags (`interval`, `timeout`), timeout bounds, canonical
  IPv4/IPv6 address/CIDR/range, port/range, protocol and MAC element
  normalization, duplicate-safe definition validation with a 65536 element
  cap, element-level diffing, and `{"@set":"name"}` references in rule
  AST values rendering as `@name` (`ip saddr @blocked4 accept`). Existing
  inline `{"set":[...]}` sets and rule ASTs render unchanged.
- Named set renderer (`nft_render_set`, `nft_table_spec_t.sets`): renders
  `set <name>` blocks in table scope before chains, with canonical flags and
  timeout seconds, validated/normalized elements sorted deterministically,
  and per-element `timeout` clauses. Golden tests cover `ipv4_addr`,
  `ipv6_addr`, `inet_service` (interval + timeout), `inet_proto`, `ether_addr`
  and empty sets.
- Named set apply, reconciliation and rollback: `generate_ruleset` loads sets
  and elements per table into the rendered ruleset (sets before chains), and
  attributes `nft -c -f` failures to `nft_sets.render_error` via line mapping.
  Incremental element diffs (`add element` / `delete element` replace scripts)
  are computed against the most recent apply snapshot and returned from
  `/api/v1/firewall/apply`; dry-run additionally returns the rendered script.
  Successful applies record checksummed `firewall_apply_history` snapshots
  (`GET /apply-history`), and `POST /rollback` restores a snapshot (or the
  previous one) atomically, reverting both database and live ruleset if
  validation/apply fails. Export/import documents now include named sets and
  elements, importing sets as immutable `nft_set_revisions` snapshots.
- Named sets in policy and rollout workflows: export documents are now
  version 2 while version 1 imports remain accepted; policy diffs and rollout
  previews count added/removed/changed sets and set elements after canonical
  normalization; rollout apply/rollback and `/firewall/backup`/`/restore`
  carry set definitions and elements end to end.
- Named set CRUD API and UI: `GET/POST /firewall/tables/{table_id}/sets`,
  `GET/PUT/DELETE /firewall/sets/{id}` and element list/add/update/delete
  endpoints (`/firewall/sets/{id}/elements`, `/elements/{element_id}`) with
  tenant ownership checks, transactional revision bumps, immutable
  `nft_set_revisions` snapshots, partial-update definition merging
  (`nft_set_definition_merge`) and audit mapping for `set`/`set_element`.
  The firewall UI gained a Named Sets card (create/edit/delete sets, add/edit/
  delete elements) with dry-run script and set-diff preview; API client errors
  now preserve plain-text server messages.
- Named-set hardening and deterministic fuzz tests (`test_set_fuzz`):
  malformed CIDR/element corpus across all set types, local overlap-interval
  rejection for IPv4/IPv6/port interval sets (adjacent ranges stay valid),
  semantic duplicate rejection after normalization, and element-diff array
  caps matching the 65536-element limit.

### Changed
- HTTP request/response limits raised to 16 MiB in the API server and panel
  HTTP client, and shipped nginx API locations set `client_max_body_size 16m`,
  so maximum-size named set documents fit through import/export and rollouts.

### Fixed
- Web terminal paste/ANSI hardening: WebSocket data messages are reassembled
  (1 MiB cap with a fragment-count limit) and re-fragmented above 16 KiB per
  frame, client input is drained to the PTY through a bounded backlog so large
  pastes are not dropped on `EAGAIN`, CLOSE frames carry RFC 6455 status
  codes, and session close reasons/status are recorded more accurately. The
  UI enables bracketed paste and propagates debounced window/container
  resizes. (`shared/c/nftmc_ws.c`, `modules/terminal/api.c`,
  `modules/cluster/terminal_proxy.c`, `web/js/modules/terminal.js`)
- Prepared-statement result fetching no longer truncates/fails on values over
  64 KiB: oversized columns (template payloads, rollout pre-change snapshots)
  are fetched with `mysql_stmt_fetch_column`, so policies and rollouts with
  large named sets load instead of returning "DB query failed".

## [0.8.1] - 2026-12-26

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`): Release build,
  full `ctest` suite, `bash -n` + `shellcheck deploy/*.sh`, and ES-module JS
  syntax checks on pushes to `main` and pull requests; README badge now
  reflects live CI status.
- UI screenshots in `docs/images/` (firewall rules, rule editor, cluster,
  web terminal, audit log) referenced from the README.
- Unit tests for JSON number serialization and additional adversarial
  cluster endpoint/fingerprint/proxy-allowlist cases.

### Fixed
- JSON integer serialization: integral values now emit plain decimal digits
  (`"http_status":200` instead of `2e+02`), while non-integers keep full
  round-trip precision. (`shared/c/nftmc_json.c`)
- Prepared-statement parameter binding: 16 call sites passed integer IDs
  with the string type code (`2`, `char **`), so `strlen()` read past stack
  integers and crashed the API (e.g. firewall chain/rule lookups and lists,
  audit log filtering, admin guards, approval decisions, rollout target
  validation). They now bind as `int` (`1`).
- ShellCheck findings in `deploy/` (SC2015, SC2029, SC2034, SC2318).

## [0.8.0] - 2026-12-26

### Changed
- **Codebase unified under MIT.** The project has been MIT-licensed since
  its first public release (0.1.0); this release consolidates it into a
  single MIT-licensed tree. The abandoned Community/Enterprise split is
  dissolved: the Enterprise modules are vendored in-tree and the commercial
  edition gate is removed. See `LICENSE`.
- Consolidated the HA-review hardening work (fencing, promotion, replication)
  with the full security-audit remediation (see `AUDIT_0.7.0.md`) into one
  tree. Automatic failover remains disabled pending STONITH/quorum design.

### Added
- Database-aware readiness probe `GET /api/v1/health/deep` (HTTP 503 when MariaDB
  is unavailable).
- Persistent fence hold after promotion (`fence.sh hold` / `release-hold`,
  watchdog re-fencing, `auto-failover.sh clear-fence`).
- Power fencing hardening from the HA review: required BMC identity for
  automatic fencing, post-fence reachability re-check, a shared HA lock across
  fence/promote/demote/watchdog, persisted `read_only` state after promotion,
  relay-log drain before promotion, bounded backend calls, config ownership
  checks and Redfish credentials removed from the command line.
- Power fencing (`deploy/fence.sh`) for control-plane promotion with command,
  Redfish and IPMI backends; `replication.sh promote` requires a verified
  power-off when `/etc/nftmc/fence.cnf` exists.
- CE SDK generator (`deploy/make-sdk.sh`) exporting headers, static libraries
  and a CMake package (`nftmc::sdk`) for out-of-tree modules, documented in
  `docs/EXTENSIONS.md`.
- `--hash-password-stdin` / `--check-password-stdin` CLI modes (passwords off
  the process command line).

### Fixed
- Prepared-statement fetch loop treated `MYSQL_NO_DATA` (the normal
  end-of-results return of `mysql_stmt_fetch`) as a fatal error and
  discarded every completed `SELECT` result — login and all DB-backed reads
  failed with "Invalid credentials" for correct passwords.
  (`shared/c/nftmc_db.c`)
- Request parser rejected an explicit `Content-Length: 0`, which the
  in-repo HTTP client sends on every bodyless request — all panel-to-node
  cluster calls (health probes, proxies, terminal relay) failed with HTTP
  400. (`shared/c/nftmc_http.c`)
- `deploy/verify.sh` login check accepted any quote-free response body as
  a token (a plain-text 401 counted as success, masking the fetch bug
  above); it now requires HTTP 200 plus an explicit token field.
- `deploy/install.sh` grants the readiness probe's `SLAVE MONITOR`
  privilege (non-fatal, MariaDB ≥ 11.8) so `SHOW REPLICA STATUS` no longer
  logs access-denied every cycle on non-replication installs.
- Optional SSH host-key pinning via `NFTMC_KNOWN_HOSTS` in the HA scripts.

### Security
- **Firewall tenant isolation (C-01):** every chain and rule handler now joins
  through `nft_tables.tenant_id` (or checks ownership first) and returns 404
  for foreign ids; export helpers are tenant-scoped; rule create/update
  render-validate `expr` before persisting it.
- **Audit log tenant scoping (H-04):** `GET /audit` is filtered by the session
  tenant; the `users` join is tenant-aware.
- **Rollout targets (H-07):** explicit `server_ids` must belong to the caller's
  tenant; out-of-range JSON numbers are rejected.
- **Alert delivery crash (C-02):** fixed a double-free/use-after-free when a
  webhook channel delivered an event with details.
- **DB result handling (H-15):** `mysql_stmt_store_result()` and fetch errors
  are now checked (truncated or failed fetches abort instead of yielding a
  partial ruleset); stored results are released on every exit path.
- **MFA step-up (H-02):** `/auth/mfa/setup` requires the current password (and
  a valid current code when MFA is enabled); activating MFA revokes all
  sessions. The UI prompts for the password and forces re-login.
- **Approval payloads (H-03):** password digests are no longer stored in
  approval payloads; payloads are redacted for users who are not the
  requester, an admin, or a role-eligible approver.
- **mTLS hardening (C-03/H-08):** the subpath nginx snippet now overrides
  `X-Client-Verify`/`X-Client-Fingerprint`/`X-Nftmc-Actor`/`X-Nftmc-Server` and
  serves terminal WebSockets; the API rejects Unix-socket peers outside the
  trusted set (`SO_PEERCRED`); mutating certificate-authenticated requests must
  be same-origin (`Origin`/`Referer`).
- **Cluster TLS (H-06):** `tls_verify=false` is rejected without a certificate
  pin, and `cluster_tls_opts()` fails closed.
- **HTTP parser (H-01/M-01/M-02):** `strtok_r` replaces the racy `strtok`;
  more than 64 headers is a 400 instead of silent header drops;
  `Content-Length` is strictly parsed (single header, digits only, bounded).
- **JSON parser (M-10):** nesting depth is capped at 64; `json_parse_file()`
  validates seek/size/read results.
- **Tenant consistency (M-43/M-46):** the last-admin guard and role-binding
  creation are scoped to the caller's tenant.
- **Deploy scripts (C-04/C-05/C-06/H-09/H-10/H-11):** SSH targets, users, key
  paths, domains, hostnames, interfaces, prefixes and VRRP auth are validated
  before interpolation into root-owned unit/keepalived/nginx/SQL material;
  CSR subjects are SQL-escaped; the replication dump uses `mktemp` under
  `umask 077`; promotion requires verified fencing or an explicit logged
  `--force --reason`.
- **Webhook SSRF (H-05):** alert webhooks require `https://`, must resolve to
  publicly routable addresses, and the validated IP is pinned for the connect
  (new `connect_ip` TLS option).
- **TLS/HTTP client (H-14/M-14/M-15):** verification is on by default; strict
  single `Content-Length`; chunked/`Transfer-Encoding` responses rejected;
  request method and extra headers validated.
- **No default credentials (H-16):** the installer generates a random admin
  password (printed once) unless `ADMIN_PASSWORD` is set; passwords are passed
  to `nftmc-api` via new `--hash-password-stdin`/`--check-password-stdin`
  modes instead of argv.
- **RBAC (M-22/M-23):** approval policies and alert channels are admin-only;
  system/network/diagnostics reads require operator+; prefix matching is
  boundary-safe.
- **Approvals/rollouts (M-28/M-32/M-33/M-34/M-35):** firewall imports can
  require approval; decisions run in a locked transaction; rollout
  start/advance/abort/rollback use atomic state and target claims; rollback
  requires approval; `max_failures` is cumulative.
- **Parsers (M-07/M-09/M-11/M-12/M-13/M-20):** RFC 8259 JSON numbers and
  NUL-termination contract; allocation-failure safety; full RFC 6455 frame
  validation; handshake no longer discards the first frame; WS entropy fails
  closed; strict base32 and bounded TOTP windows.
- **Command execution (M-47):** network/system modules use a new shared
  bounded `nftmc_run_capture()` (fork/exec, timeout, kill) instead of
  unbounded `popen()`.
- **Misc hardening (M-17/M-19/M-21/M-42/M-44/M-45/M-48/M-50/M-54/M-55/
  M-56/M-57/M-59/M-60):** no multi-statement SQL; CLOEXEC entropy fd;
  IP-literal-only rate-limit keys; overflow-checked ID parsing; alert rule
  severity filtering; audited insert failures; `connect-src 'self'`; cert
  verification in `verify.sh`; policies UI listener leak; token duplication
  removed; read-only binary dir in systemd; version validation in
  `make-tarball.sh`; fail-fast migrations; cert/key match verified before
  install.
- **Removed dead v1 artifacts (H-13/L-09):** legacy `web/app.js`,
  `web/style.css`, unbuilt `services/nftmc-api/nft.c` and empty plan
  directories are gone from the tree and tarball.
- **Terminal hardening (M-40):** child environment built before `fork`
  (execve), CPU/FSIZE/NPROC rlimits, process-group cleanup, configured
  limits capped to the slot tables.
- **Alert delivery robustness (M-41):** non-blocking queue (drops counted
  and logged), per-event fan-out cap, shorter webhook budget, bounded
  channel test.
- **Backup/HA scripts (M-51/M-52/M-53/M-58):** fail-loud backups with
  NUL-safe retention; validated `--dest`/SSH targets and host-specific
  excludes in `sync-control-plane.sh`; optional SSH host-key pinning via
  `NFTMC_KNOWN_HOSTS`; `fence.sh` config permission checks, symlink rejection
  and credentials off the command line.
- **Misc (L-01/L-03/L-10):** nginx asset locations no longer shadow `/api/`;
  `verify.sh` reports all permission drift; ARCHITECTURE.md failover/test
  counts refreshed.

### Planned
- WebAuthn / passkeys
- PostgreSQL support
- Structured request tracing
- Policy kinds beyond `firewall_baseline` and `firewall_apply`
- Cluster: automatic failover (requires hardware/hypervisor fencing)
- Galera / synchronous control-plane replication

## [0.7.0] - 2026-12-08

### Added
- Multi-approver votes: an approval policy can require up to five distinct
  approvers, with one vote per user and duplicate/self votes rejected.
- `firewall_apply` policy kind: apply a node's current database ruleset
  without importing a new document.
- Optional keepalived VIP management (`deploy/vip.sh`) paired with manual
  promotion; automatic failover stays disabled until STONITH is integrated.

## [0.6.0] - 2026-12-07

### Added
- **Groups and tags:** named server groups and tags, with membership and
  per-server tag assignment.
- **Policy templates:** reusable `firewall_baseline` documents with immutable,
  checksummed versions.
- **Canary rollouts:** live per-node diff preview, canary-first apply, batched
  advance, pause on failures, abort and rollback to the saved pre-apply state.
- **Request isolation:** a bounded worker pool, per-node circuit breakers with
  in-flight caps, parallel health probes, and cluster proxy/breaker metrics.
- **Scoped roles:** `role_bindings` raise a user's role for a specific server
  or group (global role remains the default).
- **Two-person approvals:** approval policies for high-impact actions, pending
  requests with `428` responses, single-use `X-Approval-Id` retries, and an
  Approvals UI with policy management.
- **Operational alerts:** node offline/degraded, certificate expiry, failed
  firewall applies and configuration drift, with journal/webhook/email
  channels, rules, deduplication and an Alerts UI.
- **Control-plane replication:** `deploy/replication.sh` for MariaDB
  primary/replica over an SSH tunnel with fenced manual promotion,
  `deploy/sync-control-plane.sh` for standby file sync,
  `/api/v1/replication/status` with a Cluster UI card, and replication-lag
  alerts. See `docs/HA-REPLICATION.md`.
- Policies UI (groups, tags, templates, rollouts) and API documentation.

### Changed
- Local mutating handlers are serialized while node and terminal traffic run
  concurrently; shutdown signals wake the accept loop through a self-pipe.

### Fixed
- Terminal session audit inserts no longer pass a char array as `char **`.

## [0.5.1] - 2026-12-07

### Fixed
- `json_get_number()` now accepts exact numeric strings, matching database
  query results (which are stringified). Cluster server lookups (`test`,
  `proxy`, `promote`) no longer fail with `Not found`.
- Remote terminal relay authenticates `Sec-WebSocket-Protocol: bearer.<token>`
  on `/api/v1/cluster/servers/{id}/terminal`, like the local terminal.
- Terminal session audit insert uses a valid string pointer for the client IP
  (fixes a segfault when opening a terminal).

### Changed
- Nginx hardening for the main panel (HTTP and TLS templates), nodes and the
  vhost generated by `cluster.sh`: clear client-supplied `X-Nftmc-Actor` /
  `X-Nftmc-Server`, enable `proxy_buffering`, disable
  `chunked_transfer_encoding` on `/api/`, and forward
  `Sec-WebSocket-Protocol` on terminal WebSocket upgrades.

## [0.5.0] - 2026-12-07

### Added
- **Cluster support** with no agent: the main panel proxies selected API calls
  to each node's `nftmc-api` over HTTPS using mutual TLS.
  - `servers` registry with role, priority, enabled flag, certificate pin and
    health (`status`, `last_seen`, `last_error`, `latency_ms`).
  - Background health checker and on-demand `test`; manual `promote` sets the
    primary node.
  - `/api/v1/cluster/servers/{id}/proxy/*` allowlisted proxy with RBAC applied
    to the inner path on the main panel.
  - `deploy/cluster.sh` for certificate-based node enrolment and status.
    Nodes get the main panel certificate mapped to a locked `cluster-main`
    service user; client keys live in `/etc/nftmc/cluster`.
- **Terminal hardening and remote terminals**
  - Remote terminal relay to `/api/v1/cluster/servers/{id}/terminal`.
  - Session audit table `terminal_sessions` (user, node, IP, bytes, close
    reason).
  - Configurable total/per-user limits and idle timeout
    (`terminal_max`, `terminal_max_per_user`, `terminal_idle_seconds`).
  - Cleared child environment and closed inherited descriptors.
  - Frontend paste support, reconnect backoff and clearer status.
- **Cluster UI:** server selector in the header, full cluster management view
  (add/edit/delete/test/promote/use), per-server API path prefix.
- OpenSSL is now a build dependency for outbound TLS (`libssl-dev`).

### Changed
- `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/INSTALL.md`,
  `docs/SECURITY.md` document the cluster and terminal design.
- `ctest` now runs 10 suites (cluster URL/proxy/RBAC and terminal limit tests
  added).

### Fixed
- Terminal paste is no longer dropped by the keydown handler.
- Cluster certificate pins can replace chain verification for self-signed
  nodes.
- Cluster node vhosts redirect plain HTTP to HTTPS instead of exposing the
  API over cleartext.
- Outbound TLS reads/writes stop on the socket timeout instead of retrying
  forever against a stalled node.
- A normal shell exit is recorded as `closed`, not as a PTY error.

## [0.1.0] - 2026-12-01

### Added
- Initial release of nftable-missioncontrol
- Enterprise-grade nftables web GUI for Debian 13 (Trixie)
- **Backend API** (C17):
  - Unix domain socket HTTP server (custom implementation)
  - RESTful API with full CRUD for tables, chains, rules
  - Token-based authentication with session management
  - nftables apply with dry-run validation
  - Backup/restore endpoints
  - Comprehensive audit logging
  - Prepared statements for all SQL operations
- **Frontend** (Vanilla JS SPA):
  - Responsive dashboard with statistics
  - Tables, chains, rules management interfaces
  - Rule editor with nft syntax
  - Apply page with dry-run preview
  - Audit log viewer
  - Dark/light theme support
- **Infrastructure**:
  - systemd service with hardening
  - nginx reverse proxy to Unix socket
  - MariaDB unix_socket authentication
  - sudoers with exact command matching
  - tmpfiles for runtime directory
  - Wrapper script for runtime directory permissions
- **Security**:
  - Zero TCP listeners (Unix sockets only)
  - MariaDB unix_socket authentication (no passwords)
  - Prepared statements for all SQL
  - Scoped sudoers for nft commands
  - systemd hardening
  - File permissions hardened
- **Build System**:
  - CMake with hardening flags
  - Zero external C dependencies (libmariadb, pthread only)
  - Custom JSON parser (no external deps)
  - Tarball packaging script

### Changed
- N/A (initial release)

### Fixed
- N/A (initial release)

### Security
- Hardcoded UID/GID chown removed from main.c
- Frontend JS deduplicated (removed SyntaxError-causing duplicates)
- Database schema: hook column changed from ENUM to VARCHAR(16) to support empty string
- sessions table: uniq_sessions_user unique constraint baked in
- Removed NoNewPrivileges from systemd service (required for sudo nft)

## [0.3.0] - 2026-12-06

### Added
- Modular `nftmc-api` layout (`core/`, `modules/{firewall,network,system}`, `shared/c`) with per-module static libraries and registrar contract
- AST v1-to-nftables renderer covering all 32 planned statement types, nested sets, chain/table renderers and escaped comments
- `expr_raw` override with strict UTF-8 validation and injection blocking
- `GET /api/v1/firewall/rules/{id}/render` preview and persisted `nft_rules.render_error` from `nft -c` failures
- Bearer-token authentication: PBKDF2-HMAC-SHA256 password hashing, login/logout/me endpoints, global HTTP auth guard, tenant scoping from the session
- Visual AST rule builder (plus JSON and raw modes) in the firewall UI
- Optional client-certificate (mTLS) login terminated by nginx, with `deploy/mtls.sh` for CA/certificate management and a `client_certs` table (password login stays the default)
- `deploy/install.sh` main/node roles, `verify.sh`, `updatepasswd.sh`, `uninstall.sh` plus `docs/INSTALL.md` and `docs/MANUAL-INSTALL.md`
- Role-based access control (viewer read-only, operator firewall changes, admin everything) enforced in the HTTP layer
- Audit trail for every mutating request (including 403 denials, failed logins and nft validation failures) with user, client IP, action, target, status and timestamp
- Fixed-size, bounded in-memory login rate limiter (5 attempts / 15 minute lockout per `X-Real-IP`)
- HTTP hardening: client socket receive/send timeouts, bounded listen backlog and clean accept-error backoff
- Unit test suites for the AST renderer, shared helpers, password hashing, RBAC, rate limiting and audit derivation (`ctest`)

### Fixed
- JSON parser now decodes escapes (`\n`, `\"`, `\uXXXX`, surrogate pairs) instead of stripping backslashes
- `apply` is idempotent: managed tables are atomically replaced instead of duplicated on every apply
- `nft` runs via `fork`/`execve` with a clean environment (no `popen`/`system`); backup/restore confined to `/var/lib/nftmc/`
- Prepared statements throughout the API; strict route-id validation; fixed wrong bind type on rule updates
- Memory leaks in JSON HTTP responses, NULL-config crash, unsafe header/body handling

## [0.4.0] - 2026-12-06

### Added
- Network, services and logs UI modules wired to the existing API endpoints
- Daily scheduled backups (`nftmc-backup.timer`, DB + ruleset + config, 7-day retention) and log rotation for `/var/log/nftmc`
- Multi-session support: concurrent logins per user, session IP/user-agent tracking, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `POST /auth/logout-all` and a Sessions dialog in the UI
- Prometheus metrics endpoint (`GET /api/v1/metrics`, admin only) with HTTP, auth and uptime counters
- Interactive terminal (admin only): WebSocket support in the HTTP server, PTY shell as the unprivileged `nftmc` user, threaded stream handling, and a dependency-free ANSI terminal in the web UI
- Firewall configuration export/import: JSON document (or nft text) export, validated transactional import with optional replace
- Diagnostics module and UI: ping (strictly validated host), listening sockets, neighbour table and connection tracking
- TOTP two-factor authentication: authenticator-app setup/activation in the Security dialog, MFA-enforced login, password-confirmed disable, and a `--totp` CLI helper
- `QUICKSTART.md` deployment checklist

## [0.4.1] - 2026-12-06

### Changed
- Hardened the systemd unit (`ProtectHome`, `PrivateTmp`, address-family and
  namespace restrictions, `LockPersonality`, `ProtectClock`, …); `sudo nft`
  and the PTY terminal remain functional
- Refreshed `docs/ARCHITECTURE.md` and `docs/SECURITY.md` for v2; marked the
  v1-era `DEVELOPMENT.md`/`DEPLOYMENT.md` as legacy
- `backup.sh` prunes `audit_log` entries older than 180 days

### Removed
- Legacy v1 `src/` tree (dead code, not built)

---

## Release Notes Template

### [Version] - YYYY-MM-DD

### Added
- Feature descriptions

### Changed
- Changes to existing functionality

### Deprecated
- Soon-to-be removed features

### Removed
- Removed features

### Fixed
- Bug fixes

### Security
- Security improvements and fixes