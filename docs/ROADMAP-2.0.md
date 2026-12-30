# Roadmap to v2.0.0 — DPI & TLS Inspection

Status as of **v2.0.1** (2026-12-30). The v1.0.0 HA chaos/soak gate is closed —
all four scenarios, terminal reconnect, and the fleet soak passed (see
[CHAOS-SOAK-REPORT.md](CHAOS-SOAK-REPORT.md)). v2.0.1 is the production release
of the **next-generation firewall foundation**: Phase 0 housekeeping, Milestone 1
(AST v2 compiler, split-target policy artifacts, apply-time feature gate) and
Milestone 2 (`nftmc-dpi` NFQUEUE/metadata inspection daemon with fail-open
watchdog, system-owned quarantine sets and the API bridge) are shipped and lab
verified (see [M2-LAB-REPORT.md](M2-LAB-REPORT.md)). Milestones 3–5 below
(full TLS decryption proxy, DPI web UI/feeds, and the combined v2 chaos/soak
gate) remain planned future work. The roadmap tracks deep packet inspection
(metadata + full TLS decryption) with the same fence-gated, lab-validated
reliability bar as v1.0.0. Every milestone has an explicit exit gate validated
on the [dc3lab-mc](https://github.com/merfik/dc3lab-mc) tier3-dc lab. Tracking
issues live in the [issue tracker](https://github.com/merfik/nftable-missioncontrol/issues).

## Ground rules (verified against the repo at time of writing)

- **Schema migrations:** head is **v15** (`migrate_v15_sessions_hashed_tokens.sql`);
  the DPI schema starts at **v16**. The version-gated migration runner,
  pre-upgrade backup, and `UPGRADE` docs from v1.0.0 apply to every new migration.
- **Tests:** CI runs **18 ctest tests** (17 C suites + `deploy/tests/test-vip-control.sh`).
  Every milestone keeps them green and adds its own suites.
- **Lab sizing (real constraint):** host is 4 vCPU / 15.7 GB RAM with 13 VMs
  running; `fw-a`/`fw-b` are 1 vCPU / 1 GB FRR+keepalived gateway VMs and are
  **not** nftmc-enrolled today; lab VMs have **no WAN** (offline debs, local
  `file` feeds, in-lab traffic generators).
- **Current nftmc footprint:** control plane `nftmc-panel` (primary) +
  `srv-standby-01` (standby); enrolled fleet `mmr-a`, `srv-main-01`, `srv-main-02`.
- **Reuse, don't rebuild:** approval flow (HTTP 428), canary rollouts, named
  sets, feeds (`url`/`file`/`resolver`), `firewall_baseline` v2, signed
  hash-chained audit, mTLS cluster channel, and the v1.0.0 gate harnesses
  (`failover-probe.sh`, `terminal-probe.py`, fleet-soak driver pattern).

## Phase 0 — housekeeping & pre-v2 groundwork (shipped in v2.0.x)

**Goal:** close the remaining v1.0.0 follow-ups before introducing L7/TLS complexity.

**Deliverables:**

1. **Full multi-node firewall rollout execution** (feed `apply` → canary rollout →
   live nftables verification) across the dc3lab-mc server fleet — closes the
   last #12 follow-up. Requires server groups + the `feed.apply` approval gate.
2. **Close #7:** verify `make-deb.sh` / `make-source-deb.sh` on clean Debian 13
   and document the dpkg flow. M2 adds a *second* .deb (nftmc-dpi), so the
   packaging path must be proven before it is extended.
3. **ct-mark reservation:** reserve the upper ct mark bitmask
   (0x01000000–0xFF000000) for DPI steering in `ast.c`/`render.c` and document
   mark allocation — including `ct mark` vs `meta mark` semantics and validation
   on kernel 6.12 — so user rules and DPI steering marks never collide.
4. **CMake:** add `libnetfilter-queue-dev` / `libmnl-dev` detection behind an
   optional `-DENABLE_DPI=ON` flag; minimal builds keep working without them.

**Exit gate:** #12 and #7 closed; 18 ctest suites green.

## Milestone 1 — AST v2 compiler & split-target pipeline (shipped in v2.0.x)

**Goal:** compile high-level L7/DPI statements into kernel nft steering rules
plus a userspace policy artifact — without needing the DPI daemon running yet.

**Deliverables:**

- **AST v2** (`ast.c`, `ast.h`, `render.c`): `dpi`, `tls_inspect`, `l7_match`,
  and `quarantine` statement types with strict token/regex validation.
- **Split compilation** (`nft.c`):
  - queue rules → `ct mark set <id> queue num <N> bypass`;
  - tproxy rules → `ct mark set <id> tproxy to :<port> meta mark set 0x1` with
    `@tls_bypass4`/`@tls_bypass6` exclusions;
  - emit a deterministic, SHA-256-checksummed `dpi_policy.json` alongside the
    rendered nft script on `POST /firewall/apply` and `GET /firewall/export`.
- **Apply-time feature gate (new):** `apply` refuses — or warns and allows
  dry-run only — any `dpi`/`tls_inspect`/`l7_match`/`quarantine` statement until
  an `nftmc-dpi` daemon has registered on the control socket with a minimum
  protocol version. Without this, v1.1 could apply rules nothing can execute
  until v1.2/v1.3 ship, blackholing traffic.
- **Unit tests:** ctest suite for AST v2 validation, ct mark assignment,
  `nft -c -f` syntax checks, policy JSON serialization, and the feature gate.

**Exit gate:** `POST /firewall/apply?dry_run=true` accurately renders both the
kernel nft script and the userspace DPI policy bundle; DPI statements are
refused while no daemon is registered; ctest passes 100%.

## Milestone 2 — nftmc-dpi daemon foundation (NFQUEUE & metadata DPI) (shipped in v2.0.x)

**Goal:** ship the standalone C17 `nftmc-dpi` daemon for plaintext/metadata
inspection (SNI, ALPN, JA4, HTTP/1.1, DNS) with fail-open safety.

**Deliverables:**

- **Deployment model (made explicit):** `nftmc-dpi` runs co-located with
  `nftmc-api` on enforcement points. First enforcement points are the `fw-a`/`fw-b`
  gateway VMs: enroll them as cluster nodes over the existing mTLS channel, bump
  RAM to 2 GB (`virsh setmaxmem`/`setmem` or rebuild), and distribute policy via
  the local control socket on apply. The appliances do not run nftmc today — this
  milestone creates that footprint.
- **Throughput target + traffic generator (new, required):** the lab has no WAN,
  so define a measurable target (e.g. ≥ 100 Mbps synthetic HTTPS, ≥ 200
  concurrent flows between `srv-main` nodes through `fw-a`) with an in-lab
  generator, and record results per milestone. "Sustains target throughput" is
  unmeasurable until the target exists.
- **C17 daemon** (`services/nftmc-dpi/`):
  - epoll-driven worker pool reading NFQUEUE via libnetfilter_queue + libmnl;
  - Unix control socket (`/run/nftmc-dpi/control.sock`) receiving atomic RCU
    policy swaps from nftmc-api on apply, plus a heartbeat for liveness;
  - protocol dissectors: TLS ClientHello (SNI, ALPN, JA4 without decryption),
    HTTP/1.1, DNS.
- **Timed quarantine feedback loop:** on a quarantine verdict, drop the packet
  and push the source/destination IP over IPC to nftmc-api for insertion into
  `@dpi_quarantine4` / `@dpi_quarantine6`. **These sets are system-owned:**
  excluded from tenant set diffs, rollouts, and rollback; they get their own
  audit trail and a read-only API view. (Otherwise daemon writes collide with
  the named-set/rollout/audit machinery built in v0.9–v1.0.)
- **Fail-open hardening (new):** `queue … bypass` only fails open when *nothing*
  is bound to the queue — a hung-but-bound daemon still stalls traffic. Add
  queue length limits + drop policy and a daemon liveness watchdog (control-socket
  heartbeat) that re-establishes bypass on hang.
- **Packaging & hardening:** `nftmc-dpi.service` (dedicated `nftmc-dpi` user,
  `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`, `ProtectSystem=strict`),
  integrated into `deploy/install.sh` and the deb build (per #7's verified flow).

**Exit gate:** `nftmc-dpi` runs under valgrind with zero leaks; **stopping *and
hanging* the daemon mid-traffic** fails open (`queue … bypass`) with no
new-connection loss and bounded in-flight loss on dc3lab-mc; the M2 throughput
target is met and recorded.

## Milestone 3 (planned) — TLS decryption engine (TPROXY + reverse proxy)

**Goal:** full OpenSSL 3.x TLS 1.2/1.3 decryption for both transparent gateway
(TPROXY) and inbound reverse-proxy modes. This is the riskiest milestone —
**spike first** (TPROXY + `IP_TRANSPARENT` + fwmark policy routing on kernel 6.12
with a minimal OpenSSL MITM proxy; go/no-go on HPACK on the stream path), then
split into two shippable halves.

### M3a — Inspection CA & TPROXY transparent gateway

- **Inspection CA & cert minting:** local inspection intermediate CA management
  (`deploy/dpi-ca.sh` + `/api/v1/dpi/ca`), reusing `mtls.sh` OpenSSL patterns;
  CA private-key handling documented (on-host, root-only, backup/rotation story).
- Thread-safe LRU certificate cache (2,048 entries) minting ECDSA P-256 leaf
  certs on the fly from upstream SANs.
- **TPROXY transparent gateway:** `IP_TRANSPARENT` listener + policy routing
  (fwmark 0x1 → table 100); `MSG_PEEK` ClientHello SNI/JA4 bypass check —
  matching domains splice directly (`splice()`) without MITM so certificate-pinned
  apps never break.
- **Lab control traffic is never inspected (new):** panel↔node mTLS, replication
  tunnels, and the OOB/mgmt plane (10.255.0.0/24) are excluded at the *routing*
  level — not merely domain bypass lists — so DPI can never take out the control
  plane it is managed by.

**M3a exit gate:** decrypts TLS 1.3 end-to-end on `fw-a` for lab-generated
traffic; honors `@tls_bypass` pinned domains without breaking handshakes; control
plane unaffected; RSS/FD flat at the M2 throughput target.

### M3b — Inbound reverse proxy & L7 stream inspection

- **Inbound reverse proxy:** SNI-based TLS termination using configured
  server cert/key pairs, L7 inspection, upstream forwarding.
- **L7 stream inspection:** sliding-window ring buffer (64 KiB/direction) with
  HTTP/2 (HPACK) dissector and Aho-Corasick / PCRE2 signature matching.

**M3b exit gate:** reverse-proxy mode passes the same matrix as M3a; signature
matches emit events consumable by M4.

## Milestone 4 (planned) — Control-plane schema, API, feeds & web UI

**Goal:** expose full DPI/TLS configuration, signature feeds, approvals, and
live telemetry in nftmc-api and the vanilla JS frontend.

**Deliverables:**

- **Database & API** (`deploy/migrate_v16_dpi.sql` — head is v15, *not* v10 —
  `modules/dpi/`):
  - tables: `dpi_ca`, `dpi_profiles`, `dpi_signatures`, `dpi_events`;
  - endpoints: `/api/v1/dpi/ca`, `/profiles`, `/signatures`, `/status`, `/events`;
  - extend `firewall_baseline` to **v3** export/import and canary rollouts to
    include `dpi_profiles` and `dpi_signatures`; the **v2→v3 upgrade test** (the
    cross-version upgrade test deferred from v1.0.0) lands here;
  - add `dpi.ca.rotate` and `dpi.profile.update` to the two-person approval
    policies (428 flow) and Prometheus `/metrics`.
- **Signature feeds:** extend `/api/v1/feeds` to ingest Suricata-compatible /
  JSON C2 signature packs alongside IP blocklists. Lab VMs have no WAN, so packs
  are ingested via the existing `file`-feed kind (staged packs), not live URLs.
- **Web UI** (`web/js/modules/dpi.js` & `firewall.js`):
  - DPI / TLS statement rows in the Firewall Visual Builder modal;
  - DPI / TLS navigation tab: CA download, SNI bypass editor, flow metrics, live
    C2 detection log with one-click quarantine/allowlist actions.
  - UI validation is headless Chromium + Firefox **on the host** against the lab
    panel (lab VMs have no browser/WAN) plus a manual checklist.
- Proxy routing (`/cluster/servers/{id}/proxy/dpi/…`) works from the main panel
  to managed nodes over the existing mTLS channel.

**Exit gate:** full UI workflow tested across Chromium/Firefox; baseline v3
round-trip and v2→v3 upgrade tested on the lab; proxy routing verified.

## Milestone 5 (future gate) — HA chaos & soak gate

**Goal:** prove v2.0.0 meets or exceeds v1.0.0 reliability, security, and
failover SLOs before tagging v2.0.0.

**Deliverables:**

- **Security review is per-milestone (new):** M1 compiler validation, M2
  daemon/IPC/capabilities, M3 CA/crypto/proxy, M4 API/authz/approvals are each
  reviewed as they ship. M5 consolidates the findings into `AUDIT_2.0.0.md`
  (parser bounds, OpenSSL cert validation, IPC permissions, policy-routing
  cleanup on uninstall/rollback) — retrofitting one big audit at the end is
  expensive and this roadmap has already moved the cheap reviews earlier.
- **dc3lab-mc v2.0.0 chaos & soak matrix:**
  - deploy `nftmc-dpi` on `fw-a`/`fw-b` with the Inspection CA trusted on
    `srv-main-01/02`;
  - sustained HTTPS C2 detection + quarantine drills alongside
    `./fault.sh fw-failover` and power-loss scenarios;
  - 60-minute fleet soak reusing the v1.0.0 harnesses (`failover-probe.sh`,
    `terminal-probe.py`, fleet-soak driver pattern): zero RSS/FD leaks across
    nftmc-api **and** nftmc-dpi, accurate hash-chained audit logs, fail-open on
    daemon crash/restart/**hang**, zero split-brain, `verify.sh` passing.
- **SDK:** the repository has no SDK today; `nftmc::sdk v2` is **out of scope**
  for this roadmap unless a v1 SDK exists by rc1 — otherwise it is dropped or
  tracked separately.

**Exit gate:** `docs/CHAOS-SOAK-REPORT-2.0.md` signed off with zero leaks, zero
split-brain, and `verify.sh` passing; tag v2.0.0 and publish the `.deb` (and SDK
only if in scope).

## Revision notes (vs. the original proposal)

1. **M1→M2 sequencing hole:** added the apply-time feature gate so v1.1 cannot
   apply DPI statements nothing can execute until v1.2/v1.3.
2. **Deployment model made explicit** in M2: fw-a/fw-b enrollment, 2 GB sizing,
   mTLS policy distribution, defined throughput target + in-lab traffic generator.
3. **Migration renumbered** to v16+ (head is v15, not v10); v2→v3 baseline
   upgrade test folded into M4.
4. **Quarantine sets are system-owned** — excluded from tenant diffs/rollbacks,
   own audit trail.
5. **Fail-open hardened:** queue limits + liveness watchdog; exit gate tests
   daemon *hang*, not just stop; "zero packet loss" → "no new-connection loss,
   bounded in-flight loss".
6. **M3 split** into M3a (CA + TPROXY + bypass) / M3b (reverse proxy + HTTP/2 +
   signatures) with a spike first; lab control traffic excluded at routing level.
7. **Fact/scope fixes:** 18 ctest suites (not 11); `docs/` not `DOCS/`; #7 folded
   into Phase 0 (M2 adds a second .deb); SDK scoped out; Suricata packs via local
   `file` feeds (no WAN); UI tested headless on the host.
8. **Security review moved per-milestone**; M5 consolidates.