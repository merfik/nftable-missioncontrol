# nftmc-dpi — inspection daemon

`nftmc-dpi` is the standalone C17 daemon that executes nftmc's DPI steering
rules (ROADMAP-2.0 Milestone 2, shipped in the v2.0 release line). It runs
**co-located with `nftmc-api` on enforcement points** — the first ones are the `fw-a`/`fw-b`
gateway VMs — and receives its inspection policy from the control plane over a
local control socket. There is no agent on managed nodes and no inbound
connection to the control plane: everything is local and pull-free.

## Architecture

```
nftmc-api (apply)                        nftmc-dpi
     │                                        │
     ├─ writes /var/lib/nftmc/dpi/dpi_policy.json (startup fallback)
     ├─ probes control socket: {"hello":1} ──►│  (M1 feature gate: proto >= min)
     ├─ persistent session:                  │
     │    {"policy":{...}} ─────────────────►│  validate (schema+checksum) →
     │                                       │  atomic swap (policy store)
     │◄────────────────── {"heartbeat":{...}}│  every heartbeat_interval_ms
     │◄────────────────── {"quarantine":{…}} │  on a quarantine verdict
     │       (install elements into the      │
     │        system-owned @dpi_quarantine*  │
     │        sets + audit trail)            │
```

- **Control socket** (`/run/nftmc-dpi/control.sock`, AF_UNIX, line-based
  JSON, any number of concurrent connections). The hello answer is
  wire-compatible with the control plane's M1 feature gate
  (`{"name","proto",…}` — gate requires `proto >= dpi_proto_min`). The socket
  is `0660` group `nftmc`: the co-located API connects; the daemon user is a
  member of `nftmc` (and vice versa via the service's SupplementaryGroups).
- **Policy store** — the artifact is the same deterministic, checksummed
  `dpi_policy.json` the control plane emits on apply (contract:
  `shared/c/nftmc_dpi_policy.h`). The daemon validates schema + checksum and
  swaps atomically; a rejected push leaves the previous policy installed. At
  startup it loads the artifact file (written by the API on the last apply);
  a missing/invalid artifact starts an empty policy (fail-open).
- **NFQUEUE worker** (libnetfilter_queue, behind the `ENABLE_DPI` build
  detection) binds the queue numbers the current policy steers into, maps
  each queued packet to its policy entry by **meta mark** (the steering id —
  libnetfilter_queue exposes `NFQA_MARK`, not the ct mark), runs the
  dissectors (TLS ClientHello SNI/ALPN/JA4, HTTP/1.1, DNS — plaintext/
  metadata only; decryption is Milestone 3) and issues kernel verdicts
  (`NF_ACCEPT` / `NF_DROP`). Queued packet bodies start at the IP header, so
  `dpi_flow_l7_payload()` slices past the IPv4 header (IHL, options) or IPv6
  header + extension headers and the TCP data offset / 8-byte UDP header
  before feeding the dissectors. Every l7_match statement of an entry must match
  (AND); undissected protocols fail open. Quarantine verdicts are pushed to
  the API over the control connection; the API inserts timed elements into
  the system-owned `@dpi_quarantine4/6` sets (schema v16) with their own
  audit trail. `queue_overflow`/`queue_fail_open` config controls what a full
  queue does (see below). TPROXY-steered flows are not queued — they reach
  the Milestone 3 reverse proxy directly.
- **Liveness watchdog & fail-open (stop and hang).** `queue … bypass` only
  fails open when *nothing* is bound to the queue — a hung-but-bound daemon
  still holds queued packets. Two monotonic liveness epochs are tracked: the
  control loop (beeped by the periodic tick thread every
  `min(heartbeat_interval_ms, watchdog_timeout_ms/3)` regardless of client
  requests, and on requests) and an enabled NFQUEUE worker loop (beeped on
  each poll iteration).
  - *Internal self-watchdog*: `watchdog_thread` checks both epochs every
    `watchdog_timeout_ms/2` and calls `_exit(70)` if either is stale
    (`watchdog_timeout_ms`).
  - *External systemd watchdog*: the unit sets `Type=notify` and
    `WatchdogSec=20s` (`WatchdogSignal=SIGKILL`). The daemon emits `READY=1`
    after the control socket and NFQUEUE worker are up, and
    `watchdog_thread` sends `WATCHDOG=1` to `$NOTIFY_SOCKET` every
    `watchdog_timeout_ms/2` while epochs are fresh. A whole-process freeze or
    `SIGSTOP` stops those datagrams too, so systemd SIGKILLs the frozen daemon
    within `WatchdogSec` even though no thread inside it can run.
  - *Fail-open on unbind and overload*: SIGTERM/SIGINT are blocked before any
    thread is spawned so `sigwait()` performs clean shutdown (worker
    unbind + socket close); SIGKILL (stop or external watchdog) closes the
    NFQUEUE netlink socket in the kernel. With `queue … bypass` in the
    steering rule, once unbound, new packets bypass the queue immediately
    (no new-connection loss). While a daemon is hung-but-still-bound (before
    the watchdog kills it), `queue_maxlen` + `NFQA_CFG_F_FAIL_OPEN`
    (`queue_fail_open=1`, default) accept new packets as soon as the queue
    fills, bounding in-flight queueing delay/loss to at most `queue_maxlen`
    packets (which may be dropped on forced unbind) plus the `WatchdogSec`
    detection window. The API-side heartbeat liveness (stale heartbeat on
    the persistent session) complements this from the control plane.

## Deployment

Release `.deb` packages and the prebuilt binary tarball ship the NFQUEUE-enabled
`nftmc-dpi` alongside `nftmc-api`; source-tree builds enable `-DENABLE_DPI=ON`
automatically when `libnetfilter-queue-dev` and `libmnl-dev` are available.
`deploy/install.sh` installs the daemon only when the binary reports NFQUEUE
support (`nftmc-dpi --version` → `nftmc-dpi 2.0.1 (nfqueue)`): dedicated
`nftmc-dpi` system user (member of `nftmc`), the hardened `nftmc-dpi.service`
unit (AmbientCapabilities `CAP_NET_ADMIN CAP_NET_RAW`, `ProtectSystem=strict`,
`PrivateTmp`, `NoNewPrivileges`), `/etc/nftmc-dpi/dpi.conf` and the
`/var/lib/nftmc/dpi` artifact directory. A userspace-only build reports
`(userspace-only)` and is never installed.

Until a daemon with a current protocol version registers, the control plane's
DPI feature gate refuses live applies of rules carrying DPI statements
(`409 dpi_daemon_required`) — dry-runs keep rendering — so no apply can
black-hole traffic with steering rules nothing can execute. Check the CLI
without starting a daemon or touching an existing control socket:

```bash
/opt/nftmc/bin/nftmc-dpi --version
/opt/nftmc/bin/nftmc-dpi --help
```

## Configuration (`/etc/nftmc-dpi/dpi.conf`)

| Key | Default | Meaning |
|-----|---------|---------|
| `control_socket` | `/run/nftmc-dpi/control.sock` | AF_UNIX control socket |
| `policy_file` | `/var/lib/nftmc/dpi/dpi_policy.json` | startup policy artifact |
| `heartbeat_interval_ms` | `5000` | heartbeat cadence on open connections |
| `watchdog_timeout_ms` | `10000` | liveness epoch stale threshold (keep `WatchdogSec` >= ~4x its half, i.e. >= ~2x `watchdog_timeout_ms`) |
| `proto_version` | `1` | protocol version reported in hello |
| `queue_maxlen` | `5000` | kernel queue length limit (packets per queue) |
| `queue_fail_open` | `1` | 1: a full queue accepts (fail-open); 0: drops (roadmap drop policy) |
| `quarantine_timeout` | `3600` | quarantine element timeout (seconds) |

## Build

The control socket, policy store, watchdog, dissectors and verdict matcher
have no external dependencies and build by default. The NFQUEUE worker joins
behind `-DENABLE_DPI=ON` (requires `libnetfilter-queue-dev` and `libmnl-dev`);
minimal builds keep working without it but are for development/testing only
and are never installed by `deploy/install.sh`. Release packaging
(`deploy/make-deb.sh`, `deploy/make-source-deb.sh`) always builds with
`-DENABLE_DPI=ON`.

## API side (bridge)

The control plane runs a resident **bridge session** (`dpi_bridge` in
`nftmc-api`) on `dpi_control_socket`: it registers (hello), tracks the
daemon's heartbeats (liveness) and receives quarantine events over a
buffered line reader driven by `poll()` ticks — idle periods never close or
reconnect the session (only EOF/socket error or bridge stop does), so events
and heartbeats are received on one long-lived connection regardless of
`heartbeat_interval_ms`. Each event is audited (`dpi.quarantine`,
hash-chained, system origin) and — when `dpi_quarantine_table` is configured
(table family `ip`, `ip6` or `inet`) — inserted as a timed element into the
system-owned `@dpi_quarantine4/6` set of that table in the DB (so later full
applies re-render it) AND pushed immediately into kernel nftables with an
idempotent atomic batch:

```
add table <family> <quarantine_table>
add set <family> <quarantine_table> dpi_quarantine4 { type ipv4_addr; flags timeout; timeout <default>s; }
add element <family> <quarantine_table> dpi_quarantine4 { <ip> timeout <timeout>s }
```

(repeated through `nft -f` via the existing sudoers rule; IPv6 uses
`dpi_quarantine6` / `ipv6_addr`). Kernel pushes for the same source IP are
deduplicated over a 3-second cooldown to absorb packet bursts; addresses are
validated and canonicalized via `inet_pton`/`inet_ntop` before rendering.
Operators drop quarantined hosts with ordinary AST rules matching
`@dpi_quarantine4` / `@dpi_quarantine6` in a `forward` chain whose priority
is numerically lower than the DPI steering chain (e.g. `-10` before `0`), so
already-quarantined sources never re-enter NFQUEUE. Live applies push the
finalized policy to the daemon in addition to writing the artifact file; a
failed push with a non-empty policy surfaces as `dpi_push_warning`.

## Status

Shipped in v2.0.1: control protocol, policy store (schema + checksum validated
atomic swaps), heartbeat, quarantine event channel, internal + systemd
watchdog, service integration, dissectors (TLS ClientHello + SNI/ALPN/JA4,
HTTP/1.1, DNS), the verdict matcher, the NFQUEUE worker and the API-side
bridge (session, heartbeats, quarantine insertion, kernel nft set push,
policy push). Unit suites: `dpi_daemon`, `dpi_dissect`, `dpi_verdict`,
`dpi_bridge`, plus CLI checks (`dpi_cli_version`, `dpi_cli_help`). The
Milestone 2 lab gate — live queued traffic, fail-open stop/hang, quarantine
loop on `fw-a`/`fw-b` — is recorded in
[M2-LAB-REPORT.md](M2-LAB-REPORT.md).
