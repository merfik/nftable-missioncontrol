# nftmc-dpi — inspection daemon

`nftmc-dpi` is the standalone C17 daemon that executes nftmc's DPI steering
rules (ROADMAP-2.0 Milestone 2, v1.2.0). It runs **co-located with
`nftmc-api` on enforcement points** — the first ones are the `fw-a`/`fw-b`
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
- **NFQUEUE worker** (libnetfilter_queue + libmnl, behind the `ENABLE_DPI`
  build detection) consumes the queued flows the kernel steering rules mark,
  runs the dissectors (TLS ClientHello SNI/ALPN/JA4, HTTP/1.1, DNS —
  plaintext/metadata only; decryption is Milestone 3) and enforces verdicts.
  Quarantine verdicts are pushed to the API over the control connection; the
  API inserts timed elements into the system-owned `@dpi_quarantine4/6` sets
  (schema v16) with their own audit trail.
- **Self-watchdog (fail-open hardening).** `queue … bypass` only fails open
  when *nothing* is bound to the queue — a hung-but-bound daemon still stalls
  traffic. The daemon beeps a monotonic epoch from its main loop, control
  handlers and heartbeat emitter; the watchdog thread exits the process
  (`_exit(70)`) when the epoch goes stale (`watchdog_timeout_ms`), so systemd
  (`Restart=always`) brings a fresh daemon up and the queue unbinds — traffic
  fails open again. The API-side heartbeat liveness (stale heartbeat on the
  persistent session) complements this from the control plane.

## Deployment

`deploy/install.sh` installs the daemon whenever the build ships it
(source-tree builds compile it alongside `nftmc-api`; DPI packages place it in
`bin/`): dedicated `nftmc-dpi` system user (member of `nftmc`), the hardened
`nftmc-dpi.service` unit (AmbientCapabilities `CAP_NET_ADMIN CAP_NET_RAW`,
`ProtectSystem=strict`, `PrivateTmp`, `NoNewPrivileges`), `/etc/nftmc-dpi/
dpi.conf` and the `/var/lib/nftmc/dpi` artifact directory.

Until a daemon registers, the control plane's DPI feature gate refuses live
applies of rules carrying DPI statements (`409 dpi_daemon_required`) —
dry-runs keep rendering — so v1.1/v1.2 control planes can never black-hole
traffic with steering rules nothing can execute.

## Configuration (`/etc/nftmc-dpi/dpi.conf`)

| Key | Default | Meaning |
|-----|---------|---------|
| `control_socket` | `/run/nftmc-dpi/control.sock` | AF_UNIX control socket |
| `policy_file` | `/var/lib/nftmc/dpi/dpi_policy.json` | startup policy artifact |
| `heartbeat_interval_ms` | `5000` | heartbeat cadence on open connections |
| `watchdog_timeout_ms` | `10000` | self-watchdog stale threshold |
| `proto_version` | `1` | protocol version reported in hello |

## Build

The daemon skeleton (control socket, policy store, watchdog) has no external
dependencies and builds by default. The NFQUEUE worker joins behind the
`-DENABLE_DPI=ON` library detection (libnetfilter-queue + libmnl); minimal
builds keep working without them.

## Status

Milestone 2 skeleton: control protocol, policy store (schema + checksum
validated atomic swaps), heartbeat, quarantine event channel, self-watchdog,
service integration and the `dpi_daemon` test suite. The NFQUEUE worker and
dissectors land in the next Milestone 2 step.
