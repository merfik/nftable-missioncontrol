# nftable-missioncontrol v2 - Full Server Management Platform

> **Status (2026-12):** This is the original v2 plan. It is superseded by
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The shipped design is a single
> C `nftmc-api` plus modules, a vanilla-JS frontend, and a certificate-based
> cluster in which the main panel proxies to each node's own API over mTLS -
> **no Go services and no agent**. Terminal, logs, diagnostics, RBAC, audit,
> cluster registry/proxy/health, manual promotion and remote terminals are
> implemented (custom WebSocket terminal, not xterm.js). Keepalived/VRRP,
> automatic failover and database replication remain out of scope.

## Vision
Single-pane-of-glass web UI for managing multiple Linux servers: firewall (nftables), network, systemd, logs, terminal, diagnostics. HA/failover control panel.

## Architecture
```
┌─────────────────────────────────────────────────────────────────┐
│                      Browser (HTTPS)                            │
└──────────────────────────┬──────────────────────────────────────┘
                           │
         ┌─────────────────┼─────────────────┐
         ▼                 ▼                 ▼
┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐
│  spin.zapto.org │ │  nftmc.spin...  │ │  server-2:8443  │
│  /nftmc/        │ │  (vhost)        │ │  (agent)        │
└────────┬────────┘ └────────┬────────┘ └────────┬────────┘
         │                   │                   │
         └───────────────────┼───────────────────┘
                             ▼
                    ┌─────────────────┐
                    │   nginx (TLS)   │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
        ┌──────────┐  ┌──────────┐  ┌──────────┐
        │ nftmc-api│  │  wg-api  │  │ agent-api│
        │  (C)     │  │  (C/Go)  │  │  (Go)    │
        └────┬─────┘  └────┬─────┘  └────┬─────┘
             │             │             │
        ┌────┴─────┐       │       ┌─────┴─────┐
        ▼          ▼       ▼       ▼           ▼
    ┌───────┐  ┌───────┐ ┌───────┐ ┌─────────────────┐
    │ nft   │  │ MariaDB│ │ nft   │ │ systemd, journal│
    │tables │  │        │ │tables │ │  ssh, ptys, etc │
    └───────┘  └───────┘ └───────┘ └─────────────────┘
```

## Core Components

### 1. Backend Services (each on Unix socket)
- **nftmc-api** (C) - nftables CRUD, apply, backup/restore, audit
- **netcfg-api** (C/Go) - network interfaces, routes, DNS, WireGuard
- **sysmgmt-api** (Go) - systemd (list/start/stop/enable/logs), journalctl, processes
- **term-api** (Go) - WebSocket PTY terminal (xterm.js frontend)
- **diag-api** (Go) - ping, traceroute, ss, netstat, bandwidth, connection tracking
- **cluster-api** (Go) - multi-server registry, health, failover, config sync

### 2. Frontend (Vanilla JS, ES modules)
- **Shell** - sidebar nav, topbar, theme, auth, server selector
- **Firewall** - tables/chains/rules grid, visual rule builder, dry-run, apply
- **Network** - interfaces, addresses, routes, WireGuard peers, DNS
- **Services** - systemd units table, logs viewer, actions
- **Terminal** - full xterm.js PTY per server
- **Logs** - journalctl search/filter/tail, saved queries
- **Diagnostics** - ping/trace/ss/netstat/bandwidth widgets
- **Cluster** - server grid, health, failover promotion, config push

### 3. Deployment
- **TLS** - Let's Encrypt via certbot (vhost or subpath)
- **Auth** - JWT + unix_socket MariaDB, roles (admin/operator/viewer)
- **Agent** - lightweight Go binary on managed servers, mTLS to control plane
- **HA** - VRRP/keepalived for control panel VIP, config replication

## Phased Implementation

### Phase 0: Foundation (Week 1)
- [ ] Project structure: monorepo with services/, web/, deploy/, agent/
- [ ] Shared C library: json, http, db, unix_socket, config
- [ ] CMake build for all C services
- [ ] Go module for Go services + agent
- [ ] MariaDB schema: users, servers, roles, audit, sessions, cluster state
- [ ] nginx TLS templates (vhost + subpath)
- [ ] install.sh idempotent, tls.sh, agent-install.sh

### Phase 1: nftables Core (Week 2)
- [ ] nftmc-api: full CRUD + apply + backup/restore + audit
- [ ] Frontend: firewall module with rule builder, diff view
- [ ] Integration tests

### Phase 2: Network & Systemd (Week 3)
- [ ] netcfg-api: ip link/addr/route, WireGuard, netplan/networkd
- [ ] sysmgmt-api: systemd D-Bus, journalctl
- [ ] Frontend: network + services modules

### Phase 3: Terminal & Logs (Week 4)
- [ ] term-api: WebSocket PTY, resize, auth
- [ ] log-api: journalctl search/tail/follow
- [ ] Frontend: xterm.js integration, log viewer

### Phase 4: Diagnostics (Week 5)
- [ ] diag-api: ping, traceroute, ss, netstat, conntrack, tc/qdisc, bpf
- [ ] Frontend: dashboard widgets

### Phase 5: Cluster & HA (Week 6-7)
- [ ] agent: Go binary, mTLS, command exec, file sync, health
- [ ] cluster-api: server registry, config push, failover
- [ ] Frontend: server selector, cluster view, failover button
- [ ] keepalived VRRP for control panel VIP

### Phase 6: Polish (Week 8)
- [ ] RBAC, audit UI, settings, dark/light theme
- [ ] Documentation, packaging, release

## Tech Stack Constraints (from AGENT.md)
- **No TCP listeners** - all services on Unix sockets only
- **C backend** for nftables/netcfg (performance, libc)
- **Go** for sysmgmt/term/diag/cluster (stdlib, concurrency)
- **Vanilla JS** frontend, ES modules, no build step
- **Prepared statements** only (MariaDB)
- **unix_socket auth** for DB
- **Hardening flags** optional but recommended
- **sudo only for nft/ip/systemctl** via specific sudoers

## File Structure (Target)
```
nftable-missioncontrol/
├── CMakeLists.txt
├── go.mod / go.sum
├── PLAN.md
├── AGENT.md
├── services/
│   ├── nftmc-api/      # C
│   ├── netcfg-api/     # C
│   ├── sysmgmt-api/    # Go
│   ├── term-api/       # Go
│   ├── diag-api/       # Go
│   └── cluster-api/    # Go
├── shared/
│   ├── c/              # common C lib
│   └── go/             # common Go pkg
├── agent/              # Go agent binary
├── web/
│   ├── index.html
│   ├── css/tokens.css  # wg-missioncontrol palette
│   ├── js/
│   │   ├── app.js      # shell, routing, auth
│   │   ├── modules/    # firewall, network, services, term, logs, diag, cluster
│   │   └── lib/        # api, ui, utils
│   └── assets/
├── deploy/
│   ├── schema.sql
│   ├── nginx-*.conf
│   ├── *.service
│   ├── *.sudoers
│   ├── install.sh
│   ├── tls.sh
│   └── agent-install.sh
└── docs/
```

## Immediate Next Steps
1. Create monorepo structure
2. Shared C library (json, http, db, config)
3. nftmc-api v2 skeleton
4. MariaDB schema v2
5. nginx TLS templates (vhost + subpath)
6. install.sh / tls.sh
7. Frontend shell with wg-missioncontrol tokens.css
