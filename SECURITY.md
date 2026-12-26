# Security Policy

## Reporting a Vulnerability

Please **do not** open a public issue for security problems.

Report privately to the maintainer: **mike.cyganik@gmail.com**, including:

- a description of the issue and its impact,
- reproduction steps and the affected version/commit,
- any suggested mitigation, if known.

You can expect an acknowledgement within a few days. Coordinated
disclosure: please allow reasonable time for a fix before any public
posting.

## Scope Notes

- The control panel and node API listen on Unix domain sockets only;
  network exposure is limited to nginx (HTTP/S) and, on managed nodes,
  the node API behind mutual TLS.
- Cluster failover is health reporting plus manual promotion; automatic
  failover (`deploy/auto-failover.sh`) is opt-in and disabled by default.

The full security model, hardening guide and threat notes live in
[docs/SECURITY.md](docs/SECURITY.md).
