# Firewall mark allocation

This document records how nftables packet marks (`meta mark` / `ct mark`) are
allocated in nftmc-managed rules, so user-authored rules can never collide with
marks the control plane — and later the DPI inspection pipeline — rely on.

## Allocation

| Range | Owner | Notes |
|-------|-------|-------|
| `0x00000000`–`0x00FFFFFF` | **User rules** | The lower 24 bits are available for tenant `meta mark` / `ct mark` values. |
| `0x01000000`–`0xFFFFFFFF` | **Reserved — nftmc DPI steering** | Upper band reserved for the v2.0 DPI pipeline (NFQUEUE steering + TPROXY marks). A user rule referencing a mark in this band is **rejected at render time** (`AST_ERR_INVALID`). |

The roadmap's core DPI steering band is `0x01000000`–`0xFF000000`
([ROADMAP-2.0.md](ROADMAP-2.0.md), Phase 0); enforcement reserves the whole upper
range (`>= 0x01000000`) so no user mark can ever collide with DPI steering.

## Enforcement

- Constants `NFTMC_DPI_MARK_MIN` / `NFTMC_DPI_MARK_MAX` and the helper
  `nftmc_mark_dpi_reserved()` live in
  `services/nftmc-api/modules/firewall/ast.h`.
- The AST renderer (`ast.c`, `render_expr`) rejects any statement whose mark field
  (`mark`, `ct mark`, `meta mark`, …) carries a literal integer inside the reserved
  band. Both numeric (`16777216`) and hex-string (`"0x02000000"`) forms are caught.
- Non-literal values (named-set references, expressions) are not rejected — they
  carry no static mark value to check.

## DPI steering allocation (Milestone 1, v1.1.0)

Rules carrying AST v2 `dpi` statements compile into kernel steering that uses
the reserved band (split compilation — `modules/firewall/dpi.c`):

- **Steering ID (`ct mark`)**: assigned deterministically per tenant — every
  rule carrying a v2 statement takes the next mark from `0x01000000` upward
  in render order (table id, chain id, `index_in_chain`, rule id). The same
  rule always gets the same mark, so the kernel script and the
  `dpi_policy.json` artifact (`rules[].mark`) stay in sync.
- **Queue steering**: `ct mark set <id> meta mark set <id> queue num <N>
  bypass` (`N` from the statement's `queue_num`). The id rides in **both**
  marks: `ct mark` per the roadmap (conntrack-visible for Milestone 3+
  consumers) and `meta mark` — the channel the nftmc-dpi daemon can actually
  read off a queued packet (libnetfilter_queue exposes `NFQA_MARK`, not the
  ct mark).
- **TPROXY steering**: `ct mark set <id> tproxy to :<port> meta mark set 0x1`.
  The optional `@tls_bypass4`/`@tls_bypass6` exclusions are kernelised only
  in a matching `ip`/`ip6` table (`ip daddr != @tls_bypass4 …` /
  `ip6 daddr != @tls_bypass6 …`); nft cannot combine a header guard with
  tproxy in an `inet` rule, so there (and for dual guards) the exclusions
  ride in the policy artifact for userspace enforcement until Milestone 2
  lands the system-owned set/chain structure.
- **`meta mark 0x1`** is the nftmc-DPI TPROXY convention: packets stamped by
  the TPROXY path carry it. It sits in the lower (user) band, so user rules
  *may* match it but should not; renderer enforcement is unchanged (only
  reserved-band literals are rejected).

`dpi_policy.json` is emitted on apply (persisted to
`/var/lib/nftmc/dpi/dpi_policy.json` for the daemon) and via
`GET /firewall/export?format=dpi_policy`. Its `checksum` field is the SHA-256
of the document serialized with the keys `version`, `tenant_id`, `count`,
`rules` — in that order, checksum field excluded; consumers verify by
rebuilding that projection.

## Example

```jsonc
// Rejected — 0x02000000 is inside the reserved DPI band:
{"type":"meta","key":"mark","op":"==","right":"0x02000000"}
// Accepted — 0x00FFFFFF is below the band:
{"type":"meta","key":"mark","op":"==","right":16777215}
```

When the DPI daemon (Milestone 2, v1.2.0) begins assigning steering marks they come
from this reserved band; tenant rules stay confined to the lower 24 bits.