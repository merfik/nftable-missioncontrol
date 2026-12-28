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

## Example

```jsonc
// Rejected — 0x02000000 is inside the reserved DPI band:
{"type":"meta","key":"mark","op":"==","right":"0x02000000"}
// Accepted — 0x00FFFFFF is below the band:
{"type":"meta","key":"mark","op":"==","right":16777215}
```

When the DPI daemon (Milestone 2, v1.2.0) begins assigning steering marks they come
from this reserved band; tenant rules stay confined to the lower 24 bits.