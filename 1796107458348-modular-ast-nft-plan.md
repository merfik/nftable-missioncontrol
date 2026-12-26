# Plan: Modular nftmc-api + Full expr→nft Translation (AST + raw override)

## Goal
Refactor nftmc-api into small, independently buildable modules and replace naive rule rendering with a full, extensible expr→nft translator using a structured AST plus optional raw nft override.

## Scope
- Modules: firewall (tables/chains/rules/apply/backup/restore), network, system, shared core.
- Rule model: hybrid AST JSON + optional raw nft override.
- Translation: AST → valid nftables config (tables/chains/rules/statements), with validation via `nft -c`.
- No runtime plugins; each module is a separate source/build unit linked into the service binary.

## Architecture / Boundaries

### Repo layout
```
services/nftmc-api/
  core/        # main, config, db pool, http bootstrap, module loader
  modules/
    firewall/  # api.c, nft.c, ast.c, render.c, routes.c
    network/   # api.c, routes.c
    system/    # api.c, routes.c
  tests/       # unit/integration (as added)
shared/c/      # json, http, db, config (unchanged core libs)
```

### Module contract
- Each module exposes:
  - `int <module>_register_routes(http_server_t *srv, db_pool_t *pool);`
  - `int <module>_init(db_pool_t *pool);` (optional)
  - `void <module>_shutdown(void);` (optional)
- Core `main.c` only bootstraps config/db/http and calls registrars; no domain logic.
- Each module owns its DB queries and rendering; shared helpers only for JSON/HTTP/DB.

### Build
- CMake: one target per module static lib + one `nftmc-api` executable linking all.
- Allow building/testing a single module (e.g. `cmake --build build --target nftmc_firewall`).
- Keep `shared/c` as `nftmc_shared`.

## Rule Data Model (Hybrid)

### DB schema change
- `nft_rules.expr` remains JSON (AST).
- Add columns:
  - `expr_raw TEXT NULL` (optional raw nft rule body; if set, use instead of AST render)
  - `expr_version INT NOT NULL DEFAULT 1`
  - `render_error TEXT NULL` (last render/validation error)
- Keep existing rows (expr_version=1, expr_raw=NULL).

### AST schema (v1)
AST is a JSON object with:
- `statements`: array of statement objects.
- Each statement:
  - `type`: one of `match`, `action`, `counter`, `log`, `limit`, `queue`, `reject`, `drop`, `accept`, `jump`, `goto`, `return`, `dnat`, `snat`, `masquerade`, `redirect`, `set`, `map`, `meter`, `ct`, `meta`, `payload`, `fib`, `osf`, `socket`, `tproxy`, `dup`, `fwd`, `notrack`, `flow`, `reset`, `synproxy`.
  - Fields depend on type; common: `left`, `right`, `op`, `value`, `target`, `options`.
- `comment`: optional string.
- `position`: optional int (index).

Examples:
- `{"statements":[{"type":"match","left":"ip saddr","op":"==","right":"10.0.0.0/8"},{"type":"match","left":"tcp dport","op":"in","right":{"set":["22","80","443"]}},{"type":"action","value":"accept"}],"comment":"allow ssh/http/https"}`

## Translation Pipeline

1. Load rule row (expr AST + expr_raw).
2. If `expr_raw` present and valid UTF-8 → use raw (sanitized; no semicolons/newlines injection).
3. Else parse/validate AST → render to nft statement list.
4. Append `comment "..."` if present.
5. Wrap into chain body.
6. Write temp file.
7. `nft -c -f` (dry-run) before apply; store `render_error` on failure.

### Renderer design
- `ast_render_statement(stmt, out, cap)` returns 0/err.
- `ast_render_rule(rule, out, cap)` renders all statements.
- `nft_render_chain(chain, rules)` renders chain + rules.
- `nft_render_table(table, chains)` renders table.
- Each renderer is pure (no DB/network), easy to unit test.

### Validation
- Always dry-run before apply; return `{success, error}`.
- Store last error in `nft_rules.render_error` for UI.

## Phases

### Phase A — Modularization (no behavior change)
- Move firewall/network/system code into `modules/*`.
- Add module registrars; core main only bootstraps.
- Update CMake targets.
- Keep routes identical; verify health + firewall CRUD.

### Phase B — AST schema + storage
- Add DB migration for `expr_raw`, `expr_version`, `render_error`.
- Update create/update handlers to accept AST or raw.
- Backfill existing rows (version=1, raw=NULL).

### Phase C — Renderer + translator
- Implement AST renderers for match/action/counter/log/limit/queue/reject/drop/accept/jump/goto/return/dnat/snat/masquerade/redirect/set/map/meter/ct/meta/payload/fib/osf/socket/tproxy/dup/fwd/notrack/flow/reset/synproxy.
- Add unit tests for each statement type.
- Wire into `nft_generate_from_db`.

### Phase D — Validation + errors
- Dry-run before apply; capture stderr.
- Store `render_error`; return to client.
- Add `GET /api/v1/firewall/rules/{id}/render` (preview).

### Phase E — Frontend (optional, later)
- Visual rule builder aligned to AST schema.
- Raw override editor for advanced users.

## Risks
- Full nft coverage is large; start with common statements, add incrementally.
- Raw override can introduce invalid nft; always dry-run.
- AST schema must be versioned to allow evolution.

## Validation
- Unit tests: each renderer outputs expected nft snippet.
- Integration: create rule → preview → dry-run → apply → backup → restore.
- Regression: existing firewall CRUD and network/system endpoints unchanged.

## Open questions
- Do you want raw override editable in UI now or later? (Recommend later; API first.)
- Should AST support vendor-specific extensions (e.g., `flowtable`, `quota`)? (Recommend yes, via `type` + fields; add as needed.)
PY