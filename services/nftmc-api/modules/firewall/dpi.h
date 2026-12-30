/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_H
#define NFTMC_DPI_H

#include "ast.h"
#include "nftmc_db.h"
#include "nftmc_json.h"

/*
 * AST v2 — high-level DPI statements (ROADMAP-2.0 Milestone 1, v1.1.0).
 *
 * AST v2 statements describe inspection intent; they are NOT raw nft tokens.
 * The v1 renderer (ast.c) keeps rejecting them (no raw passthrough), while the
 * Milestone 1 split compiler turns them into kernel steering rules
 * (`ct mark set <id> queue num <N> bypass` / `tproxy`) plus a userspace
 * `dpi_policy.json` artifact. Applying them is gated until an nftmc-dpi
 * daemon has registered (see the DPI feature gate).
 *
 * Statement schemas (strict: unknown keys are rejected):
 *
 *   {"type":"dpi","mode":"queue","queue_num":N}
 *       NFQUEUE steering; N is the queue number (0..65535).
 *   {"type":"dpi","mode":"tproxy","port":P,"bypass4":bool,"bypass6":bool}
 *       TPROXY steering to the local DPI listener; P is 1..65535. The
 *       optional bypass flags name the `@tls_bypass4` / `@tls_bypass6`
 *       exclusion sets (system-owned from Milestone 2 on). nft cannot
 *       combine a header guard with tproxy in an inet rule, so the guard is
 *       kernelised only in a matching ip/ip6 table; in inet (and for dual
 *       guards) the exclusions ride in the policy artifact for userspace
 *       enforcement until Milestone 2. A guard no family can express
 *       (bypass4 in an ip6 table, dual guards outside inet) is rejected.
 *   {"type":"tls_inspect","mode":"inspect","sni":"*.example.com"}
 *   {"type":"tls_inspect","mode":"inspect","sni_regex":"^mail\\."}
 *   {"type":"tls_inspect","mode":"bypass"}
 *       TLS inspection policy (userspace). `inspect` requires exactly one of
 *       `sni` (wildcard pattern: `*` only as a full label) or `sni_regex`
 *       (POSIX ERE, compile-checked); `bypass` takes neither.
 *   {"type":"l7_match","protocol":"http","field":"host","op":"==","value":"x"}
 *   {"type":"l7_match","protocol":"http","field":"host","op":"=~","value_regex":"^x"}
 *       Layer-7 match (userspace). op is one of ==, !=, =~, !~; equality ops
 *       take `value` (strict printable-ASCII token set), regex ops take
 *       `value_regex` (POSIX ERE, compile-checked).
 *   {"type":"quarantine","target":"host","action":"drop","set":"quarantine_hosts"}
 *       Quarantine action (userspace enforcement; the set is system-owned from
 *       Milestone 2 on). target is host|flow, action is drop|mark, `set` is a
 *       valid nft identifier.
 *   {"type":"app_match","app_proto":"http","action":"allow|drop|reject"}
 *       Application-based match (userspace enforcement; Milestone 3).
 *       `app_proto` is an nDPI-detected protocol name (http, https, tls, ssh,
 *       dns, …). `action` is allow|drop|reject. Matches flows whose nDPI
 *       classifier assigned the given protocol; the nftmc-dpi daemon enforces
 *       per-app profiles from the dpi_app_profiles table (insert/allow,
 *       drop/reject). No kernel statements are emitted — the steering mark
 *       still rides in the NFQUEUE path so the daemon can inspect the flow.
 *
 * Limits: strings are UTF-8 validated; tokens/patterns/values carry strict
 * charset and length caps (see dpi.c); regexes are capped at 512 bytes and
 * compile-checked with regcomp(REG_EXTENDED).
 */

/* True when `stmt` is one of the four AST v2 statement types. */
int nftmc_ast_stmt_is_v2(const json_value_t *stmt);

/* True when a rule object ({"statements":[...]}) carries at least one v2
 * statement. The legacy {"match":...,"action":...} form never does. */
int nftmc_ast_rule_has_v2(const json_value_t *rule);

/*
 * Strictly validate one AST v2 statement. Returns AST_OK, or AST_ERR_INVALID
 * with a human-readable message in err (when given). Non-v2 statements and
 * malformed objects are rejected.
 */
int nftmc_dpi_validate_stmt(const json_value_t *stmt, char *err, size_t errcap);

/*
 * Validate every v2 statement of a rule object. AST v1 statements are left to
 * the renderer; this only checks the v2 ones. Returns AST_OK or
 * AST_ERR_INVALID (first failure, message in err).
 */
int nftmc_dpi_validate_rule(const json_value_t *rule, char *err, size_t errcap);

/*
 * ---------- DPI feature gate (Milestone 1) ----------
 *
 * Applying DPI statements steers traffic into the userspace inspection path;
 * with no nftmc-dpi daemon running that traffic would be blackholed. So
 * `POST /firewall/apply` (live only) and `POST /firewall/rollback` refuse a
 * ruleset that carries AST v2 statements unless a daemon has registered on
 * its control socket with at least the minimum protocol version. Dry-runs are
 * always allowed — they render the kernel script plus the DPI policy bundle
 * for review without touching the dataplane.
 *
 * Registration protocol (AF_UNIX stream, line-based JSON):
 *
 *   control plane -> daemon:  {"hello":1}\n
 *   daemon        -> plane:   {"name":"nftmc-dpi","proto":N}\n
 *
 * The daemon counts as registered when it answers with a JSON object whose
 * "proto" is an integer >= dpi_proto_min. Any other outcome (missing socket,
 * timeout, malformed answer, older protocol) means "not registered" — the
 * gate fails closed.
 */
#define NFTMC_DPI_GATE_DEFAULT_SOCKET "/run/nftmc-dpi/control.sock"
#define NFTMC_DPI_PROTO_MIN_DEFAULT   1
#define NFTMC_DPI_PROBE_TIMEOUT_MS    250

/* Set from api.conf at startup (dpi_control_socket / dpi_proto_min /
 * dpi_probe_timeout_ms). */
void dpi_gate_configure(const char *socket_path, int proto_min, int timeout_ms);

/* Minimum protocol version this build accepts from the daemon. */
int dpi_gate_proto_min(void);

/* The configured daemon control socket (also used by the DPI bridge). */
const char *dpi_control_socket_path(void);

/*
 * Probe the daemon control socket. Returns 1 when a daemon with a sufficient
 * protocol version answers, 0 otherwise; on failure a human-readable reason
 * is written to err. *info_out (optional, caller frees) receives the daemon's
 * identity document on success.
 */
int dpi_gate_probe(char *err, size_t errcap, json_value_t **info_out);

/*
 * ---------- split compilation (Milestone 1) ----------
 *
 * A rule carrying AST v2 statements compiles into two artifacts:
 *
 *  1. kernel steering text — v1 statements render normally; a `dpi`
 *     statement becomes
 *        queue:  ct mark set <mark> queue num <N> bypass
 *        tproxy: [ip daddr != @tls_bypass4 | ip6 daddr != @tls_bypass6]
 *                ct mark set <mark> tproxy to :<port> meta mark set 0x1
 *     (the optional guard is kernelised only in a matching ip/ip6 table;
 *     see the statement schema above).
 *     tls_inspect/l7_match/quarantine are userspace-only and emit no kernel
 *     text; a rule left without kernel statements renders as a comment-only
 *     line (valid nft, keeps error attribution honest).
 *
 *  2. a DPI policy entry {mark, rule_id, table, chain, chain_id, statements}
 *     where `statements` are the validated v2 statements verbatim — the
 *     nftmc-dpi daemon consumes them.
 *
 * Steering marks are assigned deterministically per tenant: every rule
 * carrying a v2 statement takes the next mark from NFTMC_DPI_MARK_MIN
 * upward in render order (table id, chain id, index_in_chain, rule id), so
 * the same ruleset always yields the same marks and the same policy
 * document. See docs/FIREWALL-MARKS.md.
 */

/* nftmc-DPI TPROXY convention: packets stamped by the TPROXY path carry
 * meta mark 0x1 (roadmap Milestone 1). Lower band — user rules may match it
 * but should not; renderer enforcement is unchanged. */
#define NFTMC_DPI_TPROXY_META_MARK 0x1u

typedef struct {
    int tenant_id;
    unsigned long long next_mark; /* next steering mark to assign */
    json_value_t *rules;          /* JSON_ARRAY: policy entries, mark order */
    int empty;                    /* no entries added yet */
} dpi_policy_t;

void dpi_policy_init(dpi_policy_t *p, int tenant_id);

/* Assign the next deterministic steering mark; 0 when the reserved band is
 * exhausted (callers must treat that as a compile error). */
unsigned long long dpi_policy_take_mark(dpi_policy_t *p);

int dpi_policy_is_empty(const dpi_policy_t *p);

/* Append a policy entry (ownership of `entry` transferred). */
int dpi_policy_add_entry(dpi_policy_t *p, json_value_t *entry);

/*
 * Deterministic policy document + SHA-256 checksum (both caller-freed).
 * The checksum covers the document serialized with the keys
 * version, tenant_id, count, rules, app_profiles — in that order, checksum
 * field excluded. The projection/checksum code is shared with the nftmc-dpi
 * daemon (shared/c/nftmc_dpi_policy.h); consumers verify with
 * dpi_policy_verify().
 *
 * `pool`/`tenant_id` are used to load the tenant's app profiles
 * (dpi_app_profiles table) and include them in the document so the nftmc-dpi
 * daemon can enforce allow/drop/reject per application.
 */
int dpi_policy_finalize(const dpi_policy_t *p, db_pool_t *pool, int tenant_id,
                        char **json_out, char **sha256_out);

void dpi_policy_free(dpi_policy_t *p);

/*
 * Compile one rule that carries AST v2 statements (see above). `steer_mark`
 * is the mark assigned by dpi_policy_take_mark(); `table_family` drives the
 * tproxy bypass-guard kernelisation; `policy` may be NULL (marks are then
 * assigned but not recorded). Returns AST_OK or AST_ERR_*; invalid v2
 * statements yield AST_ERR_INVALID with a message in err.
 */
int dpi_render_rule_split(json_value_t *rule, unsigned long long steer_mark,
                          int rule_id, const char *table_name,
                          const char *chain_name, int chain_id,
                          const char *table_family,
                          dpi_policy_t *policy,
                          char *out, size_t cap, char *err, size_t errcap);

#endif /* NFTMC_DPI_H */
