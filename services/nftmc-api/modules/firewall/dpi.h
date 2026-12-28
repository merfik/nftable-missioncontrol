/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_H
#define NFTMC_DPI_H

#include "ast.h"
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
 *       TPROXY steering to the local DPI listener; P is 1..65535. The optional
 *       bypass flags add `ip daddr != @tls_bypass4` / `ip6 daddr != @tls_bypass6`
 *       exclusions at compile time (the named sets must exist; they are
 *       system-owned from Milestone 2 on).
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

/*
 * Probe the daemon control socket. Returns 1 when a daemon with a sufficient
 * protocol version answers, 0 otherwise; on failure a human-readable reason
 * is written to err. *info_out (optional, caller frees) receives the daemon's
 * identity document on success.
 */
int dpi_gate_probe(char *err, size_t errcap, json_value_t **info_out);

#endif /* NFTMC_DPI_H */
