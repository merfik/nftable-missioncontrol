/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_VERDICT_H
#define NFTMC_DPI_VERDICT_H

#include "dissect.h"
#include "nftmc_json.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Verdict matching (ROADMAP-2.0 Milestone 2).
 *
 * Maps a queued packet (flow tuple + dissected protocol metadata) onto a
 * dpi_policy.json entry and produces the kernel verdict + quarantine event.
 * Pure logic — the NFQUEUE worker feeds it, unit tests exercise it without a
 * kernel.
 */

/* Flow tuple extracted from the IP (+TCP/UDP) header of a queued packet. */
typedef struct {
    int is_ipv6;
    uint8_t proto;               /* IPPROTO_TCP (6) / IPPROTO_UDP (17) / other */
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t sport, dport;
} dpi_flow_t;

typedef enum {
    DPI_VERDICT_ALLOW = 0,
    DPI_VERDICT_DROP,
    DPI_VERDICT_MARK,            /* allow + kernel mark; Milestone 2 treats
                                     it as allow + quarantine event (kernel
                                     mark enforcement lands with M3) */
} dpi_verdict_action_t;

typedef struct {
    dpi_verdict_action_t action;
    int quarantine;              /* 1: emit the IPC event + apply the action */
    char quarantine_ip[46];      /* source address text of the flow */
    long quarantine_timeout;     /* element timeout in seconds */
    /* metadata captured during matching (logging / stats) */
    int tls_seen;
    char sni[DISSECT_SNI_MAX + 1];
    char alpn[DISSECT_ALPN_MAX + 1];
    char ja4[DISSECT_JA4_MAX + 1];
} dpi_verdict_t;

/*
 * Parse the IP (+TCP/UDP) header at `payload` (the NFQUEUE packet body starts
 * at the IP header). Returns 0, or -1 when too short / unsupported.
 */
int dpi_flow_from_packet(const uint8_t *payload, size_t len, dpi_flow_t *flow);

/*
 * Return the L4 transport payload (TCP payload after the data offset, UDP
 * payload after the 8-byte header, or the remaining L4 bytes for other
 * protocols) of a packet starting at the IP header. The dissectors take L4
 * payloads, NOT IP packets — passing `payload` directly never matches.
 * Returns 0 and sets *out / *out_len (possibly length 0, never out of bounds),
 * or -1 when headers are truncated/malformed. Pure logic (unit-testable).
 */
int dpi_flow_l7_payload(const uint8_t *pkt, size_t len, const dpi_flow_t *flow,
                        const uint8_t **out, size_t *out_len);

/* Source address as text (inet_ntop); returns buf. */
const char *dpi_flow_src_text(const dpi_flow_t *flow, char *buf, size_t cap);

/*
 * Match a policy entry (a `rules[]` object of dpi_policy.json) against the
 * dissected flow. Semantics (Milestone 2):
 *
 *   - EVERY l7_match statement must match (AND). A statement for a protocol
 *     that was not dissected (or whose field is empty) fails the match.
 *   - When all l7_match statements pass and the entry carries a quarantine
 *     statement: action drop -> DPI_VERDICT_DROP, action mark ->
 *     DPI_VERDICT_MARK; both raise the quarantine event (source IP,
 *     `quarantine_timeout` seconds for the element).
 *   - tls_inspect "inspect" captures SNI/ALPN/JA4 metadata; "bypass" skips
 *     capture. Neither changes the verdict alone.
 *   - Otherwise: allow. Ops: ==/!= string equality; =~/!~ POSIX ERE against
 *     `value_regex`.
 *
 * Returns 0, or -1 with a message in err when the entry is malformed.
 */
int dpi_verdict_match(const json_value_t *entry, const dpi_flow_t *flow,
                      const tls_info_t *tls, const http_info_t *http,
                      const dns_info_t *dns, long quarantine_timeout,
                      dpi_verdict_t *out, char *err, size_t errcap);

#endif /* NFTMC_DPI_VERDICT_H */
