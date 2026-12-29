/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_DISSECT_H
#define NFTMC_DPI_DISSECT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Plaintext / metadata dissectors (ROADMAP-2.0 Milestone 2).
 *
 * Pure parsing of the payloads the NFQUEUE worker sees for queued flows —
 * no kernel dependencies, fully unit-testable. TLS covers the ClientHello
 * only (SNI, ALPN, JA4 fingerprint per the FoxIO specification, version,
 * counts); HTTP/1.1 covers requests (method, URI, Host, User-Agent); DNS
 * covers queries (QNAME, QTYPE). Decryption is Milestone 3 — nothing here
 * touches encrypted material.
 *
 * Limitation (documented): a dissected buffer must contain the complete
 * message (typical small ClientHello / single-segment request). Fragmented
 * PDUs are rejected rather than partially parsed; flow reassembly belongs
 * to the Milestone 3 TPROXY/reverse-proxy path.
 */

#define DISSECT_SNI_MAX   253
#define DISSECT_ALPN_MAX  64
#define DISSECT_JA4_MAX   64
#define DISSECT_HOST_MAX  253
#define DISSECT_URI_MAX   1024
#define DISSECT_UA_MAX    256
#define DISSECT_QNAME_MAX 253
#define DISSECT_METHOD_MAX 8

typedef struct {
    int valid;                    /* 1 when a ClientHello was dissected */
    char sni[DISSECT_SNI_MAX + 1];        /* "" when absent */
    char alpn[DISSECT_ALPN_MAX + 1];      /* first protocol offered, "" when absent */
    char ja4[DISSECT_JA4_MAX + 1];        /* full JA4 fingerprint */
    uint16_t version;             /* effective version value (0x0304 = TLS 1.3) */
    int cipher_count;             /* suites after GREASE filtering */
    int ext_count;                /* extensions after GREASE filtering (SNI+ALPN included) */
} tls_info_t;

typedef struct {
    int valid;
    char method[DISSECT_METHOD_MAX + 1];
    char uri[DISSECT_URI_MAX + 1];
    char host[DISSECT_HOST_MAX + 1];
    char user_agent[DISSECT_UA_MAX + 1];
    char version[16];             /* e.g. "HTTP/1.1" */
} http_info_t;

typedef struct {
    int valid;
    uint16_t id;
    char qname[DISSECT_QNAME_MAX + 1];
    uint16_t qtype;
    uint16_t qclass;
} dns_info_t;

/*
 * Dissect one buffer. Each returns 0 on success (out->valid = 1) or -1 when
 * the buffer is not the expected message (wrong type, truncated, fragmented,
 * malformed). `out` is zeroed on entry-to-exit; on failure its contents are
 * undefined except valid = 0.
 */
int dissect_tls_clienthello(const uint8_t *data, size_t len, tls_info_t *out);
int dissect_http1_request(const uint8_t *data, size_t len, http_info_t *out);
int dissect_dns_query(const uint8_t *data, size_t len, dns_info_t *out);

#endif /* NFTMC_DPI_DISSECT_H */
