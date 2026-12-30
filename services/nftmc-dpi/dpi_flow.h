/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_FLOW_H
#define NFTMC_DPI_FLOW_H

#include <stddef.h>

/*
 * nDPI application detection flow tracker (ROADMAP-2.0 Milestone 3).
 *
 * Compiled only when -DENABLE_NDPI=ON and libndpi-dev is detected.
 * Wraps nDPI's per-flow state machine so the NFQUEUE worker can feed packet
 * payloads and receive application-protocol verdicts (http, https, tls, ssh,
 * dns, …) plus JA3/JA4 TLS fingerprints.
 *
 * The flow tracker keys flows by 5-tuple + steering mark, feeds raw IP-packet
 * bytes to nDPI (which slices past IP/L4 headers itself), and caches results
 * per flow so repeated packets of the same flow are classified once.
 */

#ifdef NFTMC_DPI_NDPI
#include <ndpi_api.h>
#endif

typedef struct {
    char app_proto[64];   /* nDPI-detected protocol: "http", "tls", "dns", … */
    int   proto_id;       /* nDPI internal protocol id */
    int   confidence;     /* 0-100 detection confidence */
    char  ja3[64];        /* TLS JA3 fingerprint (empty when not TLS) */
    char  sni[256];       /* TLS Server Name Indication (empty when not TLS) */
    char  http_host[256]; /* HTTP Host header (empty when not HTTP) */
    char  dns_query[256]; /* DNS query name (empty when not DNS) */
    long long first_seen_ms;   /* monotonic ms when flow first classified */
    long long last_seen_ms;    /* monotonic ms when flow last classified */
    unsigned long long packet_count; /* packets classified for this flow */
} dpi_flow_info_t;

/* Opaque per-flow nDPI tracking context. */
typedef struct ndpi_flow_ctx ndpi_flow_ctx_t;

/* Initialize the nDPI detection library. Returns 0 on success, -1 on failure
   (err filled). Must be called before any ndpi_flow_* call. */
int ndpi_flow_init(char *err, size_t errcap);

/* Free the nDPI detection library and all tracked flows. */
void ndpi_flow_fini(void);

/* Classify a packet's application protocol.
 *
 * `packet` points at the start of the IP packet (as delivered by NFQUEUE);
 * `pkt_len` is its length. `mark` is the DPI steering mark (from NFQA_MARK)
 * used to key the flow context.
 *
 * Returns 0 when classification succeeded (info filled), -1 when the packet
 * could not be classified (e.g. not enough payload, unsupported L4 protocol);
 * in that case info is zeroed. A flow already classified returns its cached
 * result without re-running nDPI.
 */
int ndpi_flow_classify(const unsigned char *packet, size_t pkt_len,
                       unsigned long long mark,
                       dpi_flow_info_t *info);

/* Return the number of currently tracked flows (diagnostics/tests). */
int ndpi_flow_count(void);

/* Return the number of packets classified (diagnostics/tests). */
unsigned long long ndpi_flow_packets_classified(void);

#endif /* NFTMC_DPI_FLOW_H */
