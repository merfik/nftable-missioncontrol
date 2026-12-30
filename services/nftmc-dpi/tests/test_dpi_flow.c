/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the nDPI application detection flow tracker (ROADMAP-2.0
 * Milestone 3). Pure logic + nDPI library — no kernel, no DB. Only compiled
 * when -DENABLE_NDPI=ON (NFTMC_DPI_NDPI). */
#ifdef NFTMC_DPI_NDPI
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "dpi_flow.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

/* ---------- IPv4 TCP packet builder ---------- */

/* Build a minimal IPv4 + TCP packet. Returns total length. */
static size_t build_ipv4_tcp(uint8_t *out, size_t cap,
                             uint32_t src_ip, uint32_t dst_ip,
                             uint16_t src_port, uint16_t dst_port,
                             const uint8_t *payload, size_t plen) {
    (void)cap;
    struct iphdr iph;
    struct tcphdr tcph;
    memset(&iph, 0, sizeof(iph));
    memset(&tcph, 0, sizeof(tcph));

    iph.ihl = 5;
    iph.version = 4;
    iph.tot_len = htons((uint16_t)(20 + 20 + plen));
    iph.ttl = 64;
    iph.protocol = IPPROTO_TCP;
    iph.saddr = htonl(src_ip);
    iph.daddr = htonl(dst_ip);

    tcph.source = htons(src_port);
    tcph.dest = htons(dst_port);
    tcph.doff = 5; /* 20 bytes */

    size_t off = 0;
    memcpy(out + off, &iph, 20); off += 20;
    memcpy(out + off, &tcph, 20); off += 20;
    if (payload && plen) {
        memcpy(out + off, payload, plen); off += plen;
    }
    return off;
}

int main(void) {
    char err[256];

    /* ---------- init ---------- */
    check(ndpi_flow_init(err, sizeof(err)) == 0, "nDPI init succeeds");
    check(ndpi_flow_count() == 0, "flow count starts at 0");

    /* ---------- classify an IPv4 TCP packet ---------- */
    uint8_t pkt1[256];
    size_t n1 = build_ipv4_tcp(pkt1, sizeof(pkt1),
                               0x0A000001, 0x0A000002, /* 10.0.0.1 -> 10.0.0.2 */
                               12345, 80,
                               (const uint8_t *)"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 43);
    dpi_flow_info_t info1;
    check(ndpi_flow_classify(pkt1, n1, 0x01000001, &info1) == 0, "IPv4/TCP classifies");
    check(info1.packet_count == 1, "first packet count is 1");
    if (info1.packet_count == 1) {
        check(info1.first_seen_ms > 0, "first_seen set");
        check(info1.last_seen_ms >= info1.first_seen_ms, "last_seen >= first_seen");
    }

    /* Same flow again: cache hit */
    dpi_flow_info_t info1b;
    check(ndpi_flow_classify(pkt1, n1, 0x01000001, &info1b) == 0, "cached flow classifies");
    check(info1b.packet_count == 2, "cached flow packet count is 2");
    check(strcmp(info1b.app_proto, info1.app_proto) == 0, "cached flow same app_proto");

    /* Different flow: new entry */
    uint8_t pkt2[256];
    size_t n2 = build_ipv4_tcp(pkt2, sizeof(pkt2),
                               0x0A000003, 0x0A000004, /* 10.0.0.3 -> 10.0.0.4 */
                               54321, 443,
                               (const uint8_t *)"SSH-2.0-OpenSSH_8.2\r\n", 23);
    dpi_flow_info_t info2;
    check(ndpi_flow_classify(pkt2, n2, 0x01000002, &info2) == 0, "second flow classifies");
    check(info2.packet_count == 1, "second flow count is 1");
    check(ndpi_flow_count() >= 2, "flow count >= 2");

    /* ---------- cleanup ---------- */
    ndpi_flow_fini();
    check(ndpi_flow_count() == 0, "flow count is 0 after fini");

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}

#endif /* NFTMC_DPI_NDPI */
