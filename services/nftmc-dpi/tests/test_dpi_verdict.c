/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the verdict matcher + flow parsing (ROADMAP-2.0 Milestone
 * 2). Pure logic — no kernel, no DB. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dissect.h"
#include "verdict.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static json_value_t *parse(const char *s) {
    char *err = NULL;
    json_value_t *j = json_parse(s, strlen(s), &err);
    free(err);
    return j;
}

/* Entry with the given statements array (JSON text). */
static json_value_t *entry(const char *statements_json) {
    char buf[2048];
    snprintf(buf, sizeof(buf),
             "{\"mark\":\"0x01000000\",\"rule_id\":42,\"table\":\"filter\","
             "\"chain\":\"pre\",\"chain_id\":1,\"statements\":%s}",
             statements_json);
    return parse(buf);
}

static dpi_flow_t flow_v4(const char *src, const char *dst) {
    dpi_flow_t f;
    memset(&f, 0, sizeof(f));
    f.proto = 6;
    inet_pton(AF_INET, src, &f.src);
    inet_pton(AF_INET, dst, &f.dst);
    f.sport = 51514;
    f.dport = 443;
    return f;
}

int main(void) {
    /* ---------- flow parsing: IPv4 + TCP ---------- */
    {
        uint8_t pkt[60] = { 0 };
        pkt[0] = 0x45;                 /* v4, ihl 20 */
        pkt[9] = 6;                    /* TCP */
        pkt[12] = 198; pkt[13] = 51; pkt[14] = 100; pkt[15] = 23;  /* src */
        pkt[16] = 203; pkt[17] = 0; pkt[18] = 113; pkt[19] = 5;    /* dst */
        pkt[20] = 0xC0; pkt[21] = 0x0A; /* sport 49162 */
        pkt[22] = 0x01; pkt[23] = 0xBB; /* dport 443 */
        dpi_flow_t f;
        check(dpi_flow_from_packet(pkt, sizeof(pkt), &f) == 0, "ipv4/tcp parsed");
        check(!f.is_ipv6 && f.proto == 6, "v4 + tcp");
        check(f.src[0] == 198 && f.src[3] == 23, "src bytes");
        check(f.sport == 49162 && f.dport == 443, "ports");
        char txt[46];
        check(strcmp(dpi_flow_src_text(&f, txt, sizeof(txt)), "198.51.100.23") == 0,
              "src text");

        uint8_t shortpkt[10] = { 0x45 };
        check(dpi_flow_from_packet(shortpkt, sizeof(shortpkt), &f) == -1,
              "short ipv4 rejected");
        pkt[0] = 0x44; /* ihl 16 < 20 */
        check(dpi_flow_from_packet(pkt, sizeof(pkt), &f) == -1, "bad ihl rejected");
    }

    /* ---------- flow parsing: IPv6 + UDP ---------- */
    {
        uint8_t pkt[64] = { 0 };
        pkt[0] = 0x60;                 /* v6 */
        pkt[6] = 17;                   /* UDP */
        for (int i = 0; i < 16; i++) pkt[8 + i] = (uint8_t)(0x20 + i);   /* src */
        for (int i = 0; i < 16; i++) pkt[24 + i] = (uint8_t)(0x40 + i);  /* dst */
        pkt[40] = 0x14; pkt[41] = 0xE9; /* sport 5353 */
        pkt[42] = 0x00; pkt[43] = 0x35; /* dport 53 */
        dpi_flow_t f;
        check(dpi_flow_from_packet(pkt, sizeof(pkt), &f) == 0, "ipv6/udp parsed");
        check(f.is_ipv6 && f.proto == 17, "v6 + udp");
        check(f.sport == 5353 && f.dport == 53, "udp ports");
        char txt[46];
        dpi_flow_src_text(&f, txt, sizeof(txt));
        check(strstr(txt, "2021:") == txt, "v6 src text");
    }

    /* ---------- verdict: quarantine on l7 match ---------- */
    {
        dpi_flow_t f = flow_v4("198.51.100.23", "203.0.113.5");
        http_info_t h;
        memset(&h, 0, sizeof(h));
        h.valid = 1;
        strcpy(h.host, "evil.example");
        strcpy(h.method, "GET");
        strcpy(h.uri, "/");

        json_value_t *e = entry(
            "[{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
            "\"op\":\"==\",\"value\":\"evil.example\"},"
            "{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
            "\"set\":\"quarantine_hosts\"}]");
        dpi_verdict_t v;
        char err[256];
        check(dpi_verdict_match(e, &f, NULL, &h, NULL, 3600, &v, err,
                                sizeof(err)) == 0, "match runs");
        check(v.action == DPI_VERDICT_DROP && v.quarantine, "drop + event");
        check(strcmp(v.quarantine_ip, "198.51.100.23") == 0, "quarantine ip");
        check(v.quarantine_timeout == 3600, "quarantine timeout");

        /* non-matching host => allow */
        strcpy(h.host, "good.example");
        check(dpi_verdict_match(e, &f, NULL, &h, NULL, 3600, &v, err,
                                sizeof(err)) == 0, "non-match runs");
        check(v.action == DPI_VERDICT_ALLOW && !v.quarantine, "non-match allows");
        json_free(e);
    }

    /* ---------- verdict: regex ops, AND semantics ---------- */
    {
        dpi_flow_t f = flow_v4("10.0.0.8", "10.0.0.1");
        http_info_t h;
        memset(&h, 0, sizeof(h));
        h.valid = 1;
        strcpy(h.host, "bad.evil.example");
        strcpy(h.uri, "/admin/x");

        json_value_t *e = entry(
            "[{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
            "\"op\":\"=~\",\"value_regex\":\"^bad\\\\.\"},"
            "{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"uri\","
            "\"op\":\"=~\",\"value_regex\":\"^/admin\"},"
            "{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
            "\"set\":\"q\"}]");
        dpi_verdict_t v;
        char err[256];
        check(dpi_verdict_match(e, &f, NULL, &h, NULL, 60, &v, err,
                                sizeof(err)) == 0, "AND match runs");
        check(v.action == DPI_VERDICT_DROP, "both regex matches => drop");

        strcpy(h.uri, "/public"); /* second condition fails */
        dpi_verdict_match(e, &f, NULL, &h, NULL, 60, &v, err, sizeof(err));
        check(v.action == DPI_VERDICT_ALLOW, "AND: one failure => allow");

        /* != op */
        json_value_t *e2 = entry(
            "[{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
            "\"op\":\"!=\",\"value\":\"good.example\"},"
            "{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
            "\"set\":\"q\"}]");
        strcpy(h.host, "other.example");
        dpi_verdict_match(e2, &f, NULL, &h, NULL, 60, &v, err, sizeof(err));
        check(v.action == DPI_VERDICT_DROP, "!= matches when different");
        strcpy(h.host, "good.example");
        dpi_verdict_match(e2, &f, NULL, &h, NULL, 60, &v, err, sizeof(err));
        check(v.action == DPI_VERDICT_ALLOW, "!= fails when equal");
        json_free(e);
        json_free(e2);
    }

    /* ---------- verdict: protocol not dissected => allow ---------- */
    {
        dpi_flow_t f = flow_v4("10.0.0.8", "10.0.0.1");
        json_value_t *e = entry(
            "[{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
            "\"op\":\"==\",\"value\":\"x\"},"
            "{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
            "\"set\":\"q\"}]");
        dpi_verdict_t v;
        char err[256];
        check(dpi_verdict_match(e, &f, NULL, NULL, NULL, 60, &v, err,
                                sizeof(err)) == 0, "no-http runs");
        check(v.action == DPI_VERDICT_ALLOW, "undissected protocol allows");
        json_free(e);
    }

    /* ---------- verdict: mark action + tls metadata capture ---------- */
    {
        dpi_flow_t f = flow_v4("10.0.0.9", "10.0.0.1");
        tls_info_t t;
        memset(&t, 0, sizeof(t));
        t.valid = 1;
        strcpy(t.sni, "suspicious.example");
        strcpy(t.alpn, "h2");
        strcpy(t.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");

        json_value_t *e = entry(
            "[{\"type\":\"tls_inspect\",\"mode\":\"inspect\"},"
            "{\"type\":\"l7_match\",\"protocol\":\"tls\",\"field\":\"sni\","
            "\"op\":\"=~\",\"value_regex\":\"suspicious\"},"
            "{\"type\":\"quarantine\",\"target\":\"flow\",\"action\":\"mark\","
            "\"set\":\"q\"}]");
        dpi_verdict_t v;
        char err[256];
        check(dpi_verdict_match(e, &f, &t, NULL, NULL, 120, &v, err,
                                sizeof(err)) == 0, "tls entry runs");
        check(v.action == DPI_VERDICT_MARK && v.quarantine, "mark + event");
        check(v.tls_seen && strcmp(v.sni, "suspicious.example") == 0 &&
                  strcmp(v.ja4, t.ja4) == 0, "tls metadata captured");

        /* bypass mode: no capture */
        json_value_t *e2 = entry(
            "[{\"type\":\"tls_inspect\",\"mode\":\"bypass\"},"
            "{\"type\":\"accept\"}]");
        dpi_verdict_match(e2, &f, &t, NULL, NULL, 120, &v, err, sizeof(err));
        check(!v.tls_seen, "bypass skips capture");
        json_free(e);
        json_free(e2);
    }

    /* ---------- verdict: dns ---------- */
    {
        dpi_flow_t f;
        memset(&f, 0, sizeof(f));
        f.proto = 17;
        inet_pton(AF_INET, "10.0.0.53", &f.src);
        f.dport = 53;
        dns_info_t d;
        memset(&d, 0, sizeof(d));
        d.valid = 1;
        strcpy(d.qname, "c2.example.com");
        json_value_t *e = entry(
            "[{\"type\":\"l7_match\",\"protocol\":\"dns\",\"field\":\"qname\","
            "\"op\":\"==\",\"value\":\"c2.example.com\"},"
            "{\"type\":\"quarantine\",\"target\":\"host\",\"action\":\"drop\","
            "\"set\":\"q\"}]");
        dpi_verdict_t v;
        char err[256];
        check(dpi_verdict_match(e, &f, NULL, NULL, &d, 60, &v, err,
                                sizeof(err)) == 0, "dns entry runs");
        check(v.action == DPI_VERDICT_DROP, "dns match drops");
        json_free(e);
    }

    /* ---------- verdict: malformed entries ---------- */
    {
        dpi_flow_t f = flow_v4("10.0.0.8", "10.0.0.1");
        dpi_verdict_t v;
        char err[256];
        check(dpi_verdict_match(NULL, &f, NULL, NULL, NULL, 60, &v, err,
                                sizeof(err)) == -1, "NULL entry rejected");
        json_value_t *e = parse("{\"statements\":\"nope\"}");
        check(dpi_verdict_match(e, &f, NULL, NULL, NULL, 60, &v, err,
                                sizeof(err)) == 0, "non-array statements: nothing to do");
        json_free(e);
        e = entry("[{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\"}]");
        check(dpi_verdict_match(e, &f, NULL, NULL, NULL, 60, &v, err,
                                sizeof(err)) == -1, "l7_match missing op rejected");
        json_free(e);
    }

    /* ---------- L4 payload extraction (the NFQUEUE -> dissector boundary) ----------
     * The NFQUEUE packet body starts at the IP header, but dissectors parse
     * L4 payloads. These checks guard the slicing that feeds TLS/HTTP/DNS. */
    {
        const char *req = "GET /c2 HTTP/1.1\r\nHost: evil.example\r\nUser-Agent: lab\r\n\r\n";
        size_t rlen = strlen(req);
        uint8_t pkt[512];
        memset(pkt, 0, sizeof(pkt));
        /* IPv4 header (IHL 20) + TCP header with 4 option bytes (data offset 32) */
        pkt[0] = 0x45; pkt[2] = (uint8_t)((40 + rlen) >> 8); pkt[3] = (uint8_t)(40 + rlen);
        pkt[9] = 6;
        pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 9;
        pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 8;
        size_t l4 = 20;
        pkt[l4] = 0x30; pkt[l4 + 1] = 0x39;   /* sport 12345 */
        pkt[l4 + 2] = 0x00; pkt[l4 + 3] = 80; /* dport 80 */
        pkt[l4 + 12] = 0x80;                  /* data offset = 32 bytes */
        memcpy(pkt + 52, req, rlen);
        size_t plen = 52 + rlen;

        dpi_flow_t f;
        check(dpi_flow_from_packet(pkt, plen, &f) == 0, "packet with tcp options: flow ok");
        const uint8_t *l7 = NULL;
        size_t l7_len = 0;
        check(dpi_flow_l7_payload(pkt, plen, &f, &l7, &l7_len) == 0,
              "l7 slice extracted");
        check(l7 == pkt + 52 && l7_len == rlen, "l7 slice skips ip + tcp options");
        http_info_t hi;
        check(dissect_http1_request(l7, l7_len, &hi) == 0 &&
              strcmp(hi.host, "evil.example") == 0, "http dissected from l7 slice");
        http_info_t bad;
        check(dissect_http1_request(pkt, plen, &bad) != 0,
              "ip header start is NOT an http request (regression guard)");

        /* Full packet -> flow -> l7 -> dissect -> verdict pipeline */
        json_value_t *e = entry(
            "[{\"type\":\"l7_match\",\"protocol\":\"http\",\"field\":\"host\","
            "\"op\":\"==\",\"value\":\"evil.example\"},"
            "{\"type\":\"quarantine\",\"target\":\"src\",\"action\":\"drop\"}]");
        dpi_verdict_t v;
        char verr[128];
        check(dpi_verdict_match(e, &f, NULL, &hi, NULL, 120, &v, verr,
                                sizeof(verr)) == 0 && v.action == DPI_VERDICT_DROP &&
              v.quarantine && strcmp(v.quarantine_ip, "10.0.0.9") == 0,
              "sliced packet quarantines flow source");
        json_free(e);

        /* Truncated / malformed transport headers rejected without OOB */
        uint8_t tcp_short[26] = { 0x45 };
        tcp_short[9] = 6;
        dpi_flow_t tf = f;
        check(dpi_flow_l7_payload(tcp_short, sizeof(tcp_short), &tf,
                                  &l7, &l7_len) == -1, "short tcp header rejected");
        uint8_t bad_doff[40] = { 0x45 };
        bad_doff[9] = 6;
        bad_doff[20 + 12] = 0x10; /* doff 16 < 20 */
        check(dpi_flow_l7_payload(bad_doff, sizeof(bad_doff), &tf,
                                  &l7, &l7_len) == -1, "doff < 20 rejected");
        bad_doff[20 + 12] = 0xF0; /* doff 60 beyond 40-byte packet */
        check(dpi_flow_l7_payload(bad_doff, sizeof(bad_doff), &tf,
                                  &l7, &l7_len) == -1, "doff beyond packet rejected");

        /* IPv4 + UDP DNS query */
        uint8_t dq[] = { 0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00,
                         0x00,0x00, 0x00,0x00,
                         2,'c','2', 7,'e','x','a','m','p','l','e',
                         3,'c','o','m', 0, 0x00,0x01, 0x00,0x01 };
        uint8_t upkt[128];
        memset(upkt, 0, sizeof(upkt));
        upkt[0] = 0x45; upkt[9] = 17;
        upkt[12] = 10; upkt[15] = 9;
        size_t udp_off = 20 + 8;
        memcpy(upkt + udp_off, dq, sizeof(dq));
        size_t ulen = udp_off + sizeof(dq);
        dpi_flow_t uf;
        check(dpi_flow_from_packet(upkt, ulen, &uf) == 0 && uf.proto == 17,
              "udp flow parsed");
        check(dpi_flow_l7_payload(upkt, ulen, &uf, &l7, &l7_len) == 0 &&
              l7 == upkt + 28 && l7_len == sizeof(dq), "udp l7 slice offset");
        dns_info_t di;
        check(dissect_dns_query(l7, l7_len, &di) == 0 &&
              strcmp(di.qname, "c2.example.com") == 0, "dns dissected from l7 slice");

        /* IPv6 with hop-by-hop extension header + TCP */
        uint8_t p6[160];
        memset(p6, 0, sizeof(p6));
        p6[0] = 0x60; p6[6] = 0; /* next header: hop-by-hop */
        p6[40] = 6; p6[41] = 0;  /* Hdr Ext Len 0 -> 8 bytes total, then TCP */
        p6[48] = 0x30; p6[49] = 0x39; /* sport 12345 */
        p6[50] = 0x01; p6[51] = 0xbb; /* dport 443 */
        p6[48 + 12] = 0x50;      /* tcp data offset 20 */
        memcpy(p6 + 48 + 20, req, rlen);
        size_t p6len = 48 + 20 + rlen;
        dpi_flow_t f6;
        check(dpi_flow_from_packet(p6, p6len, &f6) == 0 &&
              f6.proto == 6 && f6.sport == 12345 && f6.dport == 443,
              "v6 ext flow parsed (ports past ext header)");
        check(dpi_flow_l7_payload(p6, p6len, &f6, &l7, &l7_len) == 0 &&
              l7 == p6 + 68 && l7_len == rlen, "v6 ext l7 slice skips ext header");

        check(dpi_flow_l7_payload(NULL, 10, &f, &l7, &l7_len) == -1, "NULL pkt");
        check(dpi_flow_l7_payload(pkt, plen, NULL, &l7, &l7_len) == -1, "NULL flow");
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
