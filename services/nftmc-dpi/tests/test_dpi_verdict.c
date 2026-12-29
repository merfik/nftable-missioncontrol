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

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
