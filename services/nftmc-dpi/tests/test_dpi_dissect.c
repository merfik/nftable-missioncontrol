/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the plaintext/metadata dissectors (ROADMAP-2.0 Milestone 2).
 * Pure parsing — no kernel, no DB. The JA4 vector is the worked example from
 * the FoxIO specification (technical_details/JA4.md). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dissect.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

/* ---------- ClientHello builder ---------- */

typedef struct {
    uint16_t type;
    const uint8_t *data;
    size_t dlen;
} ext_t;

static void put16(uint8_t *b, size_t *o, uint16_t v) {
    b[(*o)++] = (uint8_t)(v >> 8);
    b[(*o)++] = (uint8_t)(v & 0xff);
}

/* Assemble record + handshake + ClientHello. Returns 0 on success. */
static int build_ch(uint8_t *out, size_t cap, size_t *outlen,
                    const uint16_t *ciphers, size_t nc,
                    const ext_t *exts, size_t ne, uint16_t cver) {
    uint8_t body[8192];
    size_t b = 0;
    if (b + 34 + 1 + 2 + nc * 2 + 1 + 1 + 2 > sizeof(body)) return -1;
    put16(body, &b, cver);
    for (int i = 0; i < 32; i++) body[b++] = 0xAB; /* random */
    body[b++] = 0;                                 /* session_id: empty */
    put16(body, &b, (uint16_t)(nc * 2));
    for (size_t i = 0; i < nc; i++) put16(body, &b, ciphers[i]);
    body[b++] = 1; body[b++] = 0;                  /* compression: null */

    /* extension block */
    uint8_t extblk[8192];
    size_t eb = 0;
    for (size_t i = 0; i < ne; i++) {
        if (eb + 4 + exts[i].dlen > sizeof(extblk)) return -1;
        put16(extblk, &eb, exts[i].type);
        put16(extblk, &eb, (uint16_t)exts[i].dlen);
        memcpy(extblk + eb, exts[i].data, exts[i].dlen);
        eb += exts[i].dlen;
    }
    put16(body, &b, (uint16_t)eb);
    if (b + eb > sizeof(body)) return -1;
    memcpy(body + b, extblk, eb);
    b += eb;

    /* wrap: handshake header + TLS record */
    size_t need = 5 + 4 + b;
    if (need > cap) return -1;
    /* RFC 8446 §5.1: content_type(1), legacy_record_version(2), length(2). */
    out[0] = 0x16; /* handshake */
    out[1] = 0x03; out[2] = 0x01; /* legacy_record_version: TLS 1.0 */
    out[3] = (uint8_t)((4 + b) >> 8);
    out[4] = (uint8_t)((4 + b) & 0xff);
    size_t h = 5;
    out[h++] = 0x01; /* ClientHello */
    out[h++] = (uint8_t)((b >> 16) & 0xff);
    out[h++] = (uint8_t)((b >> 8) & 0xff);
    out[h++] = (uint8_t)(b & 0xff);
    memcpy(out + h, body, b);
    *outlen = need;
    return 0;
}

/* ---------- fixtures ---------- */

/* The FoxIO spec example:
   JA4 = t13d1516h2_8daaf6152771_e5627efa2ab1 */
static const uint16_t SPEC_CIPHERS[] = {
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
    0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
};

static uint8_t mk_sni(const char *host, uint8_t *buf, size_t cap) {
    size_t hlen = strlen(host);
    if (2 + 3 + hlen > cap) return 0;
    size_t o = 0;
    put16(buf, &o, (uint16_t)(3 + hlen));      /* server_name_list len */
    buf[o++] = 0x00;                            /* host_name */
    put16(buf, &o, (uint16_t)hlen);
    memcpy(buf + o, host, hlen);
    o += hlen;
    return (uint8_t)o;
}

/* protocol_name_list with a single value: [2-byte list len][1-byte len][val] */
static uint8_t mk_alpn(const uint8_t *val, size_t n, uint8_t *buf, size_t cap) {
    if (2 + 1 + n > cap) return 0;
    size_t o = 0;
    put16(buf, &o, (uint16_t)(1 + n));
    buf[o++] = (uint8_t)n;
    memcpy(buf + o, val, n);
    o += n;
    return (uint8_t)o;
}

static uint8_t mk_supvers(const uint16_t *vers, size_t n, uint8_t *buf) {
    size_t o = 0;
    buf[o++] = (uint8_t)(n * 2);
    for (size_t i = 0; i < n; i++) put16(buf, &o, vers[i]);
    return (uint8_t)o;
}

static uint8_t mk_sigalgs(const uint16_t *alg, size_t n, uint8_t *buf, size_t cap) {
    if (2 + n * 2 > cap) return 0;
    size_t o = 0;
    put16(buf, &o, (uint16_t)(n * 2));
    for (size_t i = 0; i < n; i++) put16(buf, &o, alg[i]);
    return (uint8_t)o;
}

int main(void) {
    uint8_t buf[16384];
    size_t blen = 0;
    tls_info_t tls;
    char snidata[300], alpndata[80], svdata[16], sigdata[64];

    const uint16_t SPEC_SIGALGS[] = {
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    };
    const uint16_t TLS13[] = { 0x0304 };

    size_t sni_len = mk_sni("example.com", (uint8_t *)snidata, sizeof(snidata));
    size_t alpn_len = mk_alpn((const uint8_t *)"h2", 2, (uint8_t *)alpndata,
                              sizeof(alpndata));
    size_t sv_len = mk_supvers(TLS13, 1, (uint8_t *)svdata);
    size_t sig_len = mk_sigalgs(SPEC_SIGALGS, 8, (uint8_t *)sigdata,
                                sizeof(sigdata));
    check(sni_len && alpn_len && sv_len && sig_len, "fixtures built");

    /* Spec extension order: 001b,0000,0033,0010,4469,0017,002d,000d,0005,
       0023,0012,002b,ff01,000b,000a,0015 */
    ext_t spec_exts[16];
    size_t ei = 0;
    spec_exts[ei++] = (ext_t){ 0x001b, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x0000, (uint8_t *)snidata, sni_len };
    spec_exts[ei++] = (ext_t){ 0x0033, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x0010, (uint8_t *)alpndata, alpn_len };
    spec_exts[ei++] = (ext_t){ 0x4469, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x0017, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x002d, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x000d, (uint8_t *)sigdata, sig_len };
    spec_exts[ei++] = (ext_t){ 0x0005, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x0023, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x0012, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x002b, (uint8_t *)svdata, sv_len };
    spec_exts[ei++] = (ext_t){ 0xff01, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x000b, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x000a, NULL, 0 };
    spec_exts[ei++] = (ext_t){ 0x0015, NULL, 0 };

    /* ---------- the spec vector ---------- */
    check(build_ch(buf, sizeof(buf), &blen, SPEC_CIPHERS,
                   sizeof(SPEC_CIPHERS) / sizeof(SPEC_CIPHERS[0]),
                   spec_exts, 16, 0x0303) == 0, "spec ClientHello built");
    check(dissect_tls_clienthello(buf, blen, &tls) == 0, "spec ClientHello dissected");
    if (tls.valid) {
        check(strcmp(tls.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1") == 0,
              "JA4 matches the FoxIO spec example");
        check(strcmp(tls.sni, "example.com") == 0, "SNI extracted");
        check(strcmp(tls.alpn, "h2") == 0, "ALPN extracted");
        check(tls.version == 0x0304, "version from supported_versions");
        check(tls.cipher_count == 15, "cipher count");
        check(tls.ext_count == 16, "extension count");
    }

    /* ---------- GREASE is ignored ---------- */
    {
        uint16_t ciph2[17];
        memcpy(ciph2, SPEC_CIPHERS, sizeof(SPEC_CIPHERS));
        ciph2[15] = 0x1a1a; /* GREASE cipher */
        ciph2[16] = 0xeaea;
        ext_t exts2[18];
        memcpy(exts2, spec_exts, sizeof(spec_exts));
        exts2[16] = (ext_t){ 0x2a2a, NULL, 0 }; /* GREASE extension */
        exts2[17] = (ext_t){ 0x3a3a, NULL, 0 }; /* GREASE extension */
        size_t l2 = 0;
        check(build_ch(buf, sizeof(buf), &l2, ciph2, 17, exts2, 18, 0x0303) == 0,
              "GREASE ClientHello built");
        tls_info_t t2;
        check(dissect_tls_clienthello(buf, l2, &t2) == 0, "GREASE dissected");
        if (t2.valid) {
            check(strcmp(t2.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1") == 0,
                  "GREASE values do not change the fingerprint");
            check(t2.cipher_count == 15 && t2.ext_count == 16,
                  "GREASE excluded from counts");
        }
    }

    /* ---------- no SNI => 'i'; no ALPN => '00' ---------- */
    {
        ext_t exts3[15];
        size_t e = 0;
        for (size_t i = 0; i < 16; i++) {
            if (spec_exts[i].type == 0x0000 || spec_exts[i].type == 0x0010)
                continue;
            exts3[e++] = spec_exts[i];
        }
        size_t l3 = 0;
        check(build_ch(buf, sizeof(buf), &l3, SPEC_CIPHERS, 15, exts3, e, 0x0303) == 0,
              "no-SNI/no-ALPN ClientHello built");
        tls_info_t t3;
        check(dissect_tls_clienthello(buf, l3, &t3) == 0, "dissected");
        if (t3.valid) {
            check(t3.ja4[0] == 't' && t3.ja4[3] == 'i', "no SNI => 'i'");
            check(strstr(t3.ja4, "h2") == NULL, "no ALPN => no h2");
            check(t3.sni[0] == '\0' && t3.alpn[0] == '\0', "SNI/ALPN empty");
            check(t3.ext_count == 14, "extension count without SNI/ALPN");
        }
    }

    /* ---------- TLS 1.2 (version from client_version) ---------- */
    {
        ext_t exts4[15];
        size_t e = 0;
        for (size_t i = 0; i < 16; i++) {
            if (spec_exts[i].type == 0x002b) continue; /* drop supported_versions */
            exts4[e++] = spec_exts[i];
        }
        size_t l4 = 0;
        check(build_ch(buf, sizeof(buf), &l4, SPEC_CIPHERS, 15, exts4, e, 0x0303) == 0,
              "TLS1.2 ClientHello built");
        tls_info_t t4;
        check(dissect_tls_clienthello(buf, l4, &t4) == 0, "TLS1.2 dissected");
        if (t4.valid) {
            check(t4.version == 0x0303, "version from client_version");
            check(t4.ja4[0] == 't' && t4.ja4[1] == '1' && t4.ja4[2] == '2',
                  "JA4 version 12");
        }
    }

    /* ---------- ALPN two-character rules ---------- */
    {
        static const struct { const char *proto; const char *want; } cases[] = {
            { "http/1.1", "h1" },
            { "x", "xx" },
            { "h2", "h2" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ext_t exts5[1];
            uint8_t ab[16];
            size_t al = mk_alpn((const uint8_t *)cases[i].proto,
                                strlen(cases[i].proto), ab, sizeof(ab));
            exts5[0] = (ext_t){ 0x0010, ab, al };
            size_t l5 = 0;
            check(build_ch(buf, sizeof(buf), &l5, SPEC_CIPHERS, 15, exts5, 1,
                           0x0303) == 0, "ALPN case built");
            tls_info_t t5;
            check(dissect_tls_clienthello(buf, l5, &t5) == 0, "ALPN case dissected");
            if (t5.valid) {
                /* ja4_a ends with the two ALPN characters before the first _ */
                const char *us = strchr(t5.ja4, '_');
                check(us && us >= t5.ja4 + 6 && strncmp(us - 2, cases[i].want, 2) == 0,
                      "ALPN two-char rule");
            }
        }
        /* non-alphanumeric first byte => hex representation */
        uint8_t weird[2] = { 0x20, 0x61 };
        ext_t exts6[1];
        uint8_t ab[16];
        size_t al = mk_alpn(weird, 2, ab, sizeof(ab));
        exts6[0] = (ext_t){ 0x0010, ab, al };
        size_t l6 = 0;
        check(build_ch(buf, sizeof(buf), &l6, SPEC_CIPHERS, 15, exts6, 1, 0x0303) == 0,
              "weird ALPN built");
        tls_info_t t6;
        check(dissect_tls_clienthello(buf, l6, &t6) == 0, "weird ALPN dissected");
        if (t6.valid) {
            const char *us = strchr(t6.ja4, '_');
            check(us && strncmp(us - 2, "21", 2) == 0,
                  "non-alphanumeric ALPN => hex chars (spec: 0x20 0x61 => 21)");
        }
    }

    /* ---------- malformed TLS ---------- */
    {
        tls_info_t t;
        uint8_t bad[64] = { 0 };
        check(dissect_tls_clienthello(bad, sizeof(bad), &t) == -1, "empty rejected");
        bad[0] = 0x17; /* application_data */
        check(dissect_tls_clienthello(bad, 5, &t) == -1, "wrong content type rejected");
        size_t l = 0;
        build_ch(buf, sizeof(buf), &l, SPEC_CIPHERS, 15, spec_exts, 16, 0x0303);
        buf[5] = 0x02; /* ServerHello */
        check(dissect_tls_clienthello(buf, l, &t) == -1, "wrong handshake type rejected");
        buf[5] = 0x01;
        check(dissect_tls_clienthello(buf, l - 10, &t) == -1, "truncated record rejected");

        /* Regression: real TLS record header (0x0301 version + length at [3..4])
         * where declared record length is smaller than handshake length. */
        build_ch(buf, sizeof(buf), &l, SPEC_CIPHERS, 15, spec_exts, 16, 0x0303);
        buf[3] = 0x03; buf[4] = 0x01; /* pretend length is 0x0301 = 769 */
        check(dissect_tls_clienthello(buf, l, &t) == -1,
              "declared record length shorter than handshake rejected");
    }

    /* ---------- realistic large TLS 1.3 ClientHello (> 769 bytes record) ---------- */
    {
        /* Modern OpenSSL/Chrome ClientHellos carry a multi-hundred-byte
         * key_share (X25519 + secp256r1 + post-quantum / large groups) and
         * exceed 769 bytes on the wire with legacy_record_version 0x0301. */
        uint8_t big_sni[64];
        size_t bsni_len = mk_sni("quarantine.m2lab.test", big_sni, sizeof(big_sni));
        uint8_t ks[1204];
        ks[0] = 0x04; ks[1] = 0xb0; /* client_shares vector len = 1200 */
        ks[2] = 0x00; ks[3] = 0x1d; /* group x25519 */
        ks[4] = 0x04; ks[5] = 0x9c; /* key_exchange len = 1180 */
        for (size_t i = 6; i < sizeof(ks); i++) ks[i] = (uint8_t)(i & 0x3f);
        ext_t big_exts[3];
        big_exts[0] = (ext_t){ 0x0000, big_sni, bsni_len };
        big_exts[1] = (ext_t){ 0x0033, ks, sizeof(ks) };
        big_exts[2] = (ext_t){ 0x002b, (uint8_t *)svdata, sv_len };

        size_t bl = 0;
        check(build_ch(buf, sizeof(buf), &bl, SPEC_CIPHERS, 15, big_exts, 3, 0x0303) == 0,
              "large ClientHello built");
        check(bl > 769 + 5, "large ClientHello record exceeds 769 bytes");
        check(buf[1] == 0x03 && buf[2] == 0x01, "legacy_record_version is 0x0301");
        check(dissect_tls_clienthello(buf, bl, &tls) == 0,
              "large (>769B) TLS 1.3 ClientHello dissected");
        if (tls.valid) {
            check(strcmp(tls.sni, "quarantine.m2lab.test") == 0,
                  "large ClientHello SNI extracted");
            check(tls.version == 0x0304, "large ClientHello version 1.3");
        }

        /* Tampering the declared record length to 0x0301 must reject even
         * when the full bytes are present in the packet buffer. */
        buf[3] = 0x03; buf[4] = 0x01;
        check(dissect_tls_clienthello(buf, bl, &tls) == -1,
              "real-header ClientHello with mismatched record length rejected");
    }

    /* ---------- HTTP/1.1 ---------- */
    {
        http_info_t h;
        static const char req[] =
            "GET /index.html HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "User-Agent: test-agent/1.0\r\n"
            "Accept: */*\r\n"
            "\r\n";
        check(dissect_http1_request((const uint8_t *)req, strlen(req), &h) == 0,
              "HTTP request dissected");
        if (h.valid) {
            check(strcmp(h.method, "GET") == 0, "method");
            check(strcmp(h.uri, "/index.html") == 0, "uri");
            check(strcmp(h.host, "example.com") == 0, "host");
            check(strcmp(h.user_agent, "test-agent/1.0") == 0, "user-agent");
            check(strcmp(h.version, "HTTP/1.1") == 0, "version");
        }
        /* case-insensitive header names, no UA */
        static const char req2[] = "POST /x HTTP/1.0\r\nHOST: h.example\r\n\r\n";
        check(dissect_http1_request((const uint8_t *)req2, strlen(req2), &h) == 0,
              "HTTP/1.0 dissected");
        if (h.valid) {
            check(strcmp(h.host, "h.example") == 0, "HOST case-insensitive");
            check(h.user_agent[0] == '\0', "missing UA stays empty");
        }
        static const char bad1[] = "GET /x HTTP/1.1";          /* no CRLF */
        check(dissect_http1_request((const uint8_t *)bad1, strlen(bad1), &h) == -1,
              "incomplete request line rejected");
        static const char bad2[] = "GARBAGE\r\n\r\n";          /* no spaces */
        check(dissect_http1_request((const uint8_t *)bad2, strlen(bad2), &h) == -1,
              "bad request line rejected");
        static const char bad3[] = "GET /x FTP/1.0\r\n\r\n";   /* not HTTP */
        check(dissect_http1_request((const uint8_t *)bad3, strlen(bad3), &h) == -1,
              "non-HTTP version rejected");
    }

    /* ---------- DNS ---------- */
    {
        dns_info_t d;
        /* id=0x1234, flags=0x0100 (RD), qdcount=1, example.com A IN */
        static const uint8_t q[] = {
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
            0x03, 'c', 'o', 'm', 0x00,
            0x00, 0x01, 0x00, 0x01,
        };
        check(dissect_dns_query(q, sizeof(q), &d) == 0, "DNS query dissected");
        if (d.valid) {
            check(d.id == 0x1234, "dns id");
            check(strcmp(d.qname, "example.com") == 0, "qname");
            check(d.qtype == 1, "qtype A");
            check(d.qclass == 1, "qclass IN");
        }
        check(dissect_dns_query(q, 11, &d) == -1, "short DNS rejected");
        uint8_t noq[12] = { 0 };
        noq[4] = 0; noq[5] = 0; /* qdcount 0 */
        check(dissect_dns_query(noq, 12, &d) == -1, "qdcount 0 rejected");
        uint8_t ptr[16] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
                            0xC0, 0x0C, 0x00, 0x01 };
        check(dissect_dns_query(ptr, sizeof(ptr), &d) == -1,
              "compression pointer rejected");
        uint8_t root[16] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
                             0x00, 0x00, 0x01, 0x00 };
        check(dissect_dns_query(root, 13, &d) == -1, "root name rejected");
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
