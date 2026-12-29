/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "dissect.h"
#include "nftmc_sha256.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Plaintext/metadata dissectors — see dissect.h. TLS ClientHello parsing and
 * the JA4 fingerprint follow the FoxIO specification (technical_details/
 * JA4.md): GREASE values are ignored everywhere, cipher/extension counts are
 * two digits (clamped at 99), JA4_b hashes the sorted cipher list and JA4_c
 * hashes the sorted extension list (SNI 0000 and ALPN 0010 excluded) with
 * the signature algorithms appended in wire order.
 */

#define MAX_CIPHERS    512
#define MAX_EXTENSIONS 64
#define MAX_SIGALGS    64
#define MAX_SUPVERS    8

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* GREASE 16-bit values: 0x?a?a with ? in {0x0a,0x1a,...,0xfa}. */
static int grease16(uint16_t v) {
    uint8_t hi = (uint8_t)(v >> 8), lo = (uint8_t)(v & 0xff);
    return hi == lo && (lo & 0x0f) == 0x0a;
}

static const char *version_str(uint16_t v) {
    switch (v) {
        case 0x0304: return "13";
        case 0x0303: return "12";
        case 0x0302: return "11";
        case 0x0301: return "10";
        case 0x0300: return "s3";
        case 0x0002: return "s2";
        case 0xfeff: return "d1";
        case 0xfefd: return "d2";
        case 0xfefc: return "d3";
        default:     return "00";
    }
}

static int cmp_u16(const void *a, const void *b) {
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;
    return (x > y) - (x < y);
}

/* 12-char lowercase SHA-256 prefix of the string. */
static void hash12(const char *s, char out[13]) {
    char full[65];
    if (!s || !*s || nftmc_sha256_hex(s, strlen(s), full, sizeof(full)) != 0) {
        memcpy(out, "000000000000", 13);
        return;
    }
    memcpy(out, full, 12);
    out[12] = '\0';
}

/* "%04x," csv of u16 values into buf; returns the length. */
static size_t csv_u16(char *buf, size_t cap, const uint16_t *vals, size_t n) {
    size_t off = 0;
    for (size_t i = 0; i < n; i++) {
        int w = snprintf(buf + off, cap - off, "%s%04x", i ? "," : "", vals[i]);
        if (w < 0 || (size_t)w >= cap - off) break;
        off += (size_t)w;
    }
    return off;
}

/* ---------- TLS extension payloads ---------- */

/* First host_name of the server_name_list; 0 when absent. */
static int parse_sni(const uint8_t *d, size_t len, char *out, size_t cap) {
    if (len < 2) return -1;
    size_t listlen = be16(d);
    if (listlen > len - 2) return -1;
    size_t off = 2;
    while (off + 3 <= listlen + 2) {
        uint8_t type = d[off];
        size_t nlen = be16(d + off + 1);
        /* off/listlen are relative to different origins: off includes the
           2-byte length prefix, listlen does not. */
        if ((off - 2) + 3 + nlen > listlen) return -1;
        if (type == 0x00 && nlen > 0) {
            size_t n = nlen < cap ? nlen : cap - 1;
            memcpy(out, d + off + 3, n);
            out[n] = '\0';
            return 0;
        }
        off += 3 + nlen;
    }
    return -1;
}

/* First ALPN protocol value (raw bytes); 0 when the list is empty. */
static int parse_alpn_first(const uint8_t *d, size_t len, uint8_t *out,
                            size_t cap, size_t *outlen) {
    if (len < 2) return -1;
    size_t listlen = be16(d);
    if (listlen > len - 2) return -1;
    if (listlen < 2) return -1; /* empty list: no protocol */
    size_t off = 2;
    uint8_t vlen = d[off];
    if (1 + (size_t)vlen > listlen) return -1; /* content-relative bound */
    size_t n = vlen < cap ? vlen : cap;
    memcpy(out, d + off + 1, n);
    *outlen = n;
    return 0;
}

/*
 * The two fingerprint characters of the first ALPN value: first+last ASCII
 * alphanumeric bytes, or — when either is not alphanumeric — the first and
 * last characters of the value's lowercase hex representation.
 */
static void alpn_two(const uint8_t *v, size_t n, char out[3]) {
    if (!v || n == 0) {
        out[0] = '0'; out[1] = '0'; out[2] = '\0';
        return;
    }
    uint8_t first = v[0], last = v[n - 1];
    if (isalnum(first) && isalnum(last)) {
        out[0] = (char)first;
        out[1] = (char)last;
    } else {
        char hex[DISSECT_ALPN_MAX * 2 + 1];
        size_t h = 0;
        for (size_t i = 0; i < n && h + 2 < sizeof(hex); i++)
            h += (size_t)snprintf(hex + h, sizeof(hex) - h, "%02x", v[i]);
        hex[h] = '\0';
        out[0] = hex[0];
        out[1] = hex[h - 1];
    }
    out[2] = '\0';
}

/* ---------- TLS ClientHello ---------- */

int dissect_tls_clienthello(const uint8_t *data, size_t len, tls_info_t *out) {
    if (!data || !out) return -1;
    memset(out, 0, sizeof(*out));

    /* TLS record header (5 octets): content_type(0), legacy_version(1..2),
       length(3..4). Reading length from bytes 1..2 mistook legacy_version
       (0x0301 => 769) for the record length and rejected real ClientHellos. */
    if (len < 5 || data[0] != 0x16) return -1;
    size_t reclen = ((size_t)data[3] << 8) | data[4];
    if (len < 5 + reclen) return -1; /* truncated or fragmented: not dissectable */
    const uint8_t *hs = data + 5;
    if (reclen < 4 || hs[0] != 0x01) return -1; /* ClientHello */
    size_t hslen = ((size_t)hs[1] << 16) | ((size_t)hs[2] << 8) | hs[3];
    if (hslen > reclen - 4) return -1;

    const uint8_t *ch = hs + 4;
    size_t avail = hslen;
    if (avail < 34) return -1; /* client_version(2) + random(32) */
    uint16_t client_version = be16(ch);
    size_t p = 34;

    /* session_id */
    if (p >= avail) return -1;
    size_t sid = ch[p++];
    if (p + sid > avail) return -1;
    p += sid;

    /* cipher_suites */
    if (p + 2 > avail) return -1;
    size_t csl = be16(ch + p);
    p += 2;
    if (p + csl > avail || (csl & 1)) return -1;
    const uint8_t *ciphers = ch + p;
    p += csl;
    size_t ncs = csl / 2;

    /* compression_methods */
    if (p >= avail) return -1;
    size_t comp = ch[p++];
    if (p + comp > avail) return -1;
    p += comp;

    /* extensions */
    if (p + 2 > avail) return -1;
    size_t exttl = be16(ch + p);
    p += 2;
    if (p + exttl > avail) return -1;
    const uint8_t *exts = ch + p;

    uint16_t cf[MAX_CIPHERS];
    size_t ncipher = 0;
    for (size_t i = 0; i < ncs; i++) {
        uint16_t v = be16(ciphers + i * 2);
        if (!grease16(v) && ncipher < MAX_CIPHERS) cf[ncipher++] = v;
    }

    uint16_t exttypes[MAX_EXTENSIONS];
    size_t nexttype = 0;
    uint16_t supver[MAX_SUPVERS];
    size_t nsup = 0;
    uint16_t sigalgs[MAX_SIGALGS];
    size_t nsig = 0;
    char sni[DISSECT_SNI_MAX + 1] = "";
    int sni_present = 0;
    uint8_t alpn[DISSECT_ALPN_MAX + 1];
    size_t alpn_len = 0;
    int alpn_present = 0;

    size_t off = 0;
    while (off + 4 <= exttl) {
        uint16_t type = be16(exts + off);
        size_t elen = be16(exts + off + 2);
        if (off + 4 + elen > exttl) return -1; /* malformed extension block */
        const uint8_t *ed = exts + off + 4;
        if (!grease16(type)) {
            if (nexttype < MAX_EXTENSIONS) exttypes[nexttype++] = type;
            switch (type) {
                case 0x0000: /* server_name */
                    if (parse_sni(ed, elen, sni, sizeof(sni)) == 0) sni_present = 1;
                    break;
                case 0x0010: /* alpn */
                    if (parse_alpn_first(ed, elen, alpn, sizeof(alpn),
                                        &alpn_len) == 0) {
                        alpn_present = 1;
                        alpn[alpn_len] = '\0';
                    }
                    break;
                case 0x002b: { /* supported_versions */
                    if (elen >= 1) {
                        size_t vlen = ed[0];
                        if (vlen + 1 <= elen) {
                            for (size_t i = 0; i < vlen / 2 && nsup < MAX_SUPVERS; i++) {
                                uint16_t v = be16(ed + 1 + i * 2);
                                if (!grease16(v)) supver[nsup++] = v;
                            }
                        }
                    }
                    break;
                }
                case 0x000d: { /* signature_algorithms */
                    if (elen >= 2) {
                        size_t alen = be16(ed);
                        for (size_t i = 0; i < alen / 2 && nsig < MAX_SIGALGS; i++) {
                            uint16_t v = be16(ed + 2 + i * 2);
                            if (!grease16(v)) sigalgs[nsig++] = v;
                        }
                    }
                    break;
                }
                default:
                    break;
            }
        }
        off += 4 + elen;
    }
    if (off != exttl) return -1; /* trailing bytes: malformed */

    /* Effective version: highest non-GREASE supported_versions, else the
       ClientHello's protocol_version field. */
    uint16_t version = client_version;
    if (nsup > 0) {
        version = supver[0];
        for (size_t i = 1; i < nsup; i++)
            if (supver[i] > version) version = supver[i];
    }

    qsort(cf, ncipher, sizeof(cf[0]), cmp_u16);
    qsort(exttypes, nexttype, sizeof(exttypes[0]), cmp_u16);

    /* JA4_a: t + version + SNI(d/i) + cipher count + extension count + ALPN */
    char alpn2[3];
    alpn_two(alpn_present ? alpn : NULL, alpn_present ? alpn_len : 0, alpn2);
    int nc = ncipher > 99 ? 99 : (int)ncipher;
    int ne = nexttype > 99 ? 99 : (int)nexttype;
    char ja4_a[24];
    snprintf(ja4_a, sizeof(ja4_a), "t%s%c%02d%02d%s",
             version_str(version), sni_present ? 'd' : 'i', nc, ne, alpn2);

    /* JA4_b: sorted cipher csv hash (empty list => zeros). */
    char ja4_b[13];
    if (ncipher == 0) {
        memcpy(ja4_b, "000000000000", 13);
    } else {
        char csv[16 * MAX_CIPHERS];
        csv_u16(csv, sizeof(csv), cf, ncipher);
        hash12(csv, ja4_b);
    }

    /* JA4_c: sorted extension csv (SNI 0000 + ALPN 0010 excluded) with the
       signature algorithms appended in wire order; empty list => zeros. */
    char ja4_c[13];
    uint16_t ext_hashed[MAX_EXTENSIONS];
    size_t nhash = 0;
    for (size_t i = 0; i < nexttype; i++) {
        if (exttypes[i] != 0x0000 && exttypes[i] != 0x0010 &&
            nhash < MAX_EXTENSIONS)
            ext_hashed[nhash++] = exttypes[i];
    }
    if (nhash == 0) {
        memcpy(ja4_c, "000000000000", 13);
    } else {
        char csv[16 * MAX_EXTENSIONS + 16 * MAX_SIGALGS + 2];
        size_t clen = csv_u16(csv, sizeof(csv), ext_hashed, nhash);
        if (nsig > 0) {
            csv[clen++] = '_';
            clen += csv_u16(csv + clen, sizeof(csv) - clen, sigalgs, nsig);
        }
        csv[clen] = '\0';
        hash12(csv, ja4_c);
    }

    snprintf(out->ja4, sizeof(out->ja4), "%s_%s_%s", ja4_a, ja4_b, ja4_c);
    if (sni_present) {
        snprintf(out->sni, sizeof(out->sni), "%s", sni);
    }
    if (alpn_present) {
        snprintf(out->alpn, sizeof(out->alpn), "%s", (char *)alpn);
    }
    out->version = version;
    out->cipher_count = (int)ncipher;
    out->ext_count = (int)nexttype;
    out->valid = 1;
    return 0;
}

/* ---------- HTTP/1.1 request ---------- */

static void copy_field(char *dst, size_t cap, const char *s, size_t n) {
    size_t m = n < cap - 1 ? n : cap - 1;
    memcpy(dst, s, m);
    dst[m] = '\0';
}

int dissect_http1_request(const uint8_t *data, size_t len, http_info_t *out) {
    if (!data || !out || len < 4) return -1;
    memset(out, 0, sizeof(*out));

    const uint8_t *eol = memmem(data, len, "\r\n", 2);
    if (!eol) return -1; /* request line not complete */
    size_t rlen = (size_t)(eol - data);
    if (rlen == 0 || rlen > 8192) return -1;

    /* METHOD SP URI SP VERSION */
    const char *rl = (const char *)data;
    const char *sp1 = memchr(rl, ' ', rlen);
    if (!sp1) return -1;
    size_t mlen = (size_t)(sp1 - rl);
    if (mlen == 0 || mlen >= DISSECT_METHOD_MAX) return -1;
    const char *uri_start = sp1 + 1;
    const char *eol_c = (const char *)eol;
    const char *sp2 = memmem(uri_start, (size_t)(eol_c - uri_start), " ", 1);
    if (!sp2) return -1;
    size_t ulen = (size_t)(sp2 - uri_start);
    size_t vlen = (size_t)(eol_c - sp2 - 1);
    if (ulen == 0 || vlen == 0 || vlen >= sizeof(out->version)) return -1;
    if (memcmp(sp2 + 1, "HTTP/", 5) != 0) return -1;
    copy_field(out->method, sizeof(out->method), rl, mlen);
    copy_field(out->uri, sizeof(out->uri), uri_start, ulen);
    copy_field(out->version, sizeof(out->version), sp2 + 1, vlen);

    /* headers until the blank line or end of buffer */
    size_t off = rlen + 2;
    while (off + 2 <= len) {
        const uint8_t *hl = memmem(data + off, len - off, "\r\n", 2);
        if (!hl) break;
        size_t hlen = (size_t)(hl - (data + off));
        if (hlen == 0) break; /* blank line: end of headers */
        const char *colon = memchr(data + off, ':', hlen);
        if (colon) {
            size_t nlen = (size_t)(colon - (const char *)(data + off));
            const char *val = (const char *)colon + 1;
            size_t vsize = hlen - nlen - 1;
            while (vsize > 0 && (*val == ' ' || *val == '\t')) { val++; vsize--; }
            if (nlen == 4 && strncasecmp("Host", (const char *)(data + off), 4) == 0)
                copy_field(out->host, sizeof(out->host), val, vsize);
            else if (nlen == 10 &&
                     strncasecmp("User-Agent", (const char *)(data + off), 10) == 0)
                copy_field(out->user_agent, sizeof(out->user_agent), val, vsize);
        }
        off = (size_t)(hl - data) + 2;
    }
    out->valid = 1;
    return 0;
}

/* ---------- DNS query ---------- */

int dissect_dns_query(const uint8_t *data, size_t len, dns_info_t *out) {
    if (!data || !out || len < 12) return -1;
    memset(out, 0, sizeof(*out));

    out->id = be16(data);
    uint16_t qdcount = be16(data + 4);
    if (qdcount < 1) return -1;

    size_t off = 12;
    char qname[DISSECT_QNAME_MAX + 1];
    size_t qlen = 0;
    int labels = 0;
    for (;;) {
        if (off >= len) return -1;
        uint8_t l = data[off];
        if (l == 0) {
            off++;
            break;
        }
        if (l & 0xC0) return -1; /* compression pointer: not a plain question */
        if (off + 1 + (size_t)l > len) return -1;
        if (qlen + 1 + (size_t)l > DISSECT_QNAME_MAX) return -1;
        if (qlen > 0) qname[qlen++] = '.';
        memcpy(qname + qlen, data + off + 1, l);
        qlen += l;
        off += 1 + (size_t)l;
        if (++labels > 127) return -1;
    }
    if (qlen == 0) return -1; /* root name */
    if (off + 4 > len) return -1;

    copy_field(out->qname, sizeof(out->qname), qname, qlen);
    out->qtype = be16(data + off);
    out->qclass = be16(data + off + 2);
    out->valid = 1;
    return 0;
}
