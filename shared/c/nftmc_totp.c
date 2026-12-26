/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nftmc_totp.h"
#include "nftmc_password.h"
#include "nftmc_sha1.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- base32 (RFC 4648) ---------- */

static const char B32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

int nftmc_base32_encode(const unsigned char *in, size_t len, char *out, size_t cap) {
    if (!in || !out) return -1;
    /* Guard against size_t overflow in the length computation. */
    if (len > SIZE_MAX / 2) return -1;
    size_t need = ((len + 4) / 5) * 8 + 1;
    if (cap < need) return -1;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 5) {
        size_t chunk = len - i < 5 ? len - i : 5;
        uint64_t v = 0;
        for (size_t j = 0; j < chunk; j++) v |= (uint64_t)in[i + j] << (32 - 8 * j);
        for (int j = 0; j < 8; j++) {
            if (j * 5 < (int)(chunk * 8)) out[o++] = B32[(v >> (35 - 5 * j)) & 31];
            else out[o++] = '=';
        }
    }
    out[o] = '\0';
    return 0;
}

static int b32_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

int nftmc_base32_decode(const char *in, unsigned char *out, size_t cap, size_t *outlen) {
    if (!in || !out || !outlen) return -1;

    /*
     * RFC 4648 §3.5 validation: only the padding counts 0/1/3/4/6 are legal,
     * padded input must be a multiple of 8, unpadded lengths must be
     * {0,2,4,5,7} mod 8, and the final character's unused bits must be zero.
     */
    size_t data_chars = 0, pad = 0;
    for (const char *p = in; *p; p++) {
        if (*p == '=') pad++;
        else if (b32_val(*p) >= 0) data_chars++;
        else return -1;
    }
    if (pad) {
        if (pad != 1 && pad != 3 && pad != 4 && pad != 6) return -1;
        if ((data_chars + pad) % 8 != 0) return -1;
    } else {
        switch (data_chars % 8) {
            case 1: case 3: case 6: return -1; /* impossible unpadded length */
            default: break;
        }
    }
    if (data_chars == 0) { *outlen = 0; return 0; }

    size_t o = 0;
    uint64_t v = 0;
    int bits = 0;
    size_t seen = 0;
    for (const char *p = in; *p && seen < data_chars; p++) {
        if (*p == '=') continue;
        int val = b32_val(*p);
        if (val < 0) return -1;
        v = (v << 5) | (uint64_t)val;
        bits += 5;
        seen++;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return -1;
            out[o++] = (unsigned char)((v >> bits) & 0xFF);
        }
    }
    /* Trailing (unused) bits of the last character must be zero. */
    if (bits > 0 && (v & ((1u << bits) - 1)) != 0) return -1;
    *outlen = o;
    return 0;
}

/* ---------- HMAC-SHA1 / HOTP / TOTP ---------- */

static int hmac_sha1(const unsigned char *key, size_t keylen,
                     const unsigned char *msg, size_t msglen,
                     unsigned char out[20]) {
    unsigned char k[64] = {0};
    if (keylen > sizeof(k)) nftmc_sha1(key, keylen, k);
    else memcpy(k, key, keylen);
    unsigned char ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    unsigned char *buf = malloc(64 + (msglen > 20 ? msglen : 20));
    if (!buf) return -1;
    unsigned char inner[20];
    memcpy(buf, ipad, 64);
    memcpy(buf + 64, msg, msglen);
    nftmc_sha1(buf, 64 + msglen, inner);
    memcpy(buf, opad, 64);
    memcpy(buf + 64, inner, 20);
    nftmc_sha1(buf, 84, out);
    free(buf);
    return 0;
}

uint32_t nftmc_hotp(const unsigned char *secret, size_t secret_len, uint64_t counter) {
    unsigned char msg[8];
    for (int i = 0; i < 8; i++) msg[i] = (unsigned char)(counter >> (56 - 8 * i));
    unsigned char mac[20] = {0};
    if (hmac_sha1(secret, secret_len, msg, sizeof(msg), mac) != 0) return 0;
    int off = mac[19] & 0x0f;
    uint32_t bin = ((uint32_t)(mac[off] & 0x7f) << 24) |
                   ((uint32_t)mac[off + 1] << 16) |
                   ((uint32_t)mac[off + 2] << 8) |
                   (uint32_t)mac[off + 3];
    return bin % 1000000u;
}

int nftmc_totp_code(const unsigned char *secret, size_t secret_len, uint64_t unix_time,
                    char out[NFTMC_TOTP_DIGITS + 1]) {
    if (!secret || secret_len == 0 || !out) return -1;
    uint32_t code = nftmc_hotp(secret, secret_len, unix_time / NFTMC_TOTP_PERIOD);
    snprintf(out, NFTMC_TOTP_DIGITS + 1, "%06u", code);
    return 0;
}

int nftmc_totp_verify(const unsigned char *secret, size_t secret_len, const char *code,
                      uint64_t unix_time, int window) {
    if (!secret || secret_len == 0 || !code || strlen(code) != NFTMC_TOTP_DIGITS) return -1;
    for (const char *p = code; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
    }
    if (window < 0) window = 0;
    /* Sanity cap: RFC 6238 reference windows are ±1; a huge configured
       window would otherwise overflow `int` arithmetic below. */
    if (window > 10) window = 10;
    uint64_t counter = unix_time / NFTMC_TOTP_PERIOD;
    for (int d = -window; d <= window; d++) {
        if (d < 0 && counter < (uint64_t)(-d)) continue;
        char expected[NFTMC_TOTP_DIGITS + 1];
        snprintf(expected, sizeof(expected), "%06u", nftmc_hotp(secret, secret_len, counter + (uint64_t)d));
        unsigned char diff = 0;
        for (int i = 0; i < NFTMC_TOTP_DIGITS; i++) {
            diff |= (unsigned char)(expected[i] ^ code[i]);
        }
        if (diff == 0) return 0;
    }
    return -1;
}

int nftmc_totp_generate_secret(char *out, size_t cap) {
    unsigned char raw[20];
    if (nftmc_random_bytes(raw, sizeof(raw)) != 0) return -1;
    return nftmc_base32_encode(raw, sizeof(raw), out, cap);
}
