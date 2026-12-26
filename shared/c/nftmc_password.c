/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nftmc_password.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PBKDF2_ITERATIONS 100000
#define SALT_BYTES 16
#define HASH_BYTES 32

/* ---------- SHA-256 ---------- */

typedef struct {
    uint32_t h[8];
    uint64_t len;
    unsigned char buf[64];
    size_t buflen;
} sha256_ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_transform(sha256_ctx *ctx, const unsigned char block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha256_init(sha256_ctx *ctx) {
    static const uint32_t init[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    memcpy(ctx->h, init, sizeof(init));
    ctx->len = 0;
    ctx->buflen = 0;
}

static void sha256_update(sha256_ctx *ctx, const void *data, size_t len) {
    const unsigned char *p = data;
    ctx->len += len;
    while (len > 0) {
        size_t n = 64 - ctx->buflen;
        if (n > len) n = len;
        memcpy(ctx->buf + ctx->buflen, p, n);
        ctx->buflen += n;
        p += n;
        len -= n;
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, unsigned char out[32]) {
    uint64_t bits = ctx->len * 8;
    unsigned char pad = 0x80;
    sha256_update(ctx, &pad, 1);
    unsigned char zero = 0;
    while (ctx->buflen != 56) sha256_update(ctx, &zero, 1);
    unsigned char lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (unsigned char)(bits >> (56 - i * 8));
    sha256_update(ctx, lenbuf, 8);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(ctx->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(ctx->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(ctx->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)ctx->h[i];
    }
}

static void sha256(const void *data, size_t len, unsigned char out[32]) {
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

/* ---------- HMAC-SHA256 / PBKDF2 ---------- */

static void hmac_sha256(const unsigned char *key, size_t keylen,
                       const unsigned char *msg, size_t msglen,
                       unsigned char out[32]) {
    unsigned char k[64] = {0};
    if (keylen > sizeof(k)) sha256(key, keylen, k);
    else memcpy(k, key, keylen);
    unsigned char ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    sha256_ctx ctx;
    unsigned char inner[32];
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, sizeof(ipad));
    sha256_update(&ctx, msg, msglen);
    sha256_final(&ctx, inner);
    sha256_init(&ctx);
    sha256_update(&ctx, opad, sizeof(opad));
    sha256_update(&ctx, inner, sizeof(inner));
    sha256_final(&ctx, out);
}

static void pbkdf2_sha256(const char *password, const unsigned char *salt, size_t saltlen,
                         int iterations, unsigned char out[32]) {
    unsigned char msg[16 + 4];
    if (saltlen > 16) saltlen = 16;
    memcpy(msg, salt, saltlen);
    msg[saltlen] = 0;
    msg[saltlen + 1] = 0;
    msg[saltlen + 2] = 0;
    msg[saltlen + 3] = 1; /* block index 1, big endian */

    unsigned char u[32], t[32];
    hmac_sha256((const unsigned char *)password, strlen(password), msg, saltlen + 4, u);
    memcpy(t, u, sizeof(t));
    for (int i = 1; i < iterations; i++) {
        hmac_sha256((const unsigned char *)password, strlen(password), u, sizeof(u), u);
        for (int j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(out, t, 32);
}

/* ---------- encoding helpers ---------- */

int nftmc_random_bytes(unsigned char *buf, size_t len) {
    /* O_CLOEXEC: never leak the entropy fd into a forked PTY shell. */
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) { close(fd); return -1; }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static void to_hex(const unsigned char *in, size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static int from_hex(const char *in, unsigned char *out, size_t outlen) {
    for (size_t i = 0; i < outlen; i++) {
        int hi, lo;
        char a = in[i * 2], b = in[i * 2 + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else return -1;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

/* ---------- public API ---------- */

int nftmc_password_hash(const char *password, char *out, size_t cap) {
    if (!password || !out) return -1;
    unsigned char salt[SALT_BYTES];
    if (nftmc_random_bytes(salt, sizeof(salt)) != 0) return -1;
    unsigned char dk[HASH_BYTES];
    pbkdf2_sha256(password, salt, sizeof(salt), PBKDF2_ITERATIONS, dk);
    char salt_hex[SALT_BYTES * 2 + 1], hash_hex[HASH_BYTES * 2 + 1];
    to_hex(salt, sizeof(salt), salt_hex);
    to_hex(dk, sizeof(dk), hash_hex);
    int n = snprintf(out, cap, "pbkdf2-sha256$%d$%s$%s", PBKDF2_ITERATIONS, salt_hex, hash_hex);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

int nftmc_password_verify(const char *password, const char *stored) {
    if (!password || !stored) return -1;
    if (strncmp(stored, "pbkdf2-sha256$", 14) != 0) return -1;
    const char *iter_s = stored + 14;
    char *end = NULL;
    long iterations = strtol(iter_s, &end, 10);
    if (end == iter_s || *end != '$' || iterations <= 0 || iterations > 10000000) return -1;
    const char *salt_hex = end + 1;
    const char *hash_hex = strchr(salt_hex, '$');
    if (!hash_hex) return -1;
    hash_hex++;
    if (strlen(salt_hex) == 0 || strlen(hash_hex) != HASH_BYTES * 2) return -1;
    if ((size_t)(hash_hex - salt_hex - 1) != SALT_BYTES * 2) return -1;

    unsigned char salt[SALT_BYTES], expected[HASH_BYTES], actual[HASH_BYTES];
    if (from_hex(salt_hex, salt, sizeof(salt)) != 0) return -1;
    if (from_hex(hash_hex, expected, sizeof(expected)) != 0) return -1;
    pbkdf2_sha256(password, salt, sizeof(salt), (int)iterations, actual);

    unsigned char diff = 0;
    for (size_t i = 0; i < sizeof(actual); i++) diff |= (unsigned char)(actual[i] ^ expected[i]);
    return diff == 0 ? 0 : -1;
}
