/* SPDX-License-Identifier: MIT */
/* Unit tests for base32 + TOTP (RFC 4648 / RFC 6238 vectors). */
#include <stdio.h>
#include <string.h>
#include "nftmc_totp.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static void expect_b32(const char *input, const char *expected) {
    char out[64];
    unsigned char raw[32];
    size_t rawlen = 0;
    int rc = nftmc_base32_encode((const unsigned char *)input, strlen(input), out, sizeof(out));
    checks++;
    if (rc != 0 || strcmp(out, expected) != 0) {
        printf("FAIL: base32 encode [%s] expected %s got %s\n", input, expected, out);
        failures++;
    }
    checks++;
    if (nftmc_base32_decode(expected, raw, sizeof(raw), &rawlen) != 0 ||
        rawlen != strlen(input) || memcmp(raw, input, rawlen) != 0) {
        printf("FAIL: base32 decode [%s]\n", expected);
        failures++;
    }
}

int main(void) {
    /* RFC 4648 vectors */
    expect_b32("", "");
    expect_b32("f", "MY======");
    expect_b32("fo", "MZXQ====");
    expect_b32("foo", "MZXW6===");
    expect_b32("foob", "MZXW6YQ=");
    expect_b32("fooba", "MZXW6YTB");
    expect_b32("foobar", "MZXW6YTBOI======");

    {
        unsigned char raw[32];
        size_t rawlen = 0;
        check(nftmc_base32_decode("MZXW6!!", raw, sizeof(raw), &rawlen) != 0, "base32 rejects invalid chars");
        check(nftmc_base32_decode("MY======A", raw, sizeof(raw), &rawlen) != 0, "base32 rejects data after padding");
        check(nftmc_base32_decode("MZXW6===", raw, 2, &rawlen) != 0, "base32 rejects small output buffer");
    }

    /* RFC 6238 vectors (SHA-1, secret "12345678901234567890"), 6-digit codes */
    const unsigned char secret[] = "12345678901234567890";
    const size_t slen = sizeof(secret) - 1;
    const struct { uint64_t t; uint32_t full8; } vectors[] = {
        {59, 94287082}, {1111111109, 7081804}, {1111111111, 14050471},
        {1234567890, 89005924}, {2000000000, 69279037}, {20000000000ULL, 65353130},
    };
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        char code[7];
        char expected[16];
        snprintf(expected, sizeof(expected), "%08u", vectors[i].full8);
        checks++;
        if (nftmc_totp_code(secret, slen, vectors[i].t, code) != 0 ||
            strcmp(code, expected + 2) != 0) {
            printf("FAIL: totp at %llu expected %s got %s\n",
                   (unsigned long long)vectors[i].t, expected + 2, code);
            failures++;
        }
    }

    /* Verification window */
    {
        char code[7];
        nftmc_totp_code(secret, slen, 59, code);
        check(nftmc_totp_verify(secret, slen, code, 59, 1) == 0, "verify current step");
        check(nftmc_totp_verify(secret, slen, code, 89, 1) == 0, "verify next step within window");
        check(nftmc_totp_verify(secret, slen, code, 120, 1) != 0, "verify outside window");
        check(nftmc_totp_verify(secret, slen, "12345", 59, 1) != 0, "verify short code");
        check(nftmc_totp_verify(secret, slen, "abcdef", 59, 1) != 0, "verify non-numeric code");
        check(nftmc_totp_verify(secret, slen, "000000", 59, 1) != 0, "verify wrong code");
    }

    /* Secret generation */
    {
        char s1[64], s2[64];
        unsigned char raw[32];
        size_t rawlen = 0;
        check(nftmc_totp_generate_secret(s1, sizeof(s1)) == 0 && strlen(s1) == 32, "secret length");
        check(nftmc_totp_generate_secret(s2, sizeof(s2)) == 0 && strcmp(s1, s2) != 0, "secrets are random");
        check(nftmc_base32_decode(s1, raw, sizeof(raw), &rawlen) == 0 && rawlen == 20, "secret decodes to 20 bytes");
        check(nftmc_totp_generate_secret(s1, 4) != 0, "secret buffer too small");
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
