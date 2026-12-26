/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_TOTP_H
#define NFTMC_TOTP_H

#include <stddef.h>
#include <stdint.h>

#define NFTMC_TOTP_PERIOD 30
#define NFTMC_TOTP_DIGITS 6

/* RFC 4648 base32 (A-Z2-7, '=' padding). Returns 0 on success. */
int nftmc_base32_encode(const unsigned char *in, size_t len, char *out, size_t cap);
int nftmc_base32_decode(const char *in, unsigned char *out, size_t cap, size_t *outlen);

/* HOTP/TOTP with HMAC-SHA1, 6 digits. */
uint32_t nftmc_hotp(const unsigned char *secret, size_t secret_len, uint64_t counter);
int nftmc_totp_code(const unsigned char *secret, size_t secret_len, uint64_t unix_time, char out[NFTMC_TOTP_DIGITS + 1]);

/* 0 when code matches unix_time (+/- window steps), -1 otherwise. */
int nftmc_totp_verify(const unsigned char *secret, size_t secret_len, const char *code,
                      uint64_t unix_time, int window);

/* Random 20-byte base32 secret (32 chars + NUL). */
int nftmc_totp_generate_secret(char *out, size_t cap);

#endif
