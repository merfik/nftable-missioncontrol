/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_PASSWORD_H
#define NFTMC_PASSWORD_H

#include <stddef.h>

/*
 * Password hashing without external dependencies:
 * PBKDF2-HMAC-SHA256 with a random salt.
 * Stored format: pbkdf2-sha256$<iterations>$<salt-hex>$<hash-hex>
 */
int nftmc_password_hash(const char *password, char *out, size_t cap);
int nftmc_password_verify(const char *password, const char *stored);

/* Fill buf with len cryptographically random bytes (/dev/urandom). */
int nftmc_random_bytes(unsigned char *buf, size_t len);

#endif
