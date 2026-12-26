/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_SHA256_H
#define NFTMC_SHA256_H

#include <stddef.h>

/* Lowercase hex SHA-256. cap must be at least 65. */
int nftmc_sha256_hex(const char *data, size_t len, char *out, size_t cap);

#endif
