/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_SHA1_H
#define NFTMC_SHA1_H

#include <stddef.h>

/* One-shot SHA-1 (used by the WebSocket handshake and TOTP/HMAC). */
void nftmc_sha1(const void *data, size_t len, unsigned char out[20]);

#endif
