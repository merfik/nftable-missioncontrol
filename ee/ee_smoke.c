// SPDX-License-Identifier: MIT
/* Build/link smoke test for the shared library surface. */
#include "nftmc_sha256.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    char hex[65];
    if (nftmc_sha256_hex("abc", 3, hex, sizeof(hex)) != 0) return 1;
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0)
        return 1;
    printf("CE SDK link OK: %s\n", hex);
    return 0;
}
