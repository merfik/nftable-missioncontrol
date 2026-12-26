/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_RATELIMIT_H
#define NFTMC_RATELIMIT_H

#include <stddef.h>
#include <time.h>

/*
 * Fixed-size, bounded in-memory failure limiter (e.g. login attempts).
 * Memory use is constant: RATE_LIMIT_SLOTS entries, no allocation.
 * All functions take "now" so they are deterministic and unit-testable.
 */
#define RATE_LIMIT_SLOTS 256
#define RATE_LIMIT_MAX_ATTEMPTS 5
#define RATE_LIMIT_WINDOW_SECONDS 300
#define RATE_LIMIT_LOCKOUT_SECONDS 900
#define RATE_LIMIT_KEY_MAX 64

typedef struct {
    char key[RATE_LIMIT_KEY_MAX];
    time_t window_start;
    time_t locked_until;
    unsigned attempts;
    int used;
} rate_limit_entry_t;

typedef struct {
    rate_limit_entry_t entries[RATE_LIMIT_SLOTS];
} rate_limiter_t;

void rate_limiter_init(rate_limiter_t *rl);

/* 0 = allowed, -1 = currently locked out. */
int rate_limiter_check(rate_limiter_t *rl, const char *key, time_t now);

/* Record one failed attempt (locks the key after MAX_ATTEMPTS). */
void rate_limiter_fail(rate_limiter_t *rl, const char *key, time_t now);

/* Clear the state for a key (successful login). */
void rate_limiter_success(rate_limiter_t *rl, const char *key);

/* Number of occupied slots (bounded by RATE_LIMIT_SLOTS). */
size_t rate_limiter_used_slots(const rate_limiter_t *rl);

#endif
