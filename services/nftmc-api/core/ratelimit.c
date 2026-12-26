/* SPDX-License-Identifier: MIT */
#include "ratelimit.h"
#include <string.h>

void rate_limiter_init(rate_limiter_t *rl) {
    if (!rl) return;
    memset(rl, 0, sizeof(*rl));
}

static rate_limit_entry_t *find_entry(rate_limiter_t *rl, const char *key) {
    for (size_t i = 0; i < RATE_LIMIT_SLOTS; i++) {
        if (rl->entries[i].used && strncmp(rl->entries[i].key, key, RATE_LIMIT_KEY_MAX) == 0) {
            return &rl->entries[i];
        }
    }
    return NULL;
}

/* Get a slot for a key, evicting the oldest entry when the table is full. */
static rate_limit_entry_t *get_or_create(rate_limiter_t *rl, const char *key, time_t now) {
    rate_limit_entry_t *e = find_entry(rl, key);
    if (e) return e;

    rate_limit_entry_t *victim = NULL;
    for (size_t i = 0; i < RATE_LIMIT_SLOTS; i++) {
        if (!rl->entries[i].used) { victim = &rl->entries[i]; break; }
    }
    if (!victim) {
        /* Bounded table: evict the entry that has been idle the longest. */
        victim = &rl->entries[0];
        for (size_t i = 1; i < RATE_LIMIT_SLOTS; i++) {
            if (rl->entries[i].window_start < victim->window_start) victim = &rl->entries[i];
        }
    }
    memset(victim, 0, sizeof(*victim));
    strncpy(victim->key, key, RATE_LIMIT_KEY_MAX - 1);
    victim->used = 1;
    victim->window_start = now;
    return victim;
}

int rate_limiter_check(rate_limiter_t *rl, const char *key, time_t now) {
    if (!rl || !key) return 0;
    rate_limit_entry_t *e = find_entry(rl, key);
    if (!e) return 0;
    if (e->locked_until != 0) {
        if (e->locked_until > now) return -1;
        memset(e, 0, sizeof(*e)); /* lockout expired */
        return 0;
    }
    if (now - e->window_start >= RATE_LIMIT_WINDOW_SECONDS) {
        e->attempts = 0;
        e->window_start = now;
    }
    return 0;
}

void rate_limiter_fail(rate_limiter_t *rl, const char *key, time_t now) {
    if (!rl || !key) return;
    rate_limit_entry_t *e = get_or_create(rl, key, now);
    if (now - e->window_start >= RATE_LIMIT_WINDOW_SECONDS) {
        e->attempts = 0;
        e->window_start = now;
    }
    e->attempts++;
    if (e->attempts >= RATE_LIMIT_MAX_ATTEMPTS) {
        e->attempts = 0;
        e->locked_until = now + RATE_LIMIT_LOCKOUT_SECONDS;
    }
}

void rate_limiter_success(rate_limiter_t *rl, const char *key) {
    if (!rl || !key) return;
    rate_limit_entry_t *e = find_entry(rl, key);
    if (e) memset(e, 0, sizeof(*e));
}

size_t rate_limiter_used_slots(const rate_limiter_t *rl) {
    if (!rl) return 0;
    size_t used = 0;
    for (size_t i = 0; i < RATE_LIMIT_SLOTS; i++) {
        if (rl->entries[i].used) used++;
    }
    return used;
}
