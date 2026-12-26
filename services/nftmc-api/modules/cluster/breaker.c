/* SPDX-License-Identifier: MIT */
#include "breaker.h"
#include <string.h>

static breaker_entry_t *find_entry(breaker_table_t *t, int server_id, int create) {
    if (!t || server_id <= 0) return NULL;
    size_t start = (size_t)server_id % BREAKER_SLOTS;
    for (size_t i = 0; i < BREAKER_SLOTS; i++) {
        breaker_entry_t *e = &t->entries[(start + i) % BREAKER_SLOTS];
        if (e->used && e->server_id == server_id) return e;
        if (!e->used) {
            if (!create) return NULL;
            memset(e, 0, sizeof(*e));
            e->used = 1;
            e->server_id = server_id;
            e->state = BREAKER_STATE_CLOSED;
            return e;
        }
    }
    return NULL; /* table full: caller fails open */
}

void breaker_table_init(breaker_table_t *t, int failure_threshold,
                        int cooldown_seconds, int max_in_flight) {
    if (!t) return;
    memset(t, 0, sizeof(*t));
    t->failure_threshold = failure_threshold > 0 ? failure_threshold : 3;
    t->cooldown_seconds = cooldown_seconds > 0 ? cooldown_seconds : 30;
    t->max_in_flight = max_in_flight > 0 ? max_in_flight : 2;
}

int breaker_acquire(breaker_table_t *t, int server_id, time_t now) {
    if (!t) return BREAKER_OK;
    breaker_entry_t *e = find_entry(t, server_id, 1);
    if (!e) return BREAKER_OK;
    if (e->state == BREAKER_STATE_OPEN &&
        now - e->opened_at >= (time_t)t->cooldown_seconds) {
        e->state = BREAKER_STATE_HALF_OPEN;
        e->in_flight = 0;
    }
    if (e->state == BREAKER_STATE_OPEN) return BREAKER_OPEN;
    /* Half-open allows exactly one probe at a time. */
    if (e->state == BREAKER_STATE_HALF_OPEN && e->in_flight > 0) return BREAKER_OPEN;
    if (e->in_flight >= t->max_in_flight) return BREAKER_BUSY;
    e->in_flight++;
    return BREAKER_OK;
}

void breaker_release(breaker_table_t *t, int server_id, time_t now, int success) {
    breaker_entry_t *e = find_entry(t, server_id, 0);
    if (!e) return;
    if (e->in_flight > 0) e->in_flight--;
    if (success) {
        e->failures = 0;
        e->state = BREAKER_STATE_CLOSED;
        return;
    }
    e->failures++;
    if (e->state == BREAKER_STATE_HALF_OPEN ||
        e->failures >= t->failure_threshold) {
        e->state = BREAKER_STATE_OPEN;
        e->opened_at = now;
    }
}
