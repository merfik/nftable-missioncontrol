/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_BREAKER_H
#define NFTMC_BREAKER_H

#include <time.h>

#define BREAKER_SLOTS 1024

typedef enum {
    BREAKER_STATE_CLOSED = 0,
    BREAKER_STATE_OPEN = 1,
    BREAKER_STATE_HALF_OPEN = 2
} breaker_state_t;

typedef struct {
    int used;
    int server_id;
    int state;
    int failures;
    int in_flight;
    time_t opened_at;
} breaker_entry_t;

typedef struct {
    breaker_entry_t entries[BREAKER_SLOTS];
    int failure_threshold;
    int cooldown_seconds;
    int max_in_flight;
} breaker_table_t;

enum { BREAKER_OK = 0, BREAKER_OPEN = -1, BREAKER_BUSY = -2 };

/*
 * Per-node circuit breaker, not internally locked. Callers that share a table
 * between threads must hold their own mutex around acquire/release.
 */
void breaker_table_init(breaker_table_t *t, int failure_threshold,
                        int cooldown_seconds, int max_in_flight);
int breaker_acquire(breaker_table_t *t, int server_id, time_t now);
void breaker_release(breaker_table_t *t, int server_id, time_t now, int success);

#endif
