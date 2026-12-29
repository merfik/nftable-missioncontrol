/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "watchdog.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

void watchdog_init(watchdog_t *w, long timeout_ms) {
    if (!w) return;
    w->timeout_ms = timeout_ms > 0 ? timeout_ms : 10000;
    atomic_store_explicit(&w->last_beep_ms, watchdog_monotonic_ms(),
                          memory_order_relaxed);
}

void watchdog_beep(watchdog_t *w) {
    if (!w) return;
    atomic_store_explicit(&w->last_beep_ms, watchdog_monotonic_ms(),
                          memory_order_relaxed);
}

long long watchdog_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int watchdog_is_stale(long long last_beep_ms, long long now_ms, long timeout_ms) {
    if (timeout_ms <= 0) return 0;
    return (now_ms - last_beep_ms) > timeout_ms;
}

void *watchdog_thread(void *arg) {
    watchdog_t *w = (watchdog_t *)arg;
    if (!w) return NULL;
    long half = w->timeout_ms / 2;
    if (half < 50) half = 50;
    for (;;) {
        struct timespec ts = { half / 1000, (half % 1000) * 1000000L };
        nanosleep(&ts, NULL);
        long long last = atomic_load_explicit(&w->last_beep_ms,
                                              memory_order_relaxed);
        if (watchdog_is_stale(last, watchdog_monotonic_ms(), w->timeout_ms)) {
            syslog(LOG_CRIT,
                   "nftmc-dpi watchdog: main loop stale for > %ld ms; exiting "
                   "so the queue unbinds and traffic fails open (queue bypass)",
                   w->timeout_ms);
            _exit(70);
        }
    }
    return NULL;
}
