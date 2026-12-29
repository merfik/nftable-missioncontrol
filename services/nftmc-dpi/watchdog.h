/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_WATCHDOG_H
#define NFTMC_DPI_WATCHDOG_H

#include <stdatomic.h>
#include <stddef.h>

/*
 * Self-watchdog (ROADMAP-2.0 Milestone 2, fail-open hardening).
 *
 * A hung-but-bound daemon stalls queued traffic even with `queue ... bypass`
 * (bypass only fails open when *nothing* is bound). The main loop, control
 * handlers and heartbeat emitter beep a monotonic epoch; the watchdog thread
 * checks it periodically and, when the epoch goes stale, logs critically and
 * _exit(70)s so systemd (Restart=always) brings a fresh daemon up — the queue
 * unbinds and `bypass` fails open again. The API-side heartbeat liveness
 * (M2-4) complements this from the control plane.
 */

typedef struct watchdog {
    long timeout_ms;                    /* stale threshold */
    atomic_llong last_beep_ms;          /* CLOCK_MONOTONIC ms of last beep */
} watchdog_t;

void watchdog_init(watchdog_t *w, long timeout_ms);

/* Record liveness (monotonic ms). */
void watchdog_beep(watchdog_t *w);

/* CLOCK_MONOTONIC milliseconds. */
long long watchdog_monotonic_ms(void);

/* Pure decision helper (unit-testable): stale when age > timeout_ms. */
int watchdog_is_stale(long long last_beep_ms, long long now_ms, long timeout_ms);

/*
 * Watchdog thread body: checks every timeout_ms/2; on a stale epoch logs
 * LOG_CRIT and _exit(70). Never returns normally.
 */
void *watchdog_thread(void *arg);

#endif /* NFTMC_DPI_WATCHDOG_H */
