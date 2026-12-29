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
    atomic_llong last_beep_ms;          /* control/heartbeat loop epoch (ms) */
    atomic_llong worker_beep_ms;        /* NFQUEUE worker loop epoch (ms) */
    atomic_int worker_enabled;          /* 1 while an NFQUEUE worker runs */
} watchdog_t;

void watchdog_init(watchdog_t *w, long timeout_ms);

/* Record control/heartbeat loop liveness (monotonic ms). */
void watchdog_beep(watchdog_t *w);

/* Enable/disable and record NFQUEUE worker loop liveness. */
void watchdog_worker_enable(watchdog_t *w, int enabled);
void watchdog_worker_beep(watchdog_t *w);

/* CLOCK_MONOTONIC milliseconds. */
long long watchdog_monotonic_ms(void);

/* Pure decision helper (unit-testable): stale when age > timeout_ms. */
int watchdog_is_stale(long long last_beep_ms, long long now_ms, long timeout_ms);

/* Pure decision across both epochs: control epoch stale, or worker enabled
 * and its epoch stale; timeout_ms <= 0 disables. */
int watchdog_epochs_stale(long long ctrl_beep_ms, long long worker_beep_ms,
                          int worker_enabled, long long now_ms,
                          long timeout_ms);

/*
 * Minimal sd_notify(3) over $NOTIFY_SOCKET (no libsystemd dependency).
 * Supports filesystem paths and abstract sockets (leading '@'). No-op
 * returning 0 when NOTIFY_SOCKET is unset or empty. Returns 0 on success,
 * -1 on socket/send error.
 */
int systemd_notify(const char *state);

/*
 * Watchdog thread body: checks every timeout_ms/2. While neither epoch is
 * stale it also emits systemd_notify("WATCHDOG=1") (so systemd's WatchdogSec
 * catches a fully frozen/SIGSTOP'd process, where this thread cannot run).
 * On a stale epoch logs LOG_CRIT and _exit(70). Never returns normally.
 */
void *watchdog_thread(void *arg);

#endif /* NFTMC_DPI_WATCHDOG_H */
