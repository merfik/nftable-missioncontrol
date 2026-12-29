/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "watchdog.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

void watchdog_init(watchdog_t *w, long timeout_ms) {
    if (!w) return;
    w->timeout_ms = timeout_ms > 0 ? timeout_ms : 10000;
    atomic_store_explicit(&w->last_beep_ms, watchdog_monotonic_ms(),
                          memory_order_relaxed);
    atomic_store_explicit(&w->worker_beep_ms, watchdog_monotonic_ms(),
                          memory_order_relaxed);
    atomic_store_explicit(&w->worker_enabled, 0, memory_order_relaxed);
}

void watchdog_beep(watchdog_t *w) {
    if (!w) return;
    atomic_store_explicit(&w->last_beep_ms, watchdog_monotonic_ms(),
                          memory_order_relaxed);
}

void watchdog_worker_enable(watchdog_t *w, int enabled) {
    if (!w) return;
    if (enabled) {
        atomic_store_explicit(&w->worker_beep_ms, watchdog_monotonic_ms(),
                              memory_order_relaxed);
    }
    atomic_store_explicit(&w->worker_enabled, enabled ? 1 : 0,
                          memory_order_relaxed);
}

void watchdog_worker_beep(watchdog_t *w) {
    if (!w) return;
    atomic_store_explicit(&w->worker_beep_ms, watchdog_monotonic_ms(),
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

int watchdog_epochs_stale(long long ctrl_beep_ms, long long worker_beep_ms,
                          int worker_enabled, long long now_ms,
                          long timeout_ms) {
    if (timeout_ms <= 0) return 0;
    if (watchdog_is_stale(ctrl_beep_ms, now_ms, timeout_ms)) return 1;
    if (worker_enabled &&
        watchdog_is_stale(worker_beep_ms, now_ms, timeout_ms)) return 1;
    return 0;
}

int systemd_notify(const char *state) {
    if (!state || !*state) return -1;
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || !*path) return 0; /* not running under systemd notify */

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    socklen_t addrlen;
    if (path[0] == '@') {
        /* abstract namespace socket: leading NUL + name without '@' */
        size_t n = strlen(path + 1);
        if (n + 1 >= sizeof(addr.sun_path)) { close(fd); return -1; }
        memcpy(addr.sun_path + 1, path + 1, n);
        addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    } else {
        size_t n = strlen(path);
        if (n >= sizeof(addr.sun_path)) { close(fd); return -1; }
        memcpy(addr.sun_path, path, n + 1);
        addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
    }
    ssize_t n = sendto(fd, state, strlen(state), MSG_NOSIGNAL,
                       (struct sockaddr *)&addr, addrlen);
    close(fd);
    return n == (ssize_t)strlen(state) ? 0 : -1;
}

void *watchdog_thread(void *arg) {
    watchdog_t *w = (watchdog_t *)arg;
    if (!w) return NULL;
    long half = w->timeout_ms / 2;
    if (half < 50) half = 50;
    for (;;) {
        struct timespec ts = { half / 1000, (half % 1000) * 1000000L };
        nanosleep(&ts, NULL);
        long long now = watchdog_monotonic_ms();
        long long ctrl = atomic_load_explicit(&w->last_beep_ms,
                                              memory_order_relaxed);
        long long work = atomic_load_explicit(&w->worker_beep_ms,
                                              memory_order_relaxed);
        int won = atomic_load_explicit(&w->worker_enabled,
                                       memory_order_relaxed);
        if (watchdog_epochs_stale(ctrl, work, won, now, w->timeout_ms)) {
            syslog(LOG_CRIT,
                   "nftmc-dpi watchdog: liveness epoch stale for > %ld ms "
                   "(ctrl age %lld ms, worker age %lld ms, worker enabled %d); "
                   "exiting so the queue unbinds and traffic fails open "
                   "(queue bypass)",
                   w->timeout_ms, now - ctrl, now - work, won);
            _exit(70);
        }
        /* Feed systemd's external watchdog while the loops are alive; a
           whole-process freeze (e.g. SIGSTOP) stops these datagrams. */
        systemd_notify("WATCHDOG=1");
    }
    return NULL;
}
