/* SPDX-License-Identifier: MIT */
/* Unit tests for terminal concurrency limits and idle configuration. */
#include <stdio.h>
#include "terminal.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    /* total limit 2, one session per user */
    terminal_configure(2, 1, 0);
    check(terminal_idle_seconds() == 0, "idle timeout can be disabled");

    check(terminal_try_acquire(1) == 1, "first user acquires");
    check(terminal_try_acquire(1) == 0, "per-user limit enforced");
    check(terminal_try_acquire(2) == 1, "second user acquires");
    check(terminal_try_acquire(3) == 0, "total limit enforced");

    terminal_release(1);
    check(terminal_try_acquire(3) == 1, "slot reused after release");
    check(terminal_try_acquire(4) == 0, "total limit still enforced");

    terminal_release(2);
    terminal_release(3);

    /* two sessions per user, larger total */
    terminal_configure(8, 2, 1234);
    check(terminal_idle_seconds() == 1234, "idle timeout configured");
    check(terminal_try_acquire(1) == 1, "first of two sessions");
    check(terminal_try_acquire(1) == 1, "second of two sessions");
    check(terminal_try_acquire(1) == 0, "third session rejected");
    terminal_release(1);
    terminal_release(1);
    check(terminal_try_acquire(1) == 1, "session allowed after releases");
    terminal_release(1);

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
