/* SPDX-License-Identifier: MIT */
/* Unit tests for diagnostics input validation. */
#include <stdio.h>
#include "diagnostics.h"

static int failures = 0;
static int checks = 0;

static void check(const char *host, int expected) {
    checks++;
    int got = diagnostics_host_is_valid(host);
    if (got != expected) {
        printf("FAIL: host [%s] expected %d got %d\n", host ? host : "(null)", expected, got);
        failures++;
    }
}

int main(void) {
    check("10.0.0.1", 1);
    check("192.168.1.1", 1);
    check("fe80::1", 1);
    check("2001:db8::1", 1);
    check("example.com", 1);
    check("host-1.example.com", 1);
    check("localhost", 1);
    check(NULL, 0);
    check("", 0);
    check("-c", 0);                 /* option injection */
    check("--help", 0);
    check("1.2.3.4; rm -rf /", 0);
    check("$(reboot)", 0);
    check("a b", 0);
    check("host\nother", 0);
    check("host`id`", 0);
    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
