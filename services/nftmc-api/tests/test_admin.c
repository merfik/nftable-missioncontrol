/* SPDX-License-Identifier: MIT */
/* Unit tests for admin input validators. */
#include <stdio.h>
#include <string.h>
#include "admin.h"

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
    check(admin_username_is_valid("admin"), "username admin");
    check(admin_username_is_valid("a.b-c_1"), "username charset");
    check(!admin_username_is_valid(""), "username empty");
    check(!admin_username_is_valid(NULL), "username NULL");
    check(!admin_username_is_valid("bad name"), "username space");
    check(!admin_username_is_valid("bad;name"), "username semicolon");
    check(!admin_username_is_valid("bad/name"), "username slash");

    char longname[80];
    memset(longname, 'a', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    check(!admin_username_is_valid(longname), "username too long");

    check(admin_role_is_valid("admin"), "role admin");
    check(admin_role_is_valid("operator"), "role operator");
    check(admin_role_is_valid("viewer"), "role viewer");
    check(!admin_role_is_valid("root"), "role root rejected");
    check(!admin_role_is_valid(""), "role empty rejected");
    check(!admin_role_is_valid(NULL), "role NULL rejected");

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
