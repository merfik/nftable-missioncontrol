/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the DPI feature gate (ROADMAP-2.0 Milestone 1): the control
 * socket probe against fake daemons. No DB, no root. */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "dpi.h"

static int failures = 0;
static int checks = 0;

static void expect_true(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

/*
 * Create a listening unix socket and fork a fake daemon. The child accepts
 * one connection, drains the hello, then either answers with `response`
 * (respond=1) or stays silent past the probe timeout (respond=0). Returns
 * the listening fd (parent keeps it only until fork) and the child pid.
 */
static pid_t spawn_fake_daemon(const char *path, const char *response, int respond) {
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { printf("FAIL: socket()\n"); failures++; return -1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        printf("FAIL: socket path too long: %s\n", path);
        failures++;
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4) != 0) {
        printf("FAIL: bind/listen %s\n", path);
        failures++;
        close(fd);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        printf("FAIL: fork()\n");
        failures++;
        close(fd);
        return -1;
    }
    if (pid == 0) {
        /* child: one accept, then answer or stay silent */
        int c = accept(fd, NULL, NULL);
        close(fd);
        if (c >= 0) {
            char buf[256];
            ssize_t n = read(c, buf, sizeof(buf) - 1);
            (void)n;
            if (respond && response) {
                ssize_t w = write(c, response, strlen(response));
                (void)w;
            } else {
                usleep(1500 * 1000); /* silent well past the probe timeout */
            }
            close(c);
        }
        _exit(0);
    }
    close(fd); /* parent does not need the listener */
    return pid;
}

static void reap(pid_t pid) {
    if (pid > 0) {
        int status;
        waitpid(pid, &status, 0);
    }
}

static void run_case(const char *tag, const char *response, int respond,
                     int proto_min, int timeout_ms, int expect_registered) {
    char path[128];
    snprintf(path, sizeof(path), "/tmp/nftmc-test-gate-%s.sock", tag);
    pid_t pid = spawn_fake_daemon(path, response, respond);
    if (pid < 0) return;
    dpi_gate_configure(path, proto_min, timeout_ms);
    char err[256] = "";
    json_value_t *info = NULL;
    int reg = dpi_gate_probe(err, sizeof(err), &info);
    char what[256];
    snprintf(what, sizeof(what), "%s: registered=%d (err: %.180s)", tag, reg, err);
    expect_true(reg == expect_registered, what);
    if (expect_registered) {
        expect_true(info != NULL, "info document returned on success");
    } else {
        expect_true(info == NULL, "no info document on failure");
        expect_true(err[0] != '\0', "failure carries a reason");
    }
    json_free(info);
    unlink(path);
    reap(pid);
}

int main(void) {
    /* registered: daemon answers with a sufficient protocol */
    run_case("ok1", "{\"name\":\"nftmc-dpi\",\"proto\":1}\n", 1, 1, 2000, 1);
    /* exact minimum */
    run_case("okmin", "{\"name\":\"nftmc-dpi\",\"proto\":2}\n", 1, 2, 2000, 1);
    /* newer protocol than required */
    run_case("oknew", "{\"name\":\"nftmc-dpi\",\"proto\":7}\n", 1, 1, 2000, 1);
    /* older protocol than required */
    run_case("old", "{\"name\":\"nftmc-dpi\",\"proto\":0}\n", 1, 1, 2000, 0);
    /* protocol field missing / wrong type */
    run_case("noproto", "{\"name\":\"nftmc-dpi\"}\n", 1, 1, 2000, 0);
    run_case("strproto", "{\"proto\":\"1\"}\n", 1, 1, 2000, 0);
    /* malformed answer */
    run_case("garbage", "not json at all\n", 1, 1, 2000, 0);
    run_case("empty", "", 1, 1, 2000, 0);
    /* daemon accepts but never answers -> probe timeout */
    run_case("silent", NULL, 0, 1, 150, 0);

    /* no socket at all: fail closed */
    {
        dpi_gate_configure("/tmp/nftmc-test-gate-absent.sock", 1, 200);
        char err[256] = "";
        checks++;
        int reg = dpi_gate_probe(err, sizeof(err), NULL);
        if (reg != 0 || !err[0]) {
            printf("FAIL: missing socket must fail closed (reg=%d err=%s)\n", reg, err);
            failures++;
        }
    }

    /* configure() keeps sane defaults for bad inputs */
    dpi_gate_configure(NULL, 0, 0);
    checks++;
    if (dpi_gate_proto_min() <= 0) {
        printf("FAIL: proto_min must stay positive after bad configure\n");
        failures++;
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
