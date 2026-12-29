/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the control-plane DPI bridge (ROADMAP-2.0 Milestone 2):
 * policy push + the resident session (heartbeat tracking, quarantine event
 * handling). Fake daemons via fork; no DB, no root, no daemon binary. */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "dpi_bridge.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

/* Bind+listen on `path`, fork a child that runs `script(listen_fd)` (the
   script accepts as many connections as it needs) and exits. The parent
   closes its listener copy. Returns the child pid (-1 on setup failure). */
static pid_t spawn_scripted(const char *path, void (*script)(int listen_fd)) {
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return -1; }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) { close(fd); return -1; }
    if (pid == 0) {
        script(fd);
        close(fd);
        _exit(0);
    }
    close(fd);
    return pid;
}

static void reap(pid_t pid) {
    if (pid > 0) {
        int status;
        waitpid(pid, &status, 0);
    }
}

static void read_one_line(int fd, char *buf, size_t cap) {
    size_t len = 0;
    for (;;) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n <= 0) break;
        if (c == '\n') break;
        if (len + 1 < cap) buf[len++] = c;
    }
    buf[len] = '\0';
}

static void write_str(int fd, const char *s) {
    ssize_t w = write(fd, s, strlen(s));
    (void)w;
}

/* ---------- push scripts (hello + policy, either order) ---------- */

static void script_push_ok(int lfd) {
    for (int i = 0; i < 2; i++) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) break;
        char line[8192];
        read_one_line(c, line, sizeof(line));
        if (strstr(line, "hello")) {
            write_str(c, "{\"name\":\"nftmc-dpi\",\"proto\":1}\n");
            close(c);
            continue;
        }
        write_str(c, "{\"policy_applied\":true,\"checksum\":\"abc\"}\n");
        close(c);
        return; /* done once the push is answered */
    }
}

static void script_push_reject(int lfd) {
    for (int i = 0; i < 2; i++) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) break;
        char line[8192];
        read_one_line(c, line, sizeof(line));
        if (strstr(line, "hello")) {
            write_str(c, "{\"name\":\"nftmc-dpi\",\"proto\":1}\n");
            close(c);
            continue;
        }
        write_str(c, "{\"policy_rejected\":\"policy checksum mismatch\"}\n");
        close(c);
        return;
    }
}

/* ---------- session script ---------- */

static void script_session(int lfd) {
    int c = accept(lfd, NULL, NULL);
    if (c < 0) return;
    char line[4096];
    read_one_line(c, line, sizeof(line)); /* hello */
    write_str(c, "{\"name\":\"nftmc-dpi\",\"proto\":1,\"version\":\"1.2.0\"}\n");

    write_str(c, "{\"heartbeat\":{\"uptime_ms\":1000}}\n");
    usleep(300 * 1000);

    /* invalid address: must be ignored without killing the session */
    write_str(c,
        "{\"quarantine\":{\"family\":\"ipv4\",\"ip\":\"not-an-ip\","
        "\"timeout\":60,\"mark\":\"0x01000000\",\"rule_id\":1}}\n");
    /* valid address, audit-only mode (no table configured, pool NULL) */
    write_str(c,
        "{\"quarantine\":{\"family\":\"ipv4\",\"ip\":\"198.51.100.23\","
        "\"timeout\":120,\"mark\":\"0x01000000\",\"rule_id\":7}}\n");
    usleep(300 * 1000);

    write_str(c, "{\"heartbeat\":{\"uptime_ms\":2000}}\n");
    sleep(2); /* hold the connection while the parent checks liveness */
    close(c);
}

int main(void) {
    char path[128];
    dpi_bridge_config_t cfg;

    /* ---------- push: accepted ---------- */
    snprintf(path, sizeof(path), "/tmp/nftmc-test-bridge-push-ok.sock");
    pid_t pid = spawn_scripted(path, script_push_ok);
    check(pid > 0, "push-ok daemon spawned");
    if (pid > 0) {
        cfg.pool = NULL; cfg.socket_path = path;
        cfg.quarantine_table = ""; cfg.quarantine_timeout = 60;
        check(dpi_bridge_start(&cfg) == 0, "bridge starts");
        char err[256];
        int rc = dpi_bridge_push_policy(
            "{\"version\":1,\"tenant_id\":1,\"count\":0,\"rules\":[],"
            "\"checksum\":\"abc\"}", err, sizeof(err));
        check(rc == 0, "push accepted");
        dpi_bridge_stop();
        unlink(path);
        reap(pid);
    }

    /* ---------- push: rejected ---------- */
    snprintf(path, sizeof(path), "/tmp/nftmc-test-bridge-push-rej.sock");
    pid = spawn_scripted(path, script_push_reject);
    check(pid > 0, "push-reject daemon spawned");
    if (pid > 0) {
        cfg.pool = NULL; cfg.socket_path = path;
        cfg.quarantine_table = ""; cfg.quarantine_timeout = 60;
        check(dpi_bridge_start(&cfg) == 0, "bridge starts (reject case)");
        char err[256] = "";
        int rc = dpi_bridge_push_policy("{\"version\":1}", err, sizeof(err));
        check(rc == -1, "push rejected");
        check(strstr(err, "checksum mismatch") != NULL,
              "rejection reason surfaced");
        dpi_bridge_stop();
        unlink(path);
        reap(pid);
    }

    /* ---------- push: no daemon ---------- */
    snprintf(path, sizeof(path), "/tmp/nftmc-test-bridge-absent.sock");
    unlink(path);
    cfg.pool = NULL; cfg.socket_path = path;
    cfg.quarantine_table = ""; cfg.quarantine_timeout = 60;
    check(dpi_bridge_start(&cfg) == 0, "bridge starts without daemon");
    {
        char err[256] = "";
        check(dpi_bridge_push_policy("{\"version\":1}", err, sizeof(err)) == -1,
              "push without daemon fails");
        check(err[0] != '\0', "failure carries a reason");
    }
    dpi_bridge_stop();

    /* ---------- session: heartbeats + quarantine handling ---------- */
    snprintf(path, sizeof(path), "/tmp/nftmc-test-bridge-session.sock");
    pid = spawn_scripted(path, script_session);
    check(pid > 0, "session daemon spawned");
    if (pid > 0) {
        cfg.pool = NULL; cfg.socket_path = path;
        cfg.quarantine_table = ""; cfg.quarantine_timeout = 60;
        check(dpi_bridge_start(&cfg) == 0, "bridge starts (session)");
        int seen = 0;
        for (int i = 0; i < 30; i++) {
            if (dpi_bridge_last_heartbeat_ms() >= 0) { seen = 1; break; }
            usleep(100 * 1000);
        }
        check(seen, "heartbeat tracked");
        /* let the session process the quarantine events + the second
           heartbeat, then require a FRESH one (the loop survived them) */
        usleep(1200 * 1000);
        long age = dpi_bridge_last_heartbeat_ms();
        check(age >= 0 && age < 3000, "session survived quarantine events");
        dpi_bridge_stop();
        unlink(path);
        reap(pid);
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
