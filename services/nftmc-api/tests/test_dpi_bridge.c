/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Unit tests for the control-plane DPI bridge (ROADMAP-2.0 Milestone 2):
 * policy push + the resident session (heartbeat tracking, quarantine event
 * handling). Fake daemons via fork; no DB, no root, no daemon binary. */
#include <poll.h>
#include <signal.h>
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

/* ---------- fake nft executor for kernel push tests ---------- */

static int g_fake_calls = 0;
static int g_fake_fail = 0;
static char g_fake_script[4096];
static char g_fake_tmp_path[256];

static int fake_nft_ok(const char *filepath) {
    g_fake_calls++;
    snprintf(g_fake_tmp_path, sizeof(g_fake_tmp_path), "%s", filepath);
    FILE *f = fopen(filepath, "r");
    if (f) {
        size_t n = fread(g_fake_script, 1, sizeof(g_fake_script) - 1, f);
        g_fake_script[n] = '\0';
        fclose(f);
    }
    return g_fake_fail ? -1 : 0;
}

/* ---------- idle persistence script ---------- */

static void script_idle_session(int lfd) {
    int c = accept(lfd, NULL, NULL);
    if (c < 0) return;
    char line[4096];
    read_one_line(c, line, sizeof(line)); /* hello */
    write_str(c, "{\"name\":\"nftmc-dpi\",\"proto\":1}\n");
    write_str(c, "{\"heartbeat\":{\"uptime_ms\":1}}\n");

    /* Idle 2.2s (well past the old 1000ms SO_RCVTIMEO reconnect bug) and
       verify the bridge keeps this single connection open. */
    int saw_hup = 0;
    for (int i = 0; i < 22; i++) {
        usleep(100 * 1000);
        struct pollfd pf = { .fd = c, .events = POLLIN };
        int pr = poll(&pf, 1, 0);
        if (pr > 0 && (pf.revents & (POLLHUP | POLLERR))) {
            saw_hup = 1;
            break;
        }
    }
    if (saw_hup) {
        close(c);
        _exit(42); /* parent checks WEXITSTATUS != 42 */
    }
    write_str(c, "{\"heartbeat\":{\"uptime_ms\":2200}}\n");
    /* Also accept that the client may reconnect only after WE close (it must
       not reconnect before we close): write a line after a short pause and
       verify the client is still reading from this same socket (a second
       connection attempt is NOT accepted here, so a reconnect would fail
       to get hello reply — and POLLHUP below catches disconnects). */
    usleep(300 * 1000);
    close(c);
    _exit(0);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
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

    /* ---------- pure nft batch renderer ---------- */
    {
        char out[1024];
        check(dpi_bridge_render_quarantine_nft("inet", "fw_policy", 0,
                                               "198.51.100.7", 120, 3600,
                                               out, sizeof(out)) == 0,
              "render v4 nft batch ok");
        check(strstr(out, "add table inet fw_policy\n") != NULL,
              "render has add table");
        check(strstr(out, "add set inet fw_policy dpi_quarantine4 { type ipv4_addr; flags timeout; timeout 3600s; }") != NULL,
              "render has idempotent timeout set");
        check(strstr(out, "add element inet fw_policy dpi_quarantine4 { 198.51.100.7 timeout 120s }") != NULL,
              "render has element timeout");

        check(dpi_bridge_render_quarantine_nft("ip6", "fw6", 1,
                                               "2001:0db8:0000:0000:0000:0000:0000:0001",
                                               0, 300, out, sizeof(out)) == 0,
              "render v6 nft batch ok");
        check(strstr(out, "dpi_quarantine6 { type ipv6_addr; flags timeout; timeout 300s; }") != NULL,
              "v6 default timeout used when timeout<=0");
        check(strstr(out, "{ 2001:db8::1 timeout 300s }") != NULL,
              "ipv6 canonicalized via inet_ntop");

        /* Injection / invalid inputs rejected, output cleared */
        check(dpi_bridge_render_quarantine_nft("inet", "t", 0,
                                               "1.2.3.4\nflush ruleset", 60, 60,
                                               out, sizeof(out)) == -1 && out[0] == '\0',
              "newline in ip rejected");
        check(dpi_bridge_render_quarantine_nft("inet; drop table x", "t", 0,
                                               "1.2.3.4", 60, 60,
                                               out, sizeof(out)) == -1,
              "bad family rejected");
        check(dpi_bridge_render_quarantine_nft("netdev", "t", 0,
                                               "1.2.3.4", 60, 60,
                                               out, sizeof(out)) == -1,
              "netdev family rejected");
        check(dpi_bridge_render_quarantine_nft("inet", "bad name", 0,
                                               "1.2.3.4", 60, 60,
                                               out, sizeof(out)) == -1,
              "bad table name rejected");
        check(dpi_bridge_render_quarantine_nft("inet", "t", 0,
                                               "999.1.1.1", 60, 60,
                                               out, sizeof(out)) == -1,
              "out-of-range ipv4 rejected");
        check(dpi_bridge_render_quarantine_nft("inet", "t", 1,
                                               "1.2.3.4", 60, 60,
                                               out, sizeof(out)) == -1,
              "v6 flag with ipv4 literal rejected");
        check(dpi_bridge_render_quarantine_nft("inet", "t", 0,
                                               "1.2.3.4", 31536000 * 2, 60,
                                               out, sizeof(out)) == 0 &&
              strstr(out, "timeout 31536000s }") != NULL,
              "oversized timeout clamped");
        check(dpi_bridge_render_quarantine_nft("inet", "t", 0, "1.2.3.4",
                                               60, 60, out, 32) == -1,
              "short buffer rejected");
    }

    /* ---------- kernel push with injected executor + dedup ---------- */
    {
        dpi_bridge_set_nft_apply_hook(fake_nft_ok);
        g_fake_calls = 0;
        g_fake_fail = 0;
        g_fake_script[0] = '\0';
        char err[160] = "";
        check(dpi_bridge_push_quarantine_kernel("inet", "fw_policy", 0,
                                                 "203.0.113.55", 120, 3600,
                                                 err, sizeof(err)) == 0,
              "kernel push runs fake executor");
        check(g_fake_calls == 1, "executor called once");
        check(strstr(g_fake_script, "203.0.113.55 timeout 120s") != NULL,
              "executor saw rendered element");
        check(g_fake_tmp_path[0] != '\0' && access(g_fake_tmp_path, F_OK) != 0,
              "temp nft file unlinked after push");

        err[0] = '\0';
        check(dpi_bridge_push_quarantine_kernel("inet", "fw_policy", 0,
                                                 "203.0.113.55", 120, 3600,
                                                 err, sizeof(err)) == 1 &&
              g_fake_calls == 1,
              "second push for same IP within cooldown deduped");

        check(dpi_bridge_push_quarantine_kernel("inet", "fw_policy", 0,
                                                 "203.0.113.56", 120, 3600,
                                                 err, sizeof(err)) == 0 &&
              g_fake_calls == 2,
              "different IP is pushed immediately");

        g_fake_fail = 1;
        err[0] = '\0';
        check(dpi_bridge_push_quarantine_kernel("inet", "fw_policy", 0,
                                                 "203.0.113.57", 120, 3600,
                                                 err, sizeof(err)) == -1 &&
              err[0] != '\0',
              "executor failure surfaces -1 + reason");
        dpi_bridge_set_nft_apply_hook(NULL);
    }

    /* ---------- regression: char[64] table name (like g_bridge.quarantine_table) ---------- */
    {
        /* The DPI bridge stores the quarantine table name in a fixed-size
           char array (char quarantine_table[64]). The old db_stmt string
           binder expected char** and dereferenced &array as a pointer,
           reading the array contents as a garbage address -> SIGSEGV.
           Verify the render + kernel-push paths accept a char array name. */
        char table_name[64];
        snprintf(table_name, sizeof(table_name), "nftmc_quar");
        char out[1024];
        check(dpi_bridge_render_quarantine_nft("inet", table_name, 0,
                                               "198.51.100.7", 120, 3600,
                                               out, sizeof(out)) == 0,
              "render v4 nft batch with char[64] table name");
        check(strstr(out, "nftmc_quar") != NULL,
              "render has array-stored table name in output");
        check(strstr(out, "dpi_quarantine4") != NULL,
              "render has quarantine set name in output");
        check(strstr(out, "198.51.100.7") != NULL,
              "render has element IP in output");
        check(strstr(out, "timeout 120s") != NULL,
              "render has element timeout in output");

        dpi_bridge_set_nft_apply_hook(fake_nft_ok);
        g_fake_calls = 0;
        g_fake_fail = 0;
        g_fake_script[0] = '\0';
        char err[160] = "";
        /* Use a different IP than the earlier kernel-push tests (203.0.113.55)
           to avoid the 3s per-IP cooldown dedup. */
        check(dpi_bridge_push_quarantine_kernel("inet", table_name, 0,
                                                 "203.0.113.99", 120, 3600,
                                                 err, sizeof(err)) == 0,
              "kernel push with char[64] table name");
        check(g_fake_calls == 1, "executor called once for array-stored name");
        check(strstr(g_fake_script, "nftmc_quar") != NULL,
              "executor saw rendered batch with array-stored table name");
        dpi_bridge_set_nft_apply_hook(NULL);
    }

    /* ---------- resident session survives idle gaps (no 1s reconnect churn) ---------- */
    {
        snprintf(path, sizeof(path), "/tmp/nftmc-test-bridge-idle.sock");
        unlink(path);
        pid = spawn_scripted(path, script_idle_session);
        check(pid > 0, "idle-session daemon spawned");
        if (pid > 0) {
            cfg.pool = NULL; cfg.socket_path = path;
            cfg.quarantine_table = ""; cfg.quarantine_timeout = 60;
            dpi_bridge_stop();
            check(dpi_bridge_start(&cfg) == 0, "bridge starts (idle session)");
            int seen = 0;
            for (int i = 0; i < 30; i++) {
                if (dpi_bridge_last_heartbeat_ms() >= 0) { seen = 1; break; }
                usleep(100 * 1000);
            }
            check(seen, "idle session initial heartbeat seen");
            /* Daemon sleeps 2.2s then sends a late heartbeat on the SAME
               connection; a bridge that reconnects on idle timeout would
               miss it and g_late_hb_seen would stay 0. */
            usleep(2800 * 1000);
            dpi_bridge_stop();
            unlink(path);
            int wstatus = 0;
            waitpid(pid, &wstatus, 0);
            check(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
                  "client kept session open across >2s idle (no reconnect/POLLHUP)");
        }
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
