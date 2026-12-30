/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Integration tests for the nftmc-dpi control socket + policy store +
 * watchdog decision logic (ROADMAP-2.0 Milestone 2). Runs the real control
 * server in-process over a temp unix socket; no DB, no root, no NFQUEUE. */
#include <grp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "control.h"
#include "nftmc_dpi_policy.h"
#include "policy_store.h"
#include "watchdog.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

/* ---------- test helpers ---------- */

static int client_connect(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int client_send(int fd, const char *s) {
    size_t len = strlen(s), off = 0;
    while (off < len) {
        ssize_t n = write(fd, s + off, len - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return write(fd, "\n", 1) > 0 ? 0 : -1;
}

/* Read one \n-terminated line (2 s budget) and parse it. */
static json_value_t *client_recv_json(int fd) {
    static char buf[1 << 20];
    size_t len = 0;
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 2000);
        if (pr <= 0) return NULL;
        char tmp[4096];
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0) return NULL;
        for (ssize_t i = 0; i < n; i++) {
            if (len + 1 < sizeof(buf)) buf[len++] = tmp[i];
            if (tmp[i] == '\n') {
                buf[len - 1] = '\0';
                char *perr = NULL;
                json_value_t *j = json_parse(buf, len - 1, &perr);
                free(perr);
                return j;
            }
        }
    }
}

/* Build a schema-valid, checksummed policy document with one queue rule. */
static json_value_t *make_policy(const char *mark, long long rule_id,
                                 long long queue_num) {
    json_value_t *doc = json_object();
    json_object_set(doc, "version", json_number(1));
    json_object_set(doc, "tenant_id", json_number(1));
    json_value_t *st = json_object();
    json_object_set(st, "type", json_string("dpi"));
    json_object_set(st, "mode", json_string("queue"));
    json_object_set(st, "queue_num", json_number((double)queue_num));
    json_value_t *stmts = json_array();
    json_array_push(stmts, st);
    json_value_t *rule = json_object();
    json_object_set(rule, "mark", json_string(mark));
    json_object_set(rule, "rule_id", json_number((double)rule_id));
    json_object_set(rule, "table", json_string("filter"));
    json_object_set(rule, "chain", json_string("pre"));
    json_object_set(rule, "chain_id", json_number(1));
    json_object_set(rule, "statements", stmts);
    json_value_t *rules = json_array();
    json_array_push(rules, rule);
    json_object_set(doc, "rules", rules);
    json_object_set(doc, "count", json_number(1));
    json_object_set(doc, "app_profiles", json_array());
    char sha[65];
    if (dpi_policy_checksum(doc, sha, sizeof(sha)) == 0)
        json_object_set(doc, "checksum", json_string(sha));
    return doc;
}

static void write_policy_file(const char *path, const json_value_t *doc) {
    char *s = json_stringify(doc, 0);
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(s, f);
        fclose(f);
    }
    free(s);
}

static char *policy_text(const json_value_t *doc) {
    return json_stringify(doc, 0);
}

/* ---------- tests ---------- */

int main(void) {
    char sock_path[128], pol_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/nftmc-test-dpi-%d.sock", (int)getpid());
    snprintf(pol_path, sizeof(pol_path), "/tmp/nftmc-test-dpi-%d.json", (int)getpid());
    unlink(sock_path);
    unlink(pol_path);

    /* ---------- policy store: load, apply, snapshot ---------- */
    {
        json_value_t *doc = make_policy("0x01000000", 42, 2);
        write_policy_file(pol_path, doc);

        policy_store_t store;
        policy_store_init(&store, pol_path);
        char err[256];
        check(policy_store_load(&store, err, sizeof(err)) == 0, "store loads artifact");
        char ck[65];
        unsigned long long gen = 0;
        policy_store_snapshot(&store, NULL, ck, &gen);
        check(strcmp(ck, json_get_string(doc, "checksum", "")) == 0,
              "store checksum matches the document");
        check(gen == 1, "load bumps generation once");

        /* tampered push rejected */
        json_value_t *bad = make_policy("0x01000001", 43, 3);
        json_value_t *rules = json_object_get(bad, "rules");
        json_object_set(rules->data.array.items[0], "mark", json_string("0x01000002"));
        check(policy_store_apply_doc(&store, bad, err, sizeof(err)) != 0,
              "tampered policy rejected");
        policy_store_snapshot(&store, NULL, ck, &gen);
        check(gen == 1, "rejected push leaves generation");

        /* schema-invalid push rejected */
        json_value_t *schema_bad = make_policy("0x01000003", 44, 4);
        json_object_set(schema_bad, "count", json_number(9));
        check(policy_store_apply_doc(&store, schema_bad, err, sizeof(err)) != 0,
              "schema-invalid policy rejected");

        /* valid push applied */
        json_value_t *doc2 = make_policy("0x01000004", 45, 5);
        check(policy_store_apply_doc(&store, doc2, err, sizeof(err)) == 0,
              "valid policy applied");
        policy_store_snapshot(&store, NULL, ck, &gen);
        check(gen == 2, "applied push bumps generation");
        check(strcmp(ck, json_get_string(doc2, "checksum", "")) == 0,
              "checksum updated");

        json_free(doc);
        json_free(doc2);
        json_free(bad);
        json_free(schema_bad);
        policy_store_free(&store);
    }

    /* ---------- missing artifact => empty policy ---------- */
    {
        policy_store_t store;
        policy_store_init(&store, "/tmp/nftmc-test-dpi-absent.json");
        char err[256];
        check(policy_store_load(&store, err, sizeof(err)) != 0, "missing artifact -> -1");
        check(strstr(err, "no artifact at") != NULL, "missing artifact error mentions no artifact");
        char ck[65] = "x";
        policy_store_snapshot(&store, NULL, ck, NULL);
        check(ck[0] == '\0', "empty policy has empty checksum");
        policy_store_free(&store);
    }

    /* ---------- unreadable artifact surfaces reason (not "no artifact") ---------- */
    {
        policy_store_t store;
        char dpath[] = "/tmp/nftmc-test-dpi-dir-XXXXXX";
        char *d = mkdtemp(dpath);
        check(d != NULL, "mkdtemp for unreadable artifact test");
        policy_store_init(&store, d);
        char err[256];
        int rc = policy_store_load(&store, err, sizeof(err));
        check(rc != 0, "directory as artifact fails load");
        check(strstr(err, "cannot read artifact at") != NULL,
              "read failure error explains reason, not 'no artifact'");
        policy_store_free(&store);
        if (d) rmdir(d);

        /* Oversized regular file rejected before allocation. */
        char bpath[] = "/tmp/nftmc-test-dpi-big-XXXXXX";
        int bfd = mkstemp(bpath);
        check(bfd >= 0, "mkstemp for oversized artifact test");
        if (bfd >= 0) {
            int trc = ftruncate(bfd, (off_t)17 * 1024 * 1024);
            check(trc == 0, "ftruncate sparse oversized artifact");
            close(bfd);
            policy_store_init(&store, bpath);
            rc = policy_store_load(&store, err, sizeof(err));
            check(rc != 0 && strstr(err, "File too large") != NULL,
                  "oversized artifact rejected with EFBIG");
            policy_store_free(&store);
            unlink(bpath);
        }

        if (geteuid() != 0) {
            char fpath[] = "/tmp/nftmc-test-dpi-0600-XXXXXX";
            int fd = mkstemp(fpath);
            check(fd >= 0, "mkstemp for EACCES artifact test");
            if (fd >= 0) {
                close(fd);
                chmod(fpath, 0000);
                policy_store_init(&store, fpath);
                rc = policy_store_load(&store, err, sizeof(err));
                check(rc != 0 && strstr(err, "Permission denied") != NULL,
                      "EACCES artifact reports Permission denied");
                policy_store_free(&store);
                unlink(fpath);
            }
        }
    }

    /* ---------- watchdog decision ---------- */
    check(!watchdog_is_stale(100, 150, 50), "fresh epoch not stale");
    check(watchdog_is_stale(100, 151, 50), "aged epoch stale");
    check(!watchdog_is_stale(100, 1000, 0), "timeout 0 disables");
    check(!watchdog_epochs_stale(100, 100, 1, 140, 50), "both epochs fresh");
    check(watchdog_epochs_stale(100, 140, 1, 160, 50), "control epoch stale trips");
    check(watchdog_epochs_stale(150, 100, 1, 160, 50),
          "worker epoch stale trips when worker enabled");
    check(!watchdog_epochs_stale(150, 100, 0, 160, 50),
          "worker epoch ignored when worker disabled");
    check(!watchdog_epochs_stale(100, 100, 1, 1000, 0), "timeout 0 disables both");

    /* watchdog_beep / watchdog_worker_beep update their own epoch only */
    {
        watchdog_t wd;
        watchdog_init(&wd, 5000);
        long long c0 = atomic_load(&wd.last_beep_ms);
        struct timespec ts = { 0, 20 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        watchdog_worker_beep(&wd);
        check(atomic_load(&wd.last_beep_ms) == c0 &&
              atomic_load(&wd.worker_beep_ms) >= c0,
              "worker beep touches only the worker epoch");
        watchdog_worker_enable(&wd, 1);
        check(atomic_load(&wd.worker_enabled) == 1, "worker epoch enabled");
        watchdog_worker_enable(&wd, 0);
        check(atomic_load(&wd.worker_enabled) == 0, "worker epoch disabled");
    }

    /* ---------- systemd notify ($NOTIFY_SOCKET datagram protocol) ---------- */
    {
        unsetenv("NOTIFY_SOCKET");
        check(systemd_notify("READY=1") == 0, "no NOTIFY_SOCKET: no-op success");
        setenv("NOTIFY_SOCKET", "", 1);
        check(systemd_notify("READY=1") == 0, "empty NOTIFY_SOCKET: no-op success");

        struct sockaddr_un naddr;
        char npath[sizeof(naddr.sun_path)];
        snprintf(npath, sizeof(npath), "/tmp/nftmc-dpi-ntf-%d.sock", (int)getpid());
        unlink(npath);
        int nfd = socket(AF_UNIX, SOCK_DGRAM, 0);
        memset(&naddr, 0, sizeof(naddr));
        naddr.sun_family = AF_UNIX;
        memcpy(naddr.sun_path, npath, strlen(npath) + 1);
        check(nfd >= 0 && bind(nfd, (struct sockaddr *)&naddr, sizeof(naddr)) == 0,
              "notify receiver socket bound");
        struct timeval tv = { 1, 0 };
        setsockopt(nfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setenv("NOTIFY_SOCKET", npath, 1);
        check(systemd_notify("READY=1") == 0, "READY=1 sent");
        char nbuf[64];
        ssize_t nn = recv(nfd, nbuf, sizeof(nbuf), 0);
        check(nn == 7 && memcmp(nbuf, "READY=1", 7) == 0, "receiver got READY=1");
        check(systemd_notify("WATCHDOG=1") == 0, "WATCHDOG=1 sent");
        nn = recv(nfd, nbuf, sizeof(nbuf), 0);
        check(nn == 10 && memcmp(nbuf, "WATCHDOG=1", 10) == 0,
              "receiver got WATCHDOG=1");
        unsetenv("NOTIFY_SOCKET");
        close(nfd);
        unlink(npath);
    }

    /* ---------- control server over a real socket ---------- */
    {
        json_value_t *doc = make_policy("0x01000000", 42, 2);
        write_policy_file(pol_path, doc);

        policy_store_t store;
        policy_store_init(&store, pol_path);
        char err[256];
        check(policy_store_load(&store, err, sizeof(err)) == 0, "store reloaded");

        watchdog_t wd;
        watchdog_init(&wd, 30000);

        control_config_t cc = {
            .socket_path = sock_path,
            .proto_version = 1,
            .daemon_version = "1.2.0-test",
            .heartbeat_interval_ms = 0, /* manual ticks */
            .store = &store,
            .watchdog = &wd,
        };
        control_server_t *cs = control_start(&cc, err, sizeof(err));
        check(cs != NULL, "control server starts");
        if (!cs) {
            printf("%d checks, %d failures\n", checks, failures);
            return failures ? 1 : 0;
        }
        struct stat st;
        check(stat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode), "socket file exists");
        check((st.st_mode & 0777) == 0660, "socket file mode is 0660");

        /* Regression (lab M2-5): chown on the path (not fchown on lfd) must
           change st_gid of the socket file on disk. Pick another group the
           test user belongs to (CI runners have e.g. docker group). */
        {
            gid_t groups[64];
            int ng = getgroups(64, groups);
            int picked = 0;
            for (int i = 0; i < ng; i++) {
                if (groups[i] == getegid() || groups[i] == st.st_gid) continue;
                struct group *gr = getgrgid(groups[i]);
                if (!gr) continue;
                control_set_socket_owner(sock_path, gr->gr_name);
                struct stat st2;
                check(stat(sock_path, &st2) == 0 && st2.st_gid == groups[i] &&
                      (st2.st_mode & 0777) == 0660,
                      "control_set_socket_owner changes on-disk socket group");
                picked = 1;
                break;
            }
            (void)picked;
            /* Restore egid and verify restore works too. */
            gid_t eg = getegid();
            struct group *og = getgrgid(eg);
            if (og) control_set_socket_owner(sock_path, og->gr_name);
            check(stat(sock_path, &st) == 0 && st.st_gid == eg,
                  "socket group restored to egid");
        }
        /* Unknown group: no-op, socket remains usable at 0660. */
        control_set_socket_owner(sock_path, "nftmc-nonexistent-group-xyz");
        check(stat(sock_path, &st) == 0 && (st.st_mode & 0777) == 0660,
              "unknown group leaves socket mode 0660");

        int fd = client_connect(sock_path);
        check(fd >= 0, "client connects");
        if (fd >= 0) {
            /* hello */
            check(client_send(fd, "{\"hello\":1}") == 0, "hello sent");
            json_value_t *r = client_recv_json(fd);
            check(r != NULL, "hello answered");
            if (r) {
                check(strcmp(json_get_string(r, "name", ""), "nftmc-dpi") == 0,
                      "hello name");
                check(json_get_number(r, "proto", 0) == 1, "hello proto");
                check(strcmp(json_get_string(r, "version", ""), "1.2.0-test") == 0,
                      "hello version");
                char ck[65];
                policy_store_snapshot(&store, NULL, ck, NULL);
                check(strcmp(json_get_string(r, "policy_checksum", ""), ck) == 0,
                      "hello carries the loaded checksum");
                check(json_get_number(r, "pid", 0) == getpid(), "hello pid");
                json_free(r);
            }

            /* ping */
            client_send(fd, "{\"ping\":1}");
            r = client_recv_json(fd);
            check(r && json_get_number(r, "pong", 0) == 1, "ping -> pong");
            json_free(r);

            /* malformed + unknown */
            client_send(fd, "not json");
            r = client_recv_json(fd);
            check(r && strstr(json_get_string(r, "error", ""), "malformed") != NULL,
                  "malformed rejected");
            json_free(r);
            client_send(fd, "{\"foo\":1}");
            r = client_recv_json(fd);
            check(r && strstr(json_get_string(r, "error", ""), "unknown") != NULL,
                  "unknown request rejected");
            json_free(r);

            /* tampered policy push */
            json_value_t *bad = make_policy("0x01000001", 43, 3);
            json_value_t *brules = json_object_get(bad, "rules");
            json_object_set(brules->data.array.items[0], "mark", json_string("0x01000009"));
            char *bt = policy_text(bad);
            char *bmsg = malloc(strlen(bt) + 64);
            sprintf(bmsg, "{\"policy\":%s}", bt);
            check(client_send(fd, bmsg) == 0, "tampered push sent");
            r = client_recv_json(fd);
            check(r && json_get_string(r, "policy_rejected", NULL) != NULL,
                  "tampered push rejected over the wire");
            json_free(r);
            free(bmsg);
            free(bt);
            json_free(bad);

            /* valid policy push (embedded checksum) */
            json_value_t *doc2 = make_policy("0x01000005", 46, 7);
            char *d2t = policy_text(doc2);
            char *pmsg = malloc(strlen(d2t) + 64);
            sprintf(pmsg, "{\"policy\":%s}", d2t);
            check(client_send(fd, pmsg) == 0, "valid push sent");
            r = client_recv_json(fd);
            check(r && json_get_bool(r, "policy_applied", 0), "valid push applied");
            char ck2[65];
            policy_store_snapshot(&store, NULL, ck2, NULL);
            check(strcmp(ck2, json_get_string(doc2, "checksum", "")) == 0,
                  "store checksum updated");
            json_free(r);
            free(pmsg);
            free(d2t);

            /* message-level checksum for a doc without one (lenient path) */
            json_value_t *doc3 = make_policy("0x01000006", 47, 8);
            char sha[65];
            check(dpi_policy_checksum(doc3, sha, sizeof(sha)) == 0,
                  "fixture checksum");
            json_value_t *doc4 = json_clone(doc3);
            json_object_set(doc4, "checksum", json_string("")); /* strip it */
            char *d4t = policy_text(doc4);
            char *lmsg = malloc(strlen(d4t) + 256);
            sprintf(lmsg, "{\"policy\":%s,\"checksum\":\"%s\"}", d4t, sha);
            check(client_send(fd, lmsg) == 0, "lenient push sent");
            r = client_recv_json(fd);
            check(r && json_get_bool(r, "policy_applied", 0),
                  "message-level checksum accepted");
            json_free(r);
            free(lmsg);
            free(d4t);
            json_free(doc3);
            json_free(doc4);
            json_free(doc2);

            /* hello reflects the new policy (compare against the captured
               checksum — doc3/doc4 are freed below) */
            client_send(fd, "{\"hello\":1}");
            r = client_recv_json(fd);
            check(r && strcmp(json_get_string(r, "policy_checksum", ""), sha) == 0,
                  "hello shows the pushed checksum");
            json_free(r);

            /* heartbeat tick */
            long long before_tick = atomic_load(&wd.last_beep_ms);
            control_heartbeat_tick(cs);
            check(atomic_load(&wd.last_beep_ms) >= before_tick,
                  "heartbeat tick beeps the control liveness epoch");
            r = client_recv_json(fd);
            check(r && json_object_get(r, "heartbeat") != NULL, "heartbeat received");
            if (r) {
                json_value_t *hb = json_object_get(r, "heartbeat");
                check(hb && json_object_get(hb, "policy_checksum") != NULL &&
                          json_object_get(hb, "generation") != NULL &&
                          json_object_get(hb, "uptime_ms") != NULL,
                      "heartbeat fields");
                json_free(r);
            }

            /* quarantine broadcast */
            size_t n = control_emit_quarantine(cs, "ipv4", "198.51.100.23",
                                               1800, "0x01000005", 46);
            check(n >= 1, "quarantine delivered");
            r = client_recv_json(fd);
            check(r && json_object_get(r, "quarantine") != NULL, "quarantine received");
            if (r) {
                json_value_t *q = json_object_get(r, "quarantine");
                check(q && strcmp(json_get_string(q, "ip", ""), "198.51.100.23") == 0 &&
                          strcmp(json_get_string(q, "family", ""), "ipv4") == 0 &&
                          json_get_number(q, "timeout", 0) == 1800,
                      "quarantine fields");
                json_free(r);
            }

            /* second connection receives broadcasts too */
            int fd2 = client_connect(sock_path);
            check(fd2 >= 0, "second client connects");
            /* connect() completes via the listen backlog before the server's
               accept() runs — wait for the registry to catch up. */
            for (int w = 0; w < 100 && control_connection_count(cs) < 2; w++)
                usleep(10 * 1000);
            check(control_connection_count(cs) == 2, "two connections registered");
            control_heartbeat_tick(cs);
            json_value_t *r2 = client_recv_json(fd2);
            check(r2 && json_object_get(r2, "heartbeat") != NULL,
                  "second client gets the heartbeat");
            json_free(r2);
            close(fd2);
            /* give the server a moment to observe the close */
            struct pollfd pp = { .fd = fd2, .events = POLLIN, .revents = 0 };
            poll(&pp, 1, 100);
            usleep(100 * 1000);

            close(fd);
        }

        control_stop(cs);
        check(access(sock_path, F_OK) != 0, "socket unlinked on stop");
        json_free(doc);
        policy_store_free(&store);
    }

    /* Idle daemon liveness: with heartbeat emission disabled (interval 0) and
       no client requests, the periodic tick thread must still keep the
       control liveness epoch fresh (otherwise the watchdog self-kills an
       idle-but-healthy daemon). */
    {
        char spath[128];
        snprintf(spath, sizeof(spath), "/tmp/nftmc-dpi-idle-%d.sock", (int)getpid());
        unlink(spath);
        policy_store_t store2;
        policy_store_init(&store2, "");
        watchdog_t wd2;
        watchdog_init(&wd2, 1000); /* step = min(max(1000/3,50)) -> ~333ms */
        control_config_t cc2 = {
            .socket_path = spath,
            .proto_version = 1,
            .daemon_version = "idle-test",
            .heartbeat_interval_ms = 0,
            .store = &store2,
            .watchdog = &wd2,
        };
        char err2[128] = "";
        control_server_t *cs2 = control_start(&cc2, err2, sizeof(err2));
        check(cs2 != NULL, "idle control server started");
        if (cs2) {
            long long init_beep = atomic_load(&wd2.last_beep_ms);
            struct timespec ts = { 0, 650 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            check(atomic_load(&wd2.last_beep_ms) > init_beep,
                  "idle control epoch is beeped periodically without requests");
            long long age = watchdog_monotonic_ms() -
                            atomic_load(&wd2.last_beep_ms);
            check(age < 450, "idle control epoch stays fresh without requests");
            check(!watchdog_epochs_stale(atomic_load(&wd2.last_beep_ms),
                                         atomic_load(&wd2.worker_beep_ms),
                                         0, watchdog_monotonic_ms(), 1000),
                  "idle daemon is not considered stale");
            control_stop(cs2); /* must also return promptly */
        }
        policy_store_free(&store2);
        unlink(spath);
    }

    unlink(pol_path);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
