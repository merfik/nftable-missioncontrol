/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/*
 * nftmc-dpi — standalone DPI inspection daemon (ROADMAP-2.0 Milestone 2).
 *
 * Co-located with nftmc-api on enforcement points. The control plane pushes
 * the dpi_policy.json artifact over the local control socket on apply; the
 * daemon validates (schema + checksum) and swaps it atomically. A self
 * watchdog exits the process when the main loop goes stale so systemd brings
 * a fresh daemon up and the NFQUEUE `bypass` flag fails traffic open again.
 *
 * The NFQUEUE worker (libnetfilter_queue) is compiled in with
 * -DENABLE_DPI=ON; without it the daemon still provides the control/policy
 * machinery but reports `userspace-only` from --version and is not installed
 * by deploy/install.sh.
 */
#include "control.h"
#include "dpi_flow.h"
#include "nfqueue.h"
#include "policy_store.h"
#include "watchdog.h"
#include "nftmc_config.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#ifndef NFTMC_DPI_VERSION
#define NFTMC_DPI_VERSION "0"
#endif

#define DEFAULT_CONFIG "/etc/nftmc-dpi/dpi.conf"

static const char *dpi_build_features(void) {
#ifdef NFTMC_DPI_NFQUEUE
    return "nfqueue";
#else
    return "userspace-only";
#endif
}

static void print_usage(FILE *out) {
    fprintf(out,
            "Usage: nftmc-dpi [CONFIG_PATH]\n"
            "       nftmc-dpi --version | -v\n"
            "       nftmc-dpi --help | -h\n"
            "\n"
            "Runs the nftmc DPI inspection daemon (default config: %s).\n"
            "Build features: %s\n",
            DEFAULT_CONFIG, dpi_build_features());
}

int main(int argc, char **argv) {
    /* CLI utilities must run before daemon startup and never open sockets,
       bind NFQUEUE or touch the running daemon's control socket. */
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0)) {
        printf("nftmc-dpi %s (%s)\n", NFTMC_DPI_VERSION, dpi_build_features());
        return 0;
    }
    if (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        print_usage(stdout);
        return 0;
    }

    openlog(NFTMC_DPI_NAME, LOG_PID, LOG_DAEMON);

    /* Block SIGTERM/SIGINT BEFORE spawning any threads so every worker /
       watchdog / connection thread inherits the blocked mask and sigwait()
       below owns signal-driven shutdown (clean NFQUEUE unbind + socket close). */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    pthread_sigmask(SIG_BLOCK, &set, NULL);

    const char *cfg_path = (argc > 1 && argv[1] && *argv[1]) ? argv[1] : DEFAULT_CONFIG;
    config_t *cfg = config_load(cfg_path); /* NULL => defaults */

    const char *socket_path = config_get_string(cfg, "control_socket",
                                                "/run/nftmc-dpi/control.sock");
    const char *policy_file = config_get_string(cfg, "policy_file",
                                                "/var/lib/nftmc/dpi/dpi_policy.json");
    int heartbeat_ms = config_get_int(cfg, "heartbeat_interval_ms", 5000);
    int watchdog_ms = config_get_int(cfg, "watchdog_timeout_ms", 10000);
    int proto = config_get_int(cfg, "proto_version", 1);

    policy_store_t store;
    policy_store_init(&store, policy_file);
    char err[256] = "";
    if (policy_store_load(&store, err, sizeof(err)) != 0) {
        syslog(LOG_WARNING,
               "nftmc-dpi: starting with empty policy (%s); the control plane "
               "pushes the artifact on apply", err);
    } else {
        char ck[65];
        unsigned long long gen = 0;
        policy_store_snapshot(&store, NULL, ck, &gen);
        syslog(LOG_INFO, "nftmc-dpi: loaded policy artifact %s (generation %llu)",
               policy_file, gen);
        (void)ck;
    }

    watchdog_t wd;
    watchdog_init(&wd, watchdog_ms);
    pthread_t wd_tid;
    if (pthread_create(&wd_tid, NULL, watchdog_thread, &wd) != 0) {
        syslog(LOG_ERR, "nftmc-dpi: cannot start watchdog thread");
        policy_store_free(&store);
        closelog();
        return 1;
    }

#ifdef NFTMC_DPI_NDPI
    /* Initialize nDPI application detection before the NFQUEUE worker so
       every queued packet can be classified. Failing to init nDPI is not
       fatal: the daemon still provides control/policy machinery without
       application detection. */
    char ndpi_err[256] = "";
    if (ndpi_flow_init(ndpi_err, sizeof(ndpi_err)) != 0) {
        syslog(LOG_WARNING, "nftmc-dpi: nDPI init failed: %s; application "
                "detection disabled", ndpi_err);
    } else {
        syslog(LOG_INFO, "nftmc-dpi: nDPI application detection enabled");
    }
#endif

    control_config_t cc = {
        .socket_path = socket_path,
        .proto_version = proto,
        .daemon_version = NFTMC_DPI_VERSION,
        .heartbeat_interval_ms = heartbeat_ms,
        .store = &store,
        .watchdog = &wd,
    };
    control_server_t *cs = control_start(&cc, err, sizeof(err));
    if (!cs) {
        syslog(LOG_ERR, "nftmc-dpi: control socket failed: %s", err);
        policy_store_free(&store);
        closelog();
        return 1;
    }

#ifdef NFTMC_DPI_NFQUEUE
    /* The worker binds the NFQUEUE numbers the policy steers into. Failing
       to start it is fatal: a daemon that claims liveness (hello) without
       enforcing would be worse than none — systemd retries. */
    nfq_config_t nqcfg = {
        .store = &store,
        .control = cs,
        .watchdog = &wd,
        .queue_maxlen = config_get_int(cfg, "queue_maxlen", 5000),
        .fail_open = config_get_int(cfg, "queue_fail_open", 1),
        .quarantine_timeout = config_get_int(cfg, "quarantine_timeout", 3600),
    };
    nfq_worker_t *nq = nfq_worker_start(&nqcfg, err, sizeof(err));
    if (!nq) {
        syslog(LOG_ERR, "nftmc-dpi: NFQUEUE worker failed: %s", err);
        control_stop(cs);
        policy_store_free(&store);
        closelog();
        return 1;
    }
#endif

    /* Tell systemd (Type=notify / WatchdogSec) that startup completed;
       watchdog_thread feeds WATCHDOG=1 while the loops are alive. */
    systemd_notify("READY=1");

    syslog(LOG_INFO,
           "nftmc-dpi %s listening on %s (proto %d, heartbeat %d ms, watchdog %d ms)",
           NFTMC_DPI_VERSION, socket_path, proto, heartbeat_ms, watchdog_ms);

    int sig = 0;
    sigwait(&set, &sig);
    systemd_notify("STOPPING=1");
    syslog(LOG_INFO, "nftmc-dpi: signal %d, shutting down", sig);

#ifdef NFTMC_DPI_NFQUEUE
    nfq_worker_stop(nq);
#endif
#ifdef NFTMC_DPI_NDPI
    ndpi_flow_fini();
#endif
    control_stop(cs);
    policy_store_free(&store);
    config_free(cfg);
    closelog();
    return 0;
}
