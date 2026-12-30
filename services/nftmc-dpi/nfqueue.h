/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_NFQUEUE_H
#define NFTMC_DPI_NFQUEUE_H

#include "control.h"
#include "policy_store.h"

/*
 * NFQUEUE worker (ROADMAP-2.0 Milestone 2).
 *
 * Binds the NFQUEUE numbers the current dpi_policy.json steers into, runs the
 * dissectors + verdict matcher on each queued packet and issues kernel
 * verdicts (NF_ACCEPT / NF_DROP). Quarantine verdicts are pushed to the
 * control plane over the control socket for insertion into the system-owned
 * @dpi_quarantine4/6 sets.
 *
 * Fail-open hardening (roadmap): every queue gets a length limit
 * (queue_maxlen) and, unless configured otherwise, NFQA_CFG_F_FAIL_OPEN —
 * a full queue accepts packets instead of dropping them. Combined with the
 * daemon self-watchdog (a hung daemon exits, the queue unbinds, and the
 * kernel's `queue ... bypass` fails traffic open), neither overload nor a
 * hang can stall the dataplane.
 *
 * Compiled only when the daemon is built with -DENABLE_DPI=ON and
 * libnetfilter_queue is detected (NFTMC_DPI_NFQUEUE); minimal builds keep
 * working without it.
 */

#ifdef NFTMC_DPI_NFQUEUE

typedef struct nfq_worker nfq_worker_t;

typedef struct {
    policy_store_t *store;      /* current policy (generation-checked) */
    control_server_t *control;  /* quarantine event emission */
    watchdog_t *watchdog;       /* optional worker-loop liveness epoch */
    int queue_maxlen;           /* packets per kernel queue (default 5000) */
    int fail_open;              /* 1: full queue => accept (default);
                                   0: full queue => drop (roadmap drop policy) */
    long quarantine_timeout;    /* quarantine element timeout, seconds */
} nfq_config_t;

/* One application enforcement profile from the policy artifact. */
typedef struct {
    char app_proto[64];   /* nDPI protocol: http, https, tls, ssh, dns, … */
    char action[16];      /* allow | drop | reject */
} app_profile_t;

nfq_worker_t *nfq_worker_start(const nfq_config_t *cfg, char *err, size_t errcap);
void nfq_worker_stop(nfq_worker_t *w);

/* Bound queue count (diagnostics/tests). */
int nfq_worker_queue_count(const nfq_worker_t *w);

/* Look up the enforcement action for an app protocol. Returns "allow",
 * "drop", "reject", or NULL when no profile matches (fail-open). */
const char *nfq_app_profile_lookup(const nfq_worker_t *w, const char *app_proto);

#endif /* NFTMC_DPI_NFQUEUE */
#endif /* NFTMC_DPI_NFQUEUE_H */
