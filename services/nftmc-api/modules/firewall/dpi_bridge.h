/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_BRIDGE_H
#define NFTMC_DPI_BRIDGE_H

#include "nftmc_db.h"

#include <stddef.h>

/*
 * Control-plane side of the nftmc-dpi channel (ROADMAP-2.0 Milestone 2).
 *
 * - Push: after a live apply writes the dpi_policy.json artifact, the API
 *   pushes the document to the daemon over the control socket (short-lived
 *   connection; the daemon validates schema + checksum and swaps atomically).
 * - Session: a resident thread keeps one control connection open, tracks the
 *   daemon's heartbeats (liveness) and receives quarantine events. Each
 *   event is audited (audit_system_event, hash-chained) and — when
 *   `quarantine_table` is configured — inserted as a timed element into the
 *   system-owned @dpi_quarantine4/6 set of that table (schema v16 system
 *   ownership; excluded from tenant diffs/rollouts/rollback).
 *
 * Everything fails soft: no daemon, a dead session or a missing table only
 * costs log lines — the dataplane and the API keep running.
 */

typedef struct {
    db_pool_t *pool;             /* audit + set insertion (may be NULL: tests) */
    const char *socket_path;     /* daemon control socket */
    const char *quarantine_table; /* table hosting the system sets ("" = audit only) */
    long quarantine_timeout;     /* default element timeout, seconds */
} dpi_bridge_config_t;

/* Start the resident session thread (reconnects with backoff). 0 on success;
 * a missing/empty socket path is a no-op success (nothing to bridge). */
int dpi_bridge_start(const dpi_bridge_config_t *cfg);
void dpi_bridge_stop(void);

/*
 * Push a policy document (JSON text with embedded checksum) to the daemon
 * over a short-lived connection. 0 when the daemon accepted it; -1 otherwise
 * (reason in err).
 */
int dpi_bridge_push_policy(const char *doc_json, char *err, size_t errcap);

/* Milliseconds since the last daemon heartbeat; -1 when never seen. */
long dpi_bridge_last_heartbeat_ms(void);

/*
 * Build the atomic nft batch for a quarantine feedback insertion:
 * idempotently ensures the table and the system-owned timeout set exist in
 * the kernel and adds/refreshes `<ip> timeout <timeout>s`. `family` must be
 * ip/ip6/inet; `ip` is validated with inet_pton and re-formatted with
 * inet_ntop (never interpolated raw). Returns 0, or -1 on invalid input or
 * buffer too small. Pure function (unit-testable).
 */
int dpi_bridge_render_quarantine_nft(const char *family, const char *table,
                                     int v6, const char *ip, long timeout,
                                     long default_timeout,
                                     char *out, size_t cap);

/*
 * Push one validated quarantine element to the kernel immediately via the
 * atomic nft batch above. Dedups per IP within a short cooldown so packet
 * bursts collapse into one nft invocation. Returns 0 when pushed, 1 when
 * suppressed by the cooldown (already fresh in the kernel), -1 on failure
 * (err filled). Uses default_timeout when timeout <= 0.
 */
int dpi_bridge_push_quarantine_kernel(const char *family, const char *table,
                                      int v6, const char *ip, long timeout,
                                      long default_timeout,
                                      char *err, size_t errcap);

/*
 * Override the nft script executor used by the quarantine feedback loop
 * (default NULL => nft_apply_file, which runs `sudo -n nft -f`). Test-only:
 * lets unit tests capture the generated script without root or nftables.
 */
void dpi_bridge_set_nft_apply_hook(int (*fn)(const char *filepath));

#endif /* NFTMC_DPI_BRIDGE_H */
