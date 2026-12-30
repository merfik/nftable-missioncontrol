/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_DPI_CONTROL_H
#define NFTMC_DPI_CONTROL_H

#include "policy_store.h"
#include "watchdog.h"

#include <stddef.h>

/*
 * nftmc-dpi control socket (ROADMAP-2.0 Milestone 2).
 *
 * AF_UNIX, line-based JSON, any number of concurrent connections (the API's
 * liveness probe and its persistent policy/heartbeat session). Protocol:
 *
 *   API -> daemon:  {"hello":1}
 *   daemon -> API:  {"name":"nftmc-dpi","proto":N,"version":"...",
 *                    "policy_checksum":"...","generation":N,"pid":N}
 *
 *   API -> daemon:  {"ping":1}            -> {"pong":1}
 *
 *   API -> daemon:  {"policy":{...dpi_policy.json doc...}}
 *   daemon -> API:  {"policy_applied":true,"checksum":"...","generation":N}
 *                   or {"policy_rejected":"reason"} (schema/checksum failure;
 *                   the previous policy stays installed)
 *
 *   daemon -> all connections (unsolicited):
 *     {"heartbeat":{"uptime_ms":N,"policy_checksum":"...","generation":N}}
 *       every heartbeat_interval_ms.
 *     {"quarantine":{"family":"ipv4","ip":"...","timeout":N,"mark":"0x...",
 *                    "rule_id":N}}
 *       on a quarantine verdict (M2-3 producers; M2-4 installs the elements).
 *
 * The hello answer is wire-compatible with the control plane's M1 feature
 * gate (dpi_gate_probe: proto >= dpi_proto_min).
 */

#define NFTMC_DPI_NAME "nftmc-dpi"

typedef struct control_server control_server_t;

typedef struct {
    const char *socket_path;      /* AF_UNIX listen path */
    int proto_version;            /* reported by hello */
    const char *daemon_version;   /* reported by hello */
    long heartbeat_interval_ms;   /* 0 => no emitter thread (tests tick manually) */
    policy_store_t *store;
    watchdog_t *watchdog;         /* optional; beeped on requests + heartbeat ticks */
} control_config_t;

control_server_t *control_start(const control_config_t *cfg, char *err, size_t errcap);
void control_stop(control_server_t *cs);

/* Set socket file group by group name (best effort if group absent) and mode
 * 0660 on the filesystem socket path itself. */
void control_set_socket_owner(const char *path, const char *group_name);

/* Stringify `msg` once and write it (plus newline) to every open connection.
 * Dead connections are dropped. Returns the number of successful writes. */
size_t control_broadcast(control_server_t *cs, const json_value_t *msg);

/* Build + broadcast a quarantine event. Returns the number of writes. */
size_t control_emit_quarantine(control_server_t *cs, const char *family,
                               const char *ip, long timeout_secs,
                               const char *mark, long long rule_id);

/* Build + broadcast a DPI flow verdict (application detection). Returns the
 * number of writes. Fields are all optional/empty when unavailable. */
size_t control_emit_flow_verdict(control_server_t *cs,
                                 const char *app_proto, int confidence,
                                 const char *src_ip, const char *dst_ip,
                                 uint16_t src_port, uint16_t dst_port,
                                 uint8_t ip_proto,
                                 const char *ja3, const char *sni,
                                 const char *http_host,
                                 const char *dns_query,
                                 unsigned long long mark);

/* Send one heartbeat to all open connections (emitter thread; tests tick). */
void control_heartbeat_tick(control_server_t *cs);

/* Open connection count (diagnostics/tests). */
size_t control_connection_count(control_server_t *cs);

#endif /* NFTMC_DPI_CONTROL_H */
