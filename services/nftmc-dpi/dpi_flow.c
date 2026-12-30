/* SPDX-License-Identifier: MIT */
#ifdef NFTMC_DPI_NDPI
#define _GNU_SOURCE
#include "dpi_flow.h"

#include <ndpi_api.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>

/* ---------- nDPI handle ---------- */

static struct ndpi_detection_module_struct *ndpi_struct = NULL;
static atomic_int ndpi_initialized = 0;

/* ---------- flow tracking ---------- */

#define MAX_TRACKED_FLOWS 4096

typedef struct flow_entry {
    unsigned long long mark;
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t ip_proto;
    dpi_flow_info_t info;
    long long last_seen_ms;
    struct flow_entry *next;
} flow_entry_t;

static flow_entry_t *flow_table[MAX_TRACKED_FLOWS];
static int flow_count = 0;
static unsigned long long packets_classified = 0;
static pthread_mutex_t flow_lock = PTHREAD_MUTEX_INITIALIZER;

/* Simple hash of the 5-tuple + mark into a table bucket. */
static unsigned flow_hash(unsigned long long mark,
                          uint32_t src_ip, uint32_t dst_ip,
                          uint16_t src_port, uint16_t dst_port,
                          uint8_t ip_proto) {
    unsigned long long h = mark;
    h ^= src_ip + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= dst_ip + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= ((unsigned long long)src_port << 16 | dst_port)
         + 0x9e3779b9 + (h << 6) + (h >> 2);
    h ^= ip_proto + 0x9e3779b9 + (h << 6) + (h >> 2);
    return (unsigned)(h % MAX_TRACKED_FLOWS);
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int ndpi_flow_init(char *err, size_t errcap) {
    if (ndpi_struct) return 0;
    /* nDPI 4.x: ndpi_init_prefs is a u_int32_t bitmask; 0 = defaults. */
    ndpi_init_prefs prefs = 0;
    ndpi_struct = ndpi_init_detection_module(prefs);
    if (!ndpi_struct) {
        if (err && errcap)
            snprintf(err, errcap, "ndpi_init_detection_module failed");
        return -1;
    }
    ndpi_finalize_initialization(ndpi_struct);
    atomic_store_explicit(&ndpi_initialized, 1, memory_order_relaxed);
    syslog(LOG_INFO, "nftmc-dpi: nDPI engine initialized");
    return 0;
}

void ndpi_flow_fini(void) {
    if (ndpi_struct) {
        ndpi_exit_detection_module(ndpi_struct);
        ndpi_struct = NULL;
    }
    atomic_store_explicit(&ndpi_initialized, 0, memory_order_relaxed);
    pthread_mutex_lock(&flow_lock);
    for (int i = 0; i < MAX_TRACKED_FLOWS; i++) {
        flow_entry_t *e = flow_table[i];
        while (e) {
            flow_entry_t *next = e->next;
            free(e);
            e = next;
        }
        flow_table[i] = NULL;
    }
    flow_count = 0;
    packets_classified = 0;
    pthread_mutex_unlock(&flow_lock);
}

int ndpi_flow_classify(const unsigned char *packet, size_t pkt_len,
                       unsigned long long mark,
                       dpi_flow_info_t *info) {
    if (!info) return -1;
    memset(info, 0, sizeof(*info));

    if (!atomic_load_explicit(&ndpi_initialized, memory_order_relaxed)
        || !ndpi_struct)
        return -1;

    struct ndpi_flow_struct ndpi_flow;
    memset(&ndpi_flow, 0, sizeof(ndpi_flow));
    long long now = now_ms();

    /* Run nDPI detection on the full IP packet. nDPI parses IP/L4 headers
       itself and fills saddr/daddr/sport/dport/l4_proto in the flow struct. */
    ndpi_protocol proto_id = ndpi_detection_process_packet(
        ndpi_struct, &ndpi_flow, packet, (unsigned short)pkt_len, now);

    const char *proto_name = ndpi_get_proto_by_id(ndpi_struct, proto_id.master_protocol);
    if (!proto_name) proto_name = "unknown";

    int confidence = (proto_id.master_protocol != NDPI_PROTOCOL_UNKNOWN) ? 80 : 0;

    /* Extract addresses/ports from nDPI's parsed flow (network byte order). */
    uint32_t src_ip = ntohl(ndpi_flow.saddr);
    uint32_t dst_ip = ntohl(ndpi_flow.daddr);
    uint16_t src_port = ntohs(ndpi_flow.sport);
    uint16_t dst_port = ntohs(ndpi_flow.dport);
    uint8_t ip_proto = ndpi_flow.l4_proto;

    unsigned bucket = flow_hash(mark, src_ip, dst_ip,
                                src_port, dst_port, ip_proto);

    pthread_mutex_lock(&flow_lock);

    /* Look for an existing flow. */
    flow_entry_t *e = flow_table[bucket];
    while (e) {
        if (e->mark == mark
            && e->src_ip == src_ip && e->dst_ip == dst_ip
            && e->src_port == src_port && e->dst_port == dst_port
            && e->ip_proto == ip_proto) {
            /* Cache hit: return the stored classification. */
            memcpy(info, &e->info, sizeof(*info));
            info->last_seen_ms = now;
            info->packet_count++;
            e->info = *info;
            e->last_seen_ms = now;
            pthread_mutex_unlock(&flow_lock);
            return 0;
        }
        e = e->next;
    }

    /* Cache miss: store the new classification. */
    if (flow_count >= MAX_TRACKED_FLOWS) {
        pthread_mutex_unlock(&flow_lock);
        return -1; /* table full: fail soft */
    }
    e = calloc(1, sizeof(*e));
    if (!e) {
        pthread_mutex_unlock(&flow_lock);
        return -1;
    }
    e->mark = mark;
    e->src_ip = src_ip;
    e->dst_ip = dst_ip;
    e->src_port = src_port;
    e->dst_port = dst_port;
    e->ip_proto = ip_proto;
    snprintf(info->app_proto, sizeof(info->app_proto), "%s", proto_name);
    info->proto_id = (int)proto_id.master_protocol;
    info->confidence = confidence;
    info->first_seen_ms = now;
    info->last_seen_ms = now;
    info->packet_count = 1;
    e->info = *info;
    e->last_seen_ms = now;
    e->next = flow_table[bucket];
    flow_table[bucket] = e;
    flow_count++;
    packets_classified++;

    pthread_mutex_unlock(&flow_lock);
    return 0;
}

int ndpi_flow_count(void) {
    int n;
    pthread_mutex_lock(&flow_lock);
    n = flow_count;
    pthread_mutex_unlock(&flow_lock);
    return n;
}

unsigned long long ndpi_flow_packets_classified(void) {
    unsigned long long n;
    pthread_mutex_lock(&flow_lock);
    n = packets_classified;
    pthread_mutex_unlock(&flow_lock);
    return n;
}

#endif /* NFTMC_DPI_NDPI */
