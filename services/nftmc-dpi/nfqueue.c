/* SPDX-License-Identifier: MIT */
#ifdef NFTMC_DPI_NFQUEUE
#define _GNU_SOURCE
#include "nfqueue.h"
#include "dissect.h"
#include "verdict.h"
#include "dpi_flow.h"
#include "nftmc_dpi_policy.h"

#include <libnetfilter_queue/libnetfilter_queue.h>
#include <libnetfilter_queue/linux_nfnetlink_queue.h>

/* Netfilter verdict values (linux/netfilter.h). The kernel UAPI header
   cannot be included here: it clashes with glibc's netinet/in.h in this
   translation unit. */
#ifndef NF_DROP
#define NF_DROP 0
#endif
#ifndef NF_ACCEPT
#define NF_ACCEPT 1
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

/*
 * NFQUEUE worker — see nfqueue.h. The steering id rides in the packet's meta
 * mark (the control plane renders `ct mark set <id> meta mark set <id> ...`;
 * libnetfilter_queue exposes NFQA_MARK via nfq_get_nfmark, not the ct mark),
 * so a queued packet maps to its dpi_policy.json entry by mark.
 *
 * Threading: one worker thread owns the nfq handle, the queue bindings and
 * the policy cache; verdicts are issued from its packet callback. The policy
 * cache refreshes when the store's generation changes (the control plane
 * pushes on apply), which rebinds the queue set.
 */

#define NFQ_RECV_BUF 65536

typedef struct queue_binding {
    int queue_num;
    struct nfq_q_handle *qh;
    struct queue_binding *next;
} queue_binding_t;

typedef struct mark_entry {
    unsigned long long mark;
    const json_value_t *entry; /* owned by the cached policy document */
    struct mark_entry *next;
} mark_entry_t;

struct nfq_worker {
    nfq_config_t cfg;
    struct nfq_handle *h;
    pthread_t tid;
    atomic_int stopping;
    int wake[2];
    pthread_mutex_t lock; /* guards bindings */
    queue_binding_t *bindings;

    /* policy cache — worker thread only */
    json_value_t *cached_doc;
    unsigned long long cached_gen;
    mark_entry_t *mark_index;

    /* app profiles — refreshed from the policy artifact on generation change */
    app_profile_t *app_profiles;
    int app_profile_count;

    unsigned long long stats_pkts, stats_allowed, stats_dropped;
    unsigned long long stats_quarantined, stats_unmarked;
};

/* Forward declaration (defined with the packet-handling code below). */
static int nfq_cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                  struct nfq_data *nfad, void *data);

/* ---------- policy cache ---------- */

static unsigned long long parse_mark_hex(const char *s) {
    if (!s || strncmp(s, "0x", 2) != 0) return 0;
    char *end = NULL;
    unsigned long long v = strtoull(s + 2, &end, 16);
    if (!end || *end != '\0') return 0;
    return v;
}

static void mark_index_free(mark_entry_t *idx) {
    while (idx) {
        mark_entry_t *next = idx->next;
        free(idx);
        idx = next;
    }
}

/* Does the entry carry a `dpi` queue statement? Returns the queue num. */
static int entry_queue_num(const json_value_t *entry) {
    json_value_t *stmts = json_object_get((json_value_t *)entry, "statements");
    if (!stmts || stmts->type != JSON_ARRAY) return -1;
    for (size_t i = 0; i < stmts->data.array.count; i++) {
        json_value_t *st = stmts->data.array.items[i];
        if (!st || st->type != JSON_OBJECT) continue;
        const char *type = json_get_string(st, "type", NULL);
        if (!type || strcmp(type, "dpi") != 0) continue;
        const char *mode = json_get_string(st, "mode", NULL);
        if (mode && strcmp(mode, "queue") == 0)
            return (int)json_get_number(st, "queue_num", -1);
    }
    return -1;
}

static void binding_configure(nfq_worker_t *w, queue_binding_t *b) {
    if (nfq_set_mode(b->qh, NFQNL_COPY_PACKET, 0xffff) != 0)
        syslog(LOG_WARNING, "nftmc-dpi: queue %d: copy mode failed: %s",
               b->queue_num, strerror(errno));
    if (nfq_set_queue_maxlen(b->qh, (uint32_t)w->cfg.queue_maxlen) != 0)
        syslog(LOG_WARNING, "nftmc-dpi: queue %d: maxlen failed: %s",
               b->queue_num, strerror(errno));
    /* GSO: the man page recommends always setting it (handle large/segmented
       packets; truncated captures fail dissection => allow). */
    nfq_set_queue_flags(b->qh, NFQA_CFG_F_GSO, NFQA_CFG_F_GSO);
    /* Fail-open hardening: a full queue accepts (fail_open=1, default) or
       drops (fail_open=0, the roadmap's drop policy). */
    if (w->cfg.fail_open)
        nfq_set_queue_flags(b->qh, NFQA_CFG_F_FAIL_OPEN, NFQA_CFG_F_FAIL_OPEN);
    else
        nfq_set_queue_flags(b->qh, NFQA_CFG_F_FAIL_OPEN, 0);
}

/* Re-read the policy generation; rebuild the mark index + queue set on change. */
static void worker_refresh_policy(nfq_worker_t *w) {
    char ck[65];
    unsigned long long gen = 0;
    if (policy_store_snapshot(w->cfg.store, NULL, ck, &gen) != 0) return;
    if (gen == w->cached_gen) return;

    json_value_t *doc = NULL;
    policy_store_snapshot(w->cfg.store, &doc, ck, &gen);
    if (!doc) return;
    json_free(w->cached_doc);
    w->cached_doc = doc;
    w->cached_gen = gen;

    mark_index_free(w->mark_index);
    w->mark_index = NULL;

    /* Collect the queue numbers the new policy steers into. */
    int qnums[256];
    int nq = 0;
    json_value_t *rules = json_object_get(doc, "rules");
    if (rules && rules->type == JSON_ARRAY) {
        for (size_t i = 0; i < rules->data.array.count; i++) {
            json_value_t *entry = rules->data.array.items[i];
            if (!entry || entry->type != JSON_OBJECT) continue;
            unsigned long long mark =
                parse_mark_hex(json_get_string(entry, "mark", NULL));
            if (!nftmc_mark_dpi_reserved(mark)) continue;
            int qn = entry_queue_num(entry);
            if (qn < 0 || qn > 65535) continue;
            mark_entry_t *me = calloc(1, sizeof(*me));
            if (!me) continue;
            me->mark = mark;
            me->entry = entry;
            me->next = w->mark_index;
            w->mark_index = me;
            int dup = 0;
            for (int j = 0; j < nq; j++)
                if (qnums[j] == qn) { dup = 1; break; }
            if (!dup && nq < (int)(sizeof(qnums) / sizeof(qnums[0])))
                qnums[nq++] = qn;
        }
    }

    /* Diff the bindings: unbind removed queues, bind new ones. */
    pthread_mutex_lock(&w->lock);
    queue_binding_t **pp = &w->bindings;
    while (*pp) {
        queue_binding_t *b = *pp;
        int keep = 0;
        for (int j = 0; j < nq; j++)
            if (qnums[j] == b->queue_num) { keep = 1; break; }
        if (keep) {
            pp = &b->next;
        } else {
            *pp = b->next;
            nfq_destroy_queue(b->qh);
            free(b);
        }
    }
    for (int j = 0; j < nq; j++) {
        int have = 0;
        for (queue_binding_t *b = w->bindings; b; b = b->next)
            if (b->queue_num == qnums[j]) { have = 1; break; }
        if (have) continue;
        struct nfq_q_handle *qh =
            nfq_create_queue(w->h, (uint16_t)qnums[j], nfq_cb, w);
        if (!qh) {
            syslog(LOG_ERR, "nftmc-dpi: cannot bind queue %d: %s",
                   qnums[j], strerror(errno));
            continue;
        }
        queue_binding_t *b = calloc(1, sizeof(*b));
        if (!b) { nfq_destroy_queue(qh); continue; }
        b->queue_num = qnums[j];
        b->qh = qh;
        binding_configure(w, b);
        b->next = w->bindings;
        w->bindings = b;
        syslog(LOG_INFO, "nftmc-dpi: bound NFQUEUE %d (maxlen %d, fail_open %d)",
               qnums[j], w->cfg.queue_maxlen, w->cfg.fail_open);
    }

    /* Refresh app profiles from the policy artifact. */
    app_profile_t *new_profiles = NULL;
    int new_count = 0;
    json_value_t *profiles = json_object_get(doc, "app_profiles");
    if (profiles && profiles->type == JSON_ARRAY) {
        new_profiles = calloc(profiles->data.array.count, sizeof(*new_profiles));
        if (new_profiles) {
            for (size_t i = 0; i < profiles->data.array.count; i++) {
                json_value_t *pf = profiles->data.array.items[i];
                if (!pf || pf->type != JSON_OBJECT) continue;
                const char *ap = json_get_string(pf, "app_proto", NULL);
                const char *ac = json_get_string(pf, "action", NULL);
                if (!ap || !*ap || !ac || !*ac) continue;
                if (new_count < 256) {
                    snprintf(new_profiles[new_count].app_proto,
                             sizeof(new_profiles[new_count].app_proto), "%s", ap);
                    snprintf(new_profiles[new_count].action,
                             sizeof(new_profiles[new_count].action), "%s", ac);
                    new_count++;
                }
            }
        }
    }
    free(w->app_profiles);
    w->app_profiles = new_profiles;
    w->app_profile_count = new_count;
    if (new_count > 0)
        syslog(LOG_INFO, "nftmc-dpi: loaded %d app profile(s)", new_count);
    pthread_mutex_unlock(&w->lock);
}

static const mark_entry_t *mark_lookup(const nfq_worker_t *w,
                                       unsigned long long mark) {
    for (const mark_entry_t *me = w->mark_index; me; me = me->next)
        if (me->mark == mark) return me;
    return NULL;
}

const char *nfq_app_profile_lookup(const nfq_worker_t *w, const char *app_proto) {
    if (!w || !app_proto) return NULL;
    for (int i = 0; i < w->app_profile_count; i++) {
        if (strcmp(w->app_profiles[i].app_proto, app_proto) == 0)
            return w->app_profiles[i].action;
    }
    return NULL; /* fail-open: no profile */
}

/* ---------- packet callback (worker thread) ---------- */

static int nfq_cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                  struct nfq_data *nfad, void *data) {
    (void)qh;
    (void)nfmsg;
    nfq_worker_t *w = (nfq_worker_t *)data;

    struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfad);
    if (!ph) return 0;
    uint32_t id = ntohl(ph->packet_id);
    unsigned char *payload = NULL;
    int plen = nfq_get_payload(nfad, &payload);
    uint32_t mark = nfq_get_nfmark(nfad);
    w->stats_pkts++;

    int verdict = NF_ACCEPT;
    const mark_entry_t *me =
        (plen > 0 && payload) ? mark_lookup(w, mark) : NULL;
    if (!me) {
        /* Unmarked / empty / unknown-mark packet: fail open. */
        if (mark >= NFTMC_DPI_MARK_MIN) w->stats_unmarked++;
    } else {
        dpi_flow_t flow;
        int flow_ok = dpi_flow_from_packet(payload, (size_t)plen, &flow) == 0;
        tls_info_t tls;
        http_info_t http;
        dns_info_t dns;
        memset(&tls, 0, sizeof(tls));
        memset(&http, 0, sizeof(http));
        memset(&dns, 0, sizeof(dns));
        /* Dissectors take the L4 transport payload, NOT the IP header start:
           slicing past IP (+extension) headers and the TCP/UDP header is
           required or TLS/HTTP/DNS can never match. */
        const uint8_t *l7 = NULL;
        size_t l7_len = 0;
        int have_l7 = flow_ok &&
            dpi_flow_l7_payload(payload, (size_t)plen, &flow,
                                &l7, &l7_len) == 0 && l7_len > 0;
        int have_tls = 0, have_http = 0, have_dns = 0;
        if (have_l7 && flow.proto == 6 && l7[0] == 0x16) /* TLS handshake record */
            have_tls = dissect_tls_clienthello(l7, l7_len, &tls) == 0;
        if (have_l7 && flow.proto == 17 &&
            (flow.dport == 53 || flow.sport == 53))
            have_dns = dissect_dns_query(l7, l7_len, &dns) == 0;
        if (!have_tls && have_l7 && flow.proto == 6 && isalpha(l7[0]))
            have_http = dissect_http1_request(l7, l7_len, &http) == 0;

        dpi_verdict_t v;
        char err[160];
        int mrc = dpi_verdict_match(me->entry,
                                    flow_ok ? &flow : NULL,
                                    have_tls ? &tls : NULL,
                                    have_http ? &http : NULL,
                                    have_dns ? &dns : NULL,
                                    w->cfg.quarantine_timeout,
                                    &v, err, sizeof(err));
        if (mrc != 0) {
            syslog(LOG_WARNING, "nftmc-dpi: verdict match failed: %s", err);
            verdict = NF_ACCEPT;
        } else if (v.action == DPI_VERDICT_DROP) {
            verdict = NF_DROP;
            w->stats_dropped++;
        } else if (v.action == DPI_VERDICT_MARK) {
            /* Milestone 2: allow + quarantine event; kernel mark enforcement
               lands with Milestone 3. */
            verdict = NF_ACCEPT;
        } else {
            w->stats_allowed++;
        }

        if (v.quarantine) {
            w->stats_quarantined++;
            char markhex[16];
            snprintf(markhex, sizeof(markhex), "0x%08X", (unsigned)mark);
            long long rule_id =
                (long long)json_get_number((json_value_t *)me->entry,
                                           "rule_id", 0);
            const char *family =
                (flow_ok && flow.is_ipv6) ? "ipv6" : "ipv4";
            control_emit_quarantine(w->cfg.control, family,
                                    v.quarantine_ip, v.quarantine_timeout,
                                    markhex, rule_id);
            syslog(LOG_INFO, "nftmc-dpi: quarantine %s (%s) mark %s rule %lld",
                   v.quarantine_ip, family, markhex, rule_id);
        }
        if (v.tls_seen)
            syslog(LOG_DEBUG, "nftmc-dpi: tls sni=%s alpn=%s ja4=%s",
                   v.sni, v.alpn, v.ja4);

#ifdef NFTMC_DPI_NDPI
        /* Classify the packet's application protocol with nDPI and emit a
           flow_verdict event so the control plane can store and display
           detected applications per flow. Fail soft: classification failure
           does not affect the verdict. */
        dpi_flow_info_t finfo;
        if (ndpi_flow_classify(payload, (size_t)plen, mark, &finfo) == 0) {
            char src_ip[INET6_ADDRSTRLEN] = "";
            char dst_ip[INET6_ADDRSTRLEN] = "";
            if (flow_ok) {
                const char *s = dpi_flow_src_text(&flow, src_ip,
                                                  sizeof(src_ip));
                (void)s;
                const uint8_t *d = flow.dst;
                if (flow.is_ipv6) {
                    struct in6_addr a6;
                    memcpy(&a6, d, sizeof(a6));
                    inet_ntop(AF_INET6, &a6, dst_ip, sizeof(dst_ip));
                } else {
                    struct in_addr a4;
                    memcpy(&a4, d, 4);
                    inet_ntop(AF_INET, &a4, dst_ip, sizeof(dst_ip));
                }
            }
            control_emit_flow_verdict(w->cfg.control,
                                      finfo.app_proto, finfo.confidence,
                                      src_ip, dst_ip,
                                      flow.sport, flow.dport, flow.proto,
                                      finfo.ja3, finfo.sni,
                                      finfo.http_host, finfo.dns_query,
                                      mark);
            syslog(LOG_INFO,
                   "nftmc-dpi: flow app=%s confidence=%d mark=0x%08llX",
                   finfo.app_proto, finfo.confidence,
                   (unsigned long long)mark);

            /* Enforce the app profile for the classified protocol.
               Fail-open: no profile => keep the current verdict. */
            const char *profile_action =
                nfq_app_profile_lookup(w, finfo.app_proto);
            if (profile_action) {
                if (strcmp(profile_action, "drop") == 0 ||
                    strcmp(profile_action, "reject") == 0) {
                    verdict = NF_DROP;
                    w->stats_dropped++;
                    syslog(LOG_INFO,
                           "nftmc-dpi: app profile %s -> drop mark=0x%08llX",
                           finfo.app_proto, (unsigned long long)mark);
                } else if (strcmp(profile_action, "allow") == 0 &&
                           verdict == NF_ACCEPT) {
                    w->stats_allowed++;
                    syslog(LOG_INFO,
                           "nftmc-dpi: app profile %s -> allow mark=0x%08llX",
                           finfo.app_proto, (unsigned long long)mark);
                }
            }
        }
#endif
    }

    /* libnetfilter_queue verdict helpers use nfnl_sendiov (fire-and-forget
       nfnl_sendmsg): success returns bytes written (> 0), failure -1.
       Checking != 0 logged "verdict failed: Success" on every packet. */
    if (nfq_set_verdict(qh, id, (uint32_t)verdict, 0, NULL) < 0)
        syslog(LOG_WARNING, "nftmc-dpi: verdict failed: %s", strerror(errno));
    return 0;
}

/* ---------- worker thread ---------- */

static void *worker_thread(void *arg) {
    nfq_worker_t *w = (nfq_worker_t *)arg;
    static char buf[NFQ_RECV_BUF];

    worker_refresh_policy(w);
    while (!atomic_load_explicit(&w->stopping, memory_order_relaxed)) {
        if (w->cfg.watchdog) watchdog_worker_beep(w->cfg.watchdog);
        struct pollfd pfds[2] = {
            { .fd = nfq_fd(w->h), .events = POLLIN, .revents = 0 },
            { .fd = w->wake[0], .events = POLLIN, .revents = 0 },
        };
        int pr = poll(pfds, 2, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) {
            char drain[256];
            while (read(w->wake[0], drain, sizeof(drain)) > 0)
                ;
        }
        if (pfds[0].revents & POLLIN) {
            ssize_t n = read(nfq_fd(w->h), buf, sizeof(buf));
            if (n > 0) {
                nfq_handle_packet(w->h, buf, (int)n);
            } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
                break;
            }
        }
        worker_refresh_policy(w);
    }
    return NULL;
}

/* ---------- lifecycle ---------- */

nfq_worker_t *nfq_worker_start(const nfq_config_t *cfg, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!cfg || !cfg->store || !cfg->control) {
        if (err && errcap) snprintf(err, errcap, "invalid nfqueue config");
        return NULL;
    }
    nfq_worker_t *w = calloc(1, sizeof(*w));
    if (!w) {
        if (err && errcap) snprintf(err, errcap, "out of memory");
        return NULL;
    }
    w->cfg = *cfg;
    if (w->cfg.queue_maxlen <= 0) w->cfg.queue_maxlen = 5000;
    if (w->cfg.quarantine_timeout <= 0) w->cfg.quarantine_timeout = 3600;
    pthread_mutex_init(&w->lock, NULL);

    if (pipe2(w->wake, O_NONBLOCK | O_CLOEXEC) != 0) {
        if (err && errcap) snprintf(err, errcap, "wake pipe: %s", strerror(errno));
        free(w);
        return NULL;
    }

    w->h = nfq_open();
    if (!w->h) {
        if (err && errcap)
            snprintf(err, errcap,
                     "nfq_open failed (kernel nfnetlink_queue available? %s)",
                     strerror(errno));
        close(w->wake[0]);
        close(w->wake[1]);
        pthread_mutex_destroy(&w->lock);
        free(w);
        return NULL;
    }
    fcntl(nfq_fd(w->h), F_SETFL, O_NONBLOCK);
    nfq_bind_pf(w->h, AF_INET);   /* best effort per family */
    nfq_bind_pf(w->h, AF_INET6);

    if (pthread_create(&w->tid, NULL, worker_thread, w) != 0) {
        if (err && errcap)
            snprintf(err, errcap, "worker thread: %s", strerror(errno));
        nfq_close(w->h);
        close(w->wake[0]);
        close(w->wake[1]);
        pthread_mutex_destroy(&w->lock);
        free(w);
        return NULL;
    }
    if (w->cfg.watchdog) watchdog_worker_enable(w->cfg.watchdog, 1);
    return w;
}

void nfq_worker_stop(nfq_worker_t *w) {
    if (!w) return;
    atomic_store_explicit(&w->stopping, 1, memory_order_relaxed);
    char b = 1;
    ssize_t ignored = write(w->wake[1], &b, 1);
    (void)ignored;
    pthread_join(w->tid, NULL);
    if (w->cfg.watchdog) watchdog_worker_enable(w->cfg.watchdog, 0);

    pthread_mutex_lock(&w->lock);
    while (w->bindings) {
        queue_binding_t *b = w->bindings;
        w->bindings = b->next;
        nfq_destroy_queue(b->qh);
        free(b);
    }
    pthread_mutex_unlock(&w->lock);

    mark_index_free(w->mark_index);
    w->mark_index = NULL;
    json_free(w->cached_doc);
    w->cached_doc = NULL;
    free(w->app_profiles);
    w->app_profiles = NULL;
    w->app_profile_count = 0;
    nfq_close(w->h);
    close(w->wake[0]);
    close(w->wake[1]);
    pthread_mutex_destroy(&w->lock);
    free(w);
}

int nfq_worker_queue_count(const nfq_worker_t *w) {
    if (!w) return 0;
    nfq_worker_t *mw = (nfq_worker_t *)w;
    pthread_mutex_lock(&mw->lock);
    int n = 0;
    for (queue_binding_t *b = mw->bindings; b; b = b->next) n++;
    pthread_mutex_unlock(&mw->lock);
    return n;
}

#endif /* NFTMC_DPI_NFQUEUE */
