/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "verdict.h"

#include <arpa/inet.h>
#include <regex.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/*
 * Verdict matching — see verdict.h. Pure logic; the worker supplies the flow
 * and the dissected protocol info.
 */

int dpi_flow_from_packet(const uint8_t *payload, size_t len, dpi_flow_t *flow) {
    if (!payload || !flow || len < 1) return -1;
    memset(flow, 0, sizeof(*flow));

    int v6 = (payload[0] >> 4) == 6;
    flow->is_ipv6 = v6;
    if (v6) {
        if (len < 40) return -1;
        flow->proto = payload[6]; /* next header */
        memcpy(flow->src, payload + 8, 16);
        memcpy(flow->dst, payload + 24, 16);
        size_t l4 = 40;
        /* Skip common extension headers (hop-by-hop, fragment, routing,
           destination options, ESP/AH payload is opaque — treat as no ports). */
        for (int guard = 0; guard < 4; guard++) {
            if (flow->proto == 0 || flow->proto == 43 || flow->proto == 44 ||
                flow->proto == 50 || flow->proto == 51 || flow->proto == 60 ||
                flow->proto == 135) {
                if (flow->proto == 51 || flow->proto == 50) break; /* ESP/AH: opaque */
                if (flow->proto == 44) { /* Fragment header: 8 bytes fixed */
                    if (l4 + 8 > len) return -1;
                    flow->proto = payload[l4 + 0];
                    l4 += 8;
                    continue;
                }
                if (l4 + 2 > len) return -1;
                /* RFC 8200 Hdr Ext Len: 8-octet units EXCLUDING the first
                   8 octets (0 => 8-byte header). */
                size_t hlen = (size_t)(payload[l4 + 1] + 1) * 8;
                if (hlen < 8 || l4 + hlen > len) return -1;
                flow->proto = payload[l4 + 0];
                l4 += hlen;
                continue;
            }
            break;
        }
        if (flow->proto == 6 || flow->proto == 17) {
            if (l4 + 4 > len) return -1;
            flow->sport = (uint16_t)((payload[l4] << 8) | payload[l4 + 1]);
            flow->dport = (uint16_t)((payload[l4 + 2] << 8) | payload[l4 + 3]);
        }
        return 0;
    }

    /* IPv4 */
    size_t ihl = (size_t)(payload[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl) return -1;
    flow->proto = payload[9];
    memcpy(flow->src, payload + 12, 4);
    memcpy(flow->dst, payload + 16, 4);
    if (flow->proto == 6 || flow->proto == 17) {
        if (len < ihl + 4) return -1;
        flow->sport = (uint16_t)((payload[ihl] << 8) | payload[ihl + 1]);
        flow->dport = (uint16_t)((payload[ihl + 2] << 8) | payload[ihl + 3]);
    }
    return 0;
}

int dpi_flow_l7_payload(const uint8_t *pkt, size_t len, const dpi_flow_t *flow,
                        const uint8_t **out, size_t *out_len) {
    if (!pkt || !flow || !out || !out_len || len < 1) return -1;

    size_t l4 = 0;
    if (!flow->is_ipv6) {
        size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
        if ((pkt[0] >> 4) != 4 || ihl < 20 || ihl > len) return -1;
        l4 = ihl;
    } else {
        if (len < 40 || (pkt[0] >> 4) != 6) return -1;
        l4 = 40;
        uint8_t proto = pkt[6];
        for (int guard = 0; guard < 4; guard++) {
            if (proto == 6 || proto == 17) break;
            if (proto == 44) { /* fragment: 8 bytes fixed */
                if (l4 + 8 > len) return -1;
                proto = pkt[l4];
                l4 += 8;
                continue;
            }
            if (proto == 0 || proto == 43 || proto == 60 || proto == 135) {
                if (l4 + 2 > len) return -1;
                size_t hlen = (size_t)(pkt[l4 + 1] + 1) * 8;
                if (hlen < 8 || l4 + hlen > len) return -1;
                proto = pkt[l4];
                l4 += hlen;
                continue;
            }
            /* ESP/AH/other: opaque transport, no further header walk */
            break;
        }
    }

    size_t off = l4;
    if (flow->proto == 6) { /* TCP: honor data offset */
        if (l4 + 20 > len) return -1;
        size_t doff = (size_t)(pkt[l4 + 12] >> 4) * 4;
        if (doff < 20 || l4 + doff > len) return -1;
        off = l4 + doff;
    } else if (flow->proto == 17) { /* UDP: 8-byte header */
        if (l4 + 8 > len) return -1;
        off = l4 + 8;
    }
    *out = pkt + off;
    *out_len = len - off;
    return 0;
}

const char *dpi_flow_src_text(const dpi_flow_t *flow, char *buf, size_t cap) {
    if (!flow || !buf || cap == 0) return "";
    buf[0] = '\0';
    if (flow->is_ipv6)
        inet_ntop(AF_INET6, flow->src, buf, (socklen_t)cap);
    else
        inet_ntop(AF_INET, flow->src, buf, (socklen_t)cap);
    return buf;
}

/* ---------- l7_match field extraction ---------- */

static const char *match_field(const char *protocol, const char *field,
                               const tls_info_t *tls, const http_info_t *http,
                               const dns_info_t *dns) {
    if (strcmp(protocol, "tls") == 0) {
        if (!tls || !tls->valid) return NULL;
        if (strcmp(field, "sni") == 0) return tls->sni[0] ? tls->sni : NULL;
        if (strcmp(field, "alpn") == 0) return tls->alpn[0] ? tls->alpn : NULL;
        if (strcmp(field, "ja4") == 0) return tls->ja4[0] ? tls->ja4 : NULL;
        return NULL;
    }
    if (strcmp(protocol, "http") == 0) {
        if (!http || !http->valid) return NULL;
        if (strcmp(field, "host") == 0) return http->host[0] ? http->host : NULL;
        if (strcmp(field, "uri") == 0) return http->uri[0] ? http->uri : NULL;
        if (strcmp(field, "method") == 0) return http->method[0] ? http->method : NULL;
        if (strcmp(field, "user_agent") == 0)
            return http->user_agent[0] ? http->user_agent : NULL;
        return NULL;
    }
    if (strcmp(protocol, "dns") == 0) {
        if (!dns || !dns->valid) return NULL;
        if (strcmp(field, "qname") == 0) return dns->qname[0] ? dns->qname : NULL;
        return NULL;
    }
    return NULL; /* unknown protocol: never matches */
}

static int op_matches(const char *op, const char *field_val,
                      const json_value_t *st, char *err, size_t errcap) {
    if (strcmp(op, "==") == 0) {
        const char *want = json_get_string((json_value_t *)st, "value", NULL);
        return want && strcmp(field_val, want) == 0;
    }
    if (strcmp(op, "!=") == 0) {
        const char *want = json_get_string((json_value_t *)st, "value", NULL);
        return want && strcmp(field_val, want) != 0;
    }
    /* =~ / !~ : POSIX ERE from value_regex */
    const char *re = json_get_string((json_value_t *)st, "value_regex", NULL);
    if (!re || !*re) {
        if (err && errcap) snprintf(err, errcap, "regex op without value_regex");
        return -1;
    }
    regex_t rx;
    if (regcomp(&rx, re, REG_EXTENDED | REG_NOSUB) != 0) {
        if (err && errcap) snprintf(err, errcap, "invalid value_regex");
        return -1;
    }
    int m = regexec(&rx, field_val, 0, NULL, 0) == 0;
    regfree(&rx);
    if (strcmp(op, "=~") == 0) return m;
    return !m; /* !~ */
}

int dpi_verdict_match(const json_value_t *entry, const dpi_flow_t *flow,
                      const tls_info_t *tls, const http_info_t *http,
                      const dns_info_t *dns, long quarantine_timeout,
                      dpi_verdict_t *out, char *err, size_t errcap) {
    if (err && errcap) err[0] = '\0';
    if (!entry || entry->type != JSON_OBJECT || !out) {
        if (err && errcap) snprintf(err, errcap, "invalid policy entry");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->action = DPI_VERDICT_ALLOW;

    json_value_t *stmts = json_object_get((json_value_t *)entry, "statements");
    if (!stmts || stmts->type != JSON_ARRAY) return 0; /* nothing to enforce */

    int quarantine_pending = 0;
    int quarantine_mark = 0; /* 0 = drop, 1 = mark */
    int capture_tls = 0;

    for (size_t i = 0; i < stmts->data.array.count; i++) {
        json_value_t *st = stmts->data.array.items[i];
        if (!st || st->type != JSON_OBJECT) continue;
        const char *type = json_get_string(st, "type", NULL);
        if (!type) continue;

        if (strcmp(type, "l7_match") == 0) {
            const char *protocol = json_get_string(st, "protocol", NULL);
            const char *field = json_get_string(st, "field", NULL);
            const char *op = json_get_string(st, "op", NULL);
            if (!protocol || !field || !op) {
                if (err && errcap)
                    snprintf(err, errcap, "l7_match missing protocol/field/op");
                return -1;
            }
            const char *fval = match_field(protocol, field, tls, http, dns);
            if (!fval) {
                /* protocol not observed / field empty: condition fails */
                return 0; /* allow (out already default) */
            }
            int m = op_matches(op, fval, st, err, errcap);
            if (m < 0) return -1;
            if (!m) return 0; /* condition failed: allow */
            continue;
        }
        if (strcmp(type, "quarantine") == 0 && !quarantine_pending) {
            const char *action = json_get_string(st, "action", NULL);
            quarantine_pending = 1;
            quarantine_mark = action && strcmp(action, "mark") == 0;
            continue;
        }
        if (strcmp(type, "tls_inspect") == 0) {
            const char *mode = json_get_string(st, "mode", NULL);
            if (mode && strcmp(mode, "inspect") == 0) capture_tls = 1;
            continue;
        }
        /* dpi steering + unknown types: no verdict effect here */
    }

    if (capture_tls && tls && tls->valid) {
        out->tls_seen = 1;
        snprintf(out->sni, sizeof(out->sni), "%s", tls->sni);
        snprintf(out->alpn, sizeof(out->alpn), "%s", tls->alpn);
        snprintf(out->ja4, sizeof(out->ja4), "%s", tls->ja4);
    }

    if (quarantine_pending) {
        out->quarantine = 1;
        out->quarantine_timeout = quarantine_timeout;
        if (flow) dpi_flow_src_text(flow, out->quarantine_ip,
                                    sizeof(out->quarantine_ip));
        out->action = quarantine_mark ? DPI_VERDICT_MARK : DPI_VERDICT_DROP;
    }
    return 0;
}
