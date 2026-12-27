/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nftmc_ws.h"
#include "nftmc_sha1.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <strings.h>
#include <unistd.h>

/* ---------- base64 ---------- */

static int base64_encode(const unsigned char *in, size_t len, char *out, size_t cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = ((len + 2) / 3) * 4 + 1;
    if (!out || cap < need) return -1;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < len) v |= in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
    return 0;
}

/* ---------- public API ---------- */

int ws_accept_key(const char *client_key, char *out, size_t cap) {
    if (!client_key || !out) return -1;
    char concat[256];
    int n = snprintf(concat, sizeof(concat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", client_key);
    if (n < 0 || (size_t)n >= sizeof(concat)) return -1;
    unsigned char digest[20];
    nftmc_sha1(concat, (size_t)n, digest);
    return base64_encode(digest, sizeof(digest), out, cap);
}

/* CSPRNG only: fail closed rather than falling back to predictable rand()
   (which would defeat frame masking and the handshake key). */
static int random_bytes(unsigned char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (off < len) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            while (off < len) {
                ssize_t n = read(fd, buf + off, len - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                off += (size_t)n;
            }
            close(fd);
        }
    }
    return (off == len) ? 0 : -1;
}

static long encode_frame_ex(int opcode, const void *payload, size_t len,
                            int masked, int fin, unsigned char *out, size_t cap) {
    if (!out) return -1;
    int is_control = (opcode & 0x8) != 0;
    if (is_control && len > 125) return -1;
    if (is_control && !fin) return -1;
    size_t hdr = 2;
    if (len > 125 && len <= 65535) hdr += 2;
    else if (len > 65535) hdr += 8;
    size_t mask_len = masked ? 4 : 0;
    if (cap < hdr + mask_len + len) return -1;
    out[0] = (unsigned char)((fin ? 0x80 : 0) | (opcode & 0x0F));
    if (len <= 125) {
        out[1] = (unsigned char)(len | (masked ? 0x80 : 0));
    } else if (len <= 65535) {
        out[1] = (unsigned char)(126 | (masked ? 0x80 : 0));
        out[2] = (unsigned char)((len >> 8) & 0xFF);
        out[3] = (unsigned char)(len & 0xFF);
    } else {
        out[1] = (unsigned char)(127 | (masked ? 0x80 : 0));
        for (int i = 0; i < 8; i++) out[2 + i] = (unsigned char)((uint64_t)len >> (56 - 8 * i));
    }
    if (masked) {
        unsigned char mask[4];
        if (random_bytes(mask, sizeof(mask)) != 0) return -1;
        memcpy(out + hdr, mask, 4);
        for (size_t i = 0; i < len; i++) {
            out[hdr + 4 + i] = (unsigned char)((payload ? ((const unsigned char *)payload)[i] : 0) ^ mask[i % 4]);
        }
    } else if (len > 0 && payload) {
        memcpy(out + hdr, payload, len);
    }
    return (long)(hdr + mask_len + len);
}

static long encode_frame(int opcode, const void *payload, size_t len,
                         int masked, unsigned char *out, size_t cap) {
    return encode_frame_ex(opcode, payload, len, masked, 1, out, cap);
}

long ws_encode_frame(int opcode, const void *payload, size_t len,
                     unsigned char *out, size_t cap) {
    return encode_frame(opcode, payload, len, 0, out, cap);
}

long ws_encode_frame_masked(int opcode, const void *payload, size_t len,
                            unsigned char *out, size_t cap) {
    return encode_frame(opcode, payload, len, 1, out, cap);
}

/*
 * RFC 6455 §5.2 header validation shared by every receive path:
 * RSV bits must be zero, opcodes must be defined, length encoding must be
 * minimal, and control frames must carry FIN with a payload of at most
 * 125 bytes. `raw7` is the transmitted 7-bit length field, `plen` the
 * decoded length.
 */
static int ws_header_valid(unsigned char first, uint64_t raw7, uint64_t plen) {
    if (first & 0x70) return -1; /* RSV1-3 (no extensions negotiated) */
    int op = first & 0x0F;
    if (op != 0x0 && op != 0x1 && op != 0x2 &&
        op != 0x8 && op != 0x9 && op != 0xA) return -1;
    if (raw7 == 126 && plen < 126) return -1;
    if (raw7 == 127 && (plen < 65536 || (plen >> 63) != 0)) return -1;
    if ((op & 0x8) && ((first & 0x80) == 0 || plen > 125)) return -1;
    return 0;
}

static int parse_frame(const unsigned char *buf, size_t len, int require_mask,
                       size_t *consumed, int *opcode, int *fin,
                       char *payload, size_t cap, size_t *payload_len) {
    if (!buf || len < 2) return -1;
    int is_fin = (buf[0] & 0x80) != 0;
    int op = buf[0] & 0x0F;
    int masked = (buf[1] & 0x80) != 0;
    uint64_t raw7 = buf[1] & 0x7F;
    uint64_t plen = raw7;
    size_t pos = 2;
    if (plen == 126) {
        if (len < 4) return -1;
        plen = ((uint64_t)buf[2] << 8) | buf[3];
        pos = 4;
    } else if (plen == 127) {
        if (len < 10) return -1;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | buf[2 + i];
        pos = 10;
    }
    /* Client frames must be masked; server frames must not be. */
    if (require_mask && !masked) return -1;
    if (!require_mask && masked) return -1;
    if (ws_header_valid(buf[0], raw7, plen) != 0) return -1;
    size_t mask_len = masked ? 4 : 0;
    if (plen > SIZE_MAX - pos - mask_len) return -1;
    if (len < pos + mask_len + (size_t)plen) return -1;
    if ((size_t)plen + 1 > cap) return -1;

    if (masked) {
        unsigned char mask[4];
        memcpy(mask, buf + pos, 4);
        pos += 4;
        for (uint64_t i = 0; i < plen; i++) payload[i] = (char)(buf[pos + i] ^ mask[i % 4]);
    } else if (plen > 0) {
        memcpy(payload, buf + pos, (size_t)plen);
    }
    payload[plen] = '\0';

    if (consumed) *consumed = pos + (size_t)plen;
    if (opcode) *opcode = op;
    if (fin) *fin = is_fin;
    if (payload_len) *payload_len = (size_t)plen;
    return 0;
}

int ws_parse_frame(const unsigned char *buf, size_t len, size_t *consumed,
                   int *opcode, int *fin, char *payload, size_t cap,
                   size_t *payload_len) {
    return parse_frame(buf, len, 1, consumed, opcode, fin, payload, cap, payload_len);
}

int ws_parse_frame_unmasked(const unsigned char *buf, size_t len,
                            size_t *consumed, int *opcode, int *fin,
                            char *payload, size_t cap, size_t *payload_len) {
    return parse_frame(buf, len, 0, consumed, opcode, fin, payload, cap, payload_len);
}

static int write_all_fd(int fd, const void *data, size_t len) {
    const char *p = data;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int ws_send(int fd, int opcode, const void *payload, size_t len) {
    unsigned char frame[16 + WS_FRAME_MAX];
    if (len > sizeof(frame) - 16) return -1;
    long n = ws_encode_frame(opcode, payload, len, frame, sizeof(frame));
    if (n < 0) return -1;
    return write_all_fd(fd, frame, (size_t)n);
}

int ws_send_message(int fd, int opcode, const void *payload, size_t len) {
    if ((opcode & 0x8) != 0 || len <= WS_FRAME_MAX)
        return ws_send(fd, opcode, payload, len);
    const unsigned char *p = payload;
    size_t off = 0;
    while (off < len) {
        size_t n = len - off > WS_FRAME_MAX ? WS_FRAME_MAX : len - off;
        int fin = (off + n >= len);
        /* First fragment carries the data opcode; the rest are continuations. */
        int op = (off == 0) ? opcode : WS_OPCODE_CONT;
        unsigned char frame[16 + WS_FRAME_MAX];
        long enc = encode_frame_ex(op, p + off, n, 0, fin, frame, sizeof(frame));
        if (enc < 0) return -1;
        if (write_all_fd(fd, frame, (size_t)enc) != 0) return -1;
        off += n;
    }
    return 0;
}

int ws_send_message_io(nftmc_conn_t *conn, int masked, int opcode,
                       const void *payload, size_t len) {
    if ((opcode & 0x8) != 0 || len <= WS_FRAME_MAX) {
        return masked ? ws_send_client_io(conn, opcode, payload, len)
                      : ws_send_io(conn, opcode, payload, len);
    }
    const unsigned char *p = payload;
    size_t off = 0;
    while (off < len) {
        size_t n = len - off > WS_FRAME_MAX ? WS_FRAME_MAX : len - off;
        int fin = (off + n >= len);
        int op = (off == 0) ? opcode : WS_OPCODE_CONT;
        unsigned char frame[16 + WS_FRAME_MAX];
        long enc = encode_frame_ex(op, p + off, n, masked, fin, frame, sizeof(frame));
        if (enc < 0) return -1;
        if (nftmc_conn_write_all(conn, frame, (size_t)enc) != 0) return -1;
        off += n;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t len) {
    unsigned char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

#define WS_RECV_MAX (16 * 1024)

int ws_recv(int fd, int *opcode, char *payload, size_t cap, size_t *payload_len) {
    unsigned char hdr[2];
    if (read_full(fd, hdr, 2) != 0) return -1;

    size_t extra = 0;
    uint64_t raw7 = hdr[1] & 0x7F;
    uint64_t plen = raw7;
    if (plen == 126) extra = 2;
    else if (plen == 127) extra = 8;
    if (!(hdr[1] & 0x80)) return -1; /* client frames must be masked */

    unsigned char header[10];
    memcpy(header, hdr, 2);
    if (extra && read_full(fd, header + 2, extra) != 0) return -1;
    if (plen == 126) plen = ((uint64_t)header[2] << 8) | header[3];
    else if (plen == 127) {
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | header[2 + i];
    }
    if (ws_header_valid(hdr[0], raw7, plen) != 0) return -1;

    size_t total = 2 + extra;
    if (plen > WS_RECV_MAX || plen + 4 > SIZE_MAX - total) return -1;
    if (cap < (size_t)plen + 1) return -1;

    unsigned char mask[4];
    if (read_full(fd, mask, 4) != 0) return -1;
    unsigned char *tmp = plen ? malloc((size_t)plen) : NULL;
    if (plen && !tmp) return -1;
    if (plen && read_full(fd, tmp, (size_t)plen) != 0) { free(tmp); return -1; }
    for (uint64_t i = 0; i < plen; i++) payload[i] = (char)(tmp[i] ^ mask[i % 4]);
    payload[plen] = '\0';
    free(tmp);

    if (opcode) *opcode = header[0] & 0x0F;
    if (payload_len) *payload_len = (size_t)plen;
    return 0;
}

/* ---------- message reassembly and close frames ---------- */

typedef int (*ws_read_fn)(void *ctx, void *buf, size_t len);

static int ws_read_fd_wrap(void *ctx, void *buf, size_t len) {
    return read_full((int)(intptr_t)ctx, buf, len);
}

static int ws_read_conn_wrap(void *ctx, void *buf, size_t len) {
    nftmc_conn_t *conn = ctx;
    unsigned char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = nftmc_conn_read(conn, p + off, len - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

/*
 * Reassemble one WebSocket message. Data frames may be fragmented; control
 * frames are single-frame only (RFC 6455 §5.5) and returned immediately. The
 * accumulated payload is heap-allocated so callers can accept pastes larger
 * than the 16 KiB single-frame limit without a large stack buffer.
 */
static int ws_recv_message_impl(ws_read_fn rf, void *ctx, int require_mask,
                                int *opcode, char **payload_out,
                                size_t *payload_len) {
    if (!rf || !payload_out) return -1;
    *payload_out = NULL;
    if (payload_len) *payload_len = 0;
    if (opcode) *opcode = 0;

    char *buf = NULL;
    size_t cap = 0, len = 0;
    int msg_opcode = 0, in_frag = 0, frags = 0;
    int rc = -1;

    for (;;) {
        unsigned char hdr[2];
        if (rf(ctx, hdr, 2) != 0) goto done;
        int fin = (hdr[0] & 0x80) != 0;
        int op = hdr[0] & 0x0F;
        int masked = (hdr[1] & 0x80) != 0;
        if (require_mask && !masked) { rc = -2; goto done; }
        if (!require_mask && masked) { rc = -2; goto done; }

        uint64_t raw7 = hdr[1] & 0x7F;
        uint64_t plen = raw7;
        size_t extra = 0;
        if (plen == 126) extra = 2;
        else if (plen == 127) extra = 8;
        unsigned char header[10];
        memcpy(header, hdr, 2);
        if (extra && rf(ctx, header + 2, extra) != 0) goto done;
        if (plen == 126) plen = ((uint64_t)header[2] << 8) | header[3];
        else if (plen == 127) {
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | header[2 + i];
        }
        if (ws_header_valid(hdr[0], raw7, plen) != 0) { rc = -2; goto done; }

        int is_control = (op & 0x8) != 0;
        if (is_control) {
            if (in_frag) { rc = -2; goto done; } /* control between fragments */
            msg_opcode = op;
        } else if (op == 0) {
            if (!in_frag) { rc = -2; goto done; } /* continuation without a start */
            if (++frags > WS_MSG_MAX_FRAGMENTS) { rc = -2; goto done; }
            if (fin) in_frag = 0; /* final continuation completes the message */
        } else {
            if (in_frag) { rc = -2; goto done; } /* new data frame mid-fragment */
            msg_opcode = op;
            if (!fin) {
                in_frag = 1;
                frags = 1;
            }
        }

        if (plen > (uint64_t)(WS_MSG_MAX - len)) { rc = -2; goto done; }
        size_t need = len + (size_t)plen;
        if (need + 1 > cap) {
            size_t ncap = cap ? cap : 256;
            while (ncap < need + 1) {
                if (ncap > WS_MSG_MAX) { ncap = WS_MSG_MAX + 1; break; }
                ncap *= 2;
            }
            if (ncap > WS_MSG_MAX + 1) { rc = -2; goto done; }
            char *nbuf = realloc(buf, ncap);
            if (!nbuf) goto done;
            buf = nbuf;
            cap = ncap;
        }
        unsigned char mask[4] = {0, 0, 0, 0};
        if (masked && rf(ctx, mask, 4) != 0) goto done;
        if (plen && rf(ctx, buf + len, (size_t)plen) != 0) goto done;
        if (masked) {
            for (uint64_t i = 0; i < plen; i++)
                buf[len + i] = (char)((unsigned char)buf[len + i] ^ mask[i % 4]);
        }
        len = need;

        if (is_control) {
            buf[len] = '\0';
            *payload_out = buf;
            buf = NULL;
            if (opcode) *opcode = msg_opcode;
            if (payload_len) *payload_len = len;
            rc = 0;
            goto done;
        }
        if (!in_frag) { /* complete single-frame data message */
            buf[len] = '\0';
            *payload_out = buf;
            buf = NULL;
            if (opcode) *opcode = msg_opcode;
            if (payload_len) *payload_len = len;
            rc = 0;
            goto done;
        }
    }

done:
    free(buf);
    return rc;
}

int ws_recv_message(int fd, int *opcode, char **payload, size_t *payload_len) {
    return ws_recv_message_impl(ws_read_fd_wrap, (void *)(intptr_t)fd, 1,
                                opcode, payload, payload_len);
}

int ws_recv_message_io(nftmc_conn_t *conn, int require_mask, int *opcode,
                       char **payload, size_t *payload_len) {
    return ws_recv_message_impl(ws_read_conn_wrap, conn, require_mask,
                                opcode, payload, payload_len);
}

static long encode_close_frame(int code, const void *reason, size_t reason_len,
                               int masked, unsigned char *out, size_t cap) {
    unsigned char body[127];
    size_t blen = 0;
    if (code != 0) {
        if (reason_len > sizeof(body) - 2) reason_len = sizeof(body) - 2;
        body[0] = (unsigned char)((code >> 8) & 0xFF);
        body[1] = (unsigned char)(code & 0xFF);
        if (reason && reason_len) memcpy(body + 2, reason, reason_len);
        blen = 2 + reason_len;
    }
    return encode_frame(WS_OPCODE_CLOSE, blen ? body : NULL, blen, masked, out, cap);
}

int ws_send_close(int fd, int code, const void *reason, size_t reason_len) {
    unsigned char frame[16 + 125];
    long n = encode_close_frame(code, reason, reason_len, 0, frame, sizeof(frame));
    if (n < 0) return -1;
    return write_all_fd(fd, frame, (size_t)n);
}

int ws_send_client_close(nftmc_conn_t *conn, int code, const void *reason,
                         size_t reason_len) {
    unsigned char frame[16 + 125];
    long n = encode_close_frame(code, reason, reason_len, 1, frame, sizeof(frame));
    if (n < 0) return -1;
    return nftmc_conn_write_all(conn, frame, (size_t)n);
}

int ws_parse_close_code(const char *payload, size_t len, int *code) {
    if (!payload || len == 1 || len > 125) return -1;
    if (len < 2) {
        if (code) *code = 1000;
        return 0;
    }
    int c = ((unsigned char)payload[0] << 8) | (unsigned char)payload[1];
    if (code) *code = c;
    return 0;
}

/* ---------- connection abstraction (plain TCP or TLS) ---------- */

static int read_full_io(nftmc_conn_t *conn, void *buf, size_t len) {
    unsigned char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = nftmc_conn_read(conn, p + off, len - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int ws_send_io_internal(nftmc_conn_t *conn, int opcode, const void *payload,
                               size_t len, int masked) {
    unsigned char frame[16 + WS_RECV_MAX];
    if (len > WS_RECV_MAX) return -1;
    long n = encode_frame(opcode, payload, len, masked, frame, sizeof(frame));
    if (n < 0) return -1;
    return nftmc_conn_write_all(conn, frame, (size_t)n);
}

int ws_send_io(nftmc_conn_t *conn, int opcode, const void *payload, size_t len) {
    return ws_send_io_internal(conn, opcode, payload, len, 0);
}

int ws_send_client_io(nftmc_conn_t *conn, int opcode, const void *payload, size_t len) {
    return ws_send_io_internal(conn, opcode, payload, len, 1);
}

static int ws_recv_io_internal(nftmc_conn_t *conn, int require_mask, int *opcode,
                               char *payload, size_t cap, size_t *payload_len) {
    unsigned char hdr[2];
    if (read_full_io(conn, hdr, 2) != 0) return -1;

    int masked = (hdr[1] & 0x80) != 0;
    if (require_mask && !masked) return -1;
    if (!require_mask && masked) return -1;

    size_t extra = 0;
    uint64_t raw7 = hdr[1] & 0x7F;
    uint64_t plen = raw7;
    if (plen == 126) extra = 2;
    else if (plen == 127) extra = 8;

    unsigned char header[10];
    memcpy(header, hdr, 2);
    if (extra && read_full_io(conn, header + 2, extra) != 0) return -1;
    if (plen == 126) plen = ((uint64_t)header[2] << 8) | header[3];
    else if (plen == 127) {
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | header[2 + i];
    }
    if (ws_header_valid(hdr[0], raw7, plen) != 0) return -1;
    if (plen > WS_RECV_MAX || cap < (size_t)plen + 1) return -1;

    unsigned char mask[4] = {0, 0, 0, 0};
    if (masked && read_full_io(conn, mask, 4) != 0) return -1;

    unsigned char *tmp = plen ? malloc((size_t)plen) : NULL;
    if (plen && !tmp) return -1;
    if (plen && read_full_io(conn, tmp, (size_t)plen) != 0) { free(tmp); return -1; }
    for (uint64_t i = 0; i < plen; i++) {
        unsigned char c = tmp[i];
        payload[i] = (char)(masked ? (c ^ mask[i % 4]) : c);
    }
    payload[plen] = '\0';
    free(tmp);

    if (opcode) *opcode = header[0] & 0x0F;
    if (payload_len) *payload_len = (size_t)plen;
    return 0;
}

int ws_recv_io(nftmc_conn_t *conn, int *opcode, char *payload, size_t cap,
               size_t *payload_len) {
    return ws_recv_io_internal(conn, 1, opcode, payload, cap, payload_len);
}

int ws_recv_server_io(nftmc_conn_t *conn, int *opcode, char *payload, size_t cap,
                      size_t *payload_len) {
    return ws_recv_io_internal(conn, 0, opcode, payload, cap, payload_len);
}

static const char *find_header_value(const char *headers, const char *name) {
    size_t nlen = strlen(name);
    const char *p = headers;
    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) break;
        if ((size_t)(eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            return v;
        }
        p = eol + 2;
    }
    return NULL;
}

int ws_client_handshake_io(nftmc_conn_t *conn, const char *host, const char *path,
                           const char *subprotocol, char *err, size_t errcap) {
    if (!conn || !host || !path) {
        if (err && errcap) snprintf(err, errcap, "invalid WebSocket handshake");
        return -1;
    }
    unsigned char key[16];
    if (random_bytes(key, sizeof(key)) != 0) {
        if (err && errcap) snprintf(err, errcap, "no CSPRNG available for WebSocket key");
        return -1;
    }
    char key_b64[32];
    if (base64_encode(key, sizeof(key), key_b64, sizeof(key_b64)) != 0) {
        if (err && errcap) snprintf(err, errcap, "cannot generate WebSocket key");
        return -1;
    }

    char req[2048];
    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\n"
                     "Sec-WebSocket-Version: 13\r\n"
                     "%s%s%s"
                     "\r\n",
                     path, host, key_b64,
                     subprotocol ? "Sec-WebSocket-Protocol: " : "",
                     subprotocol ? subprotocol : "",
                     subprotocol ? "\r\n" : "");
    if (n < 0 || (size_t)n >= sizeof(req)) {
        if (err && errcap) snprintf(err, errcap, "WebSocket request too large");
        return -1;
    }
    if (nftmc_conn_write_all(conn, req, (size_t)n) != 0) {
        if (err && errcap) snprintf(err, errcap, "cannot send WebSocket handshake");
        return -1;
    }

    /*
     * Read the response one byte at a time: a bulk read can return the 101
     * response *and* the first WebSocket frame in a single segment, and any
     * bytes past \r\n\r\n would be discarded - the terminal relay depends on
     * the first frame surviving the handshake.
     */
    char resp[8192];
    size_t used = 0;
    int found_eoh = 0;
    while (used + 1 < sizeof(resp)) {
        unsigned char c;
        ssize_t r = nftmc_conn_read(conn, &c, 1);
        if (r <= 0) break;
        resp[used++] = (char)c;
        resp[used] = '\0';
        if (used >= 4 && memcmp(resp + used - 4, "\r\n\r\n", 4) == 0) {
            found_eoh = 1;
            break;
        }
    }
    resp[used] = '\0';
    if (!found_eoh) {
        if (err && errcap) snprintf(err, errcap, "incomplete WebSocket handshake response");
        return -1;
    }

    int status = 0;
    if (sscanf(resp, "HTTP/%*s %d", &status) != 1 || status != 101) {
        if (err && errcap) snprintf(err, errcap, "node rejected WebSocket upgrade (HTTP %d)", status);
        return -1;
    }

    const char *accept = find_header_value(resp, "Sec-WebSocket-Accept");
    if (!accept) {
        if (err && errcap) snprintf(err, errcap, "missing Sec-WebSocket-Accept");
        return -1;
    }
    char expected[64];
    if (ws_accept_key(key_b64, expected, sizeof(expected)) != 0) {
        if (err && errcap) snprintf(err, errcap, "cannot compute WebSocket accept key");
        return -1;
    }
    size_t alen = strcspn(accept, "\r\n");
    if (alen != strlen(expected) || strncmp(accept, expected, alen) != 0) {
        if (err && errcap) snprintf(err, errcap, "invalid Sec-WebSocket-Accept");
        return -1;
    }
    return 0;
}
