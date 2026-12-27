/* SPDX-License-Identifier: MIT */
/* Unit tests for the WebSocket handshake and framing helpers. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "nftmc_ws.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what) {
    checks++;
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    }
}

static size_t make_client_frame_fin(int opcode, int fin, const void *payload,
                                    size_t len, unsigned char *out) {
    out[0] = (unsigned char)((fin ? 0x80 : 0) | opcode);
    size_t pos = 2;
    if (len <= 125) {
        out[1] = (unsigned char)(0x80 | len);
    } else if (len <= 65535) {
        out[1] = 0x80 | 126;
        out[2] = (unsigned char)((len >> 8) & 0xFF);
        out[3] = (unsigned char)(len & 0xFF);
        pos = 4;
    } else {
        out[1] = 0x80 | 127;
        for (int i = 0; i < 8; i++) out[2 + i] = (unsigned char)((uint64_t)len >> (56 - 8 * i));
        pos = 10;
    }
    unsigned char mask[4] = {0x12, 0x34, 0x56, 0x78};
    memcpy(out + pos, mask, 4);
    pos += 4;
    const unsigned char *p = payload;
    for (size_t i = 0; i < len; i++) out[pos + i] = (unsigned char)p[i] ^ mask[i % 4];
    return pos + len;
}

static size_t make_client_frame(int opcode, const char *payload, size_t len, unsigned char *out) {
    return make_client_frame_fin(opcode, 1, payload, len, out);
}

static void write_fully(int fd, const void *buf, size_t len) {
    const char *p = buf;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n <= 0) break;
        p += n;
        len -= (size_t)n;
    }
}

int main(void) {
    /* Handshake: RFC 6455 example vector */
    char accept[64];
    check(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", accept, sizeof(accept)) == 0, "accept key computes");
    check(strcmp(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0, "accept key matches RFC vector");
    check(ws_accept_key("x", accept, 4) != 0, "accept key detects small buffer");

    /* Encoding */
    unsigned char frame[70000];
    const char *msg = "hello";
    long n = ws_encode_frame(WS_OPCODE_TEXT, msg, 5, frame, sizeof(frame));
    check(n == 7, "short text frame length");
    check(frame[0] == 0x81 && frame[1] == 5, "short text frame header");
    check(memcmp(frame + 2, "hello", 5) == 0, "short text frame payload");

    char big[300];
    memset(big, 'a', sizeof(big));
    n = ws_encode_frame(WS_OPCODE_BINARY, big, sizeof(big), frame, sizeof(frame));
    check(n == (long)(sizeof(big) + 4), "16-bit length frame");
    check(frame[1] == 126, "16-bit length marker");

    char huge[66000];
    memset(huge, 'b', sizeof(huge));
    n = ws_encode_frame(WS_OPCODE_BINARY, huge, sizeof(huge), frame, sizeof(frame));
    check(n == (long)(sizeof(huge) + 10), "64-bit length frame");
    check(frame[1] == 127, "64-bit length marker");

    check(ws_encode_frame(WS_OPCODE_CLOSE, huge, 200, frame, sizeof(frame)) == -1, "control frame size limit");
    check(ws_encode_frame(WS_OPCODE_TEXT, "abc", 3, frame, 4) == -1, "encode detects small buffer");

    /* Parsing masked client frames */
    unsigned char client[70000];
    char payload[1024];
    size_t consumed = 0, plen = 0;
    int opcode = 0, fin = 0;

    size_t flen = make_client_frame(WS_OPCODE_TEXT, "ping me", 7, client);
    check(ws_parse_frame(client, flen, &consumed, &opcode, &fin, payload, sizeof(payload), &plen) == 0, "parse text frame");
    check(opcode == WS_OPCODE_TEXT && fin == 1 && plen == 7 && strcmp(payload, "ping me") == 0, "parsed text payload");
    check(consumed == flen, "consumed all bytes");

    flen = make_client_frame(WS_OPCODE_BINARY, big, sizeof(big), client);
    char big_payload[400];
    check(ws_parse_frame(client, flen, &consumed, &opcode, &fin, big_payload, sizeof(big_payload), &plen) == 0, "parse 16-bit frame");
    check(opcode == WS_OPCODE_BINARY && plen == sizeof(big) && memcmp(big_payload, big, sizeof(big)) == 0, "16-bit payload roundtrip");

    /* Unmasked client frame is invalid */
    frame[0] = 0x81;
    frame[1] = 3;
    memcpy(frame + 2, "abc", 3);
    check(ws_parse_frame(frame, 5, &consumed, &opcode, &fin, payload, sizeof(payload), &plen) == -1, "unmasked rejected");

    /* Truncated frame */
    flen = make_client_frame(WS_OPCODE_TEXT, "abcdef", 6, client);
    check(ws_parse_frame(client, flen - 2, &consumed, &opcode, &fin, payload, sizeof(payload), &plen) == -1, "truncated rejected");

    /* Payload larger than destination */
    flen = make_client_frame(WS_OPCODE_TEXT, "abcdef", 6, client);
    check(ws_parse_frame(client, flen, &consumed, &opcode, &fin, payload, 4, &plen) == -1, "small destination rejected");

    /* Oversized control frame */
    flen = make_client_frame(WS_OPCODE_PING, big, 200, client);
    check(ws_parse_frame(client, flen, &consumed, &opcode, &fin, payload, sizeof(payload), &plen) == -1, "oversized ping rejected");

    /* Client-side masked encoding round-trips through the masked parser. */
    n = ws_encode_frame_masked(WS_OPCODE_TEXT, "masked client", 13, frame, sizeof(frame));
    check(n == 13 + 6, "masked client frame length");
    check((frame[1] & 0x80) != 0, "masked client frame has mask bit");
    check(ws_parse_frame(frame, (size_t)n, &consumed, &opcode, &fin, payload, sizeof(payload), &plen) == 0,
          "masked client frame parses");
    check(opcode == WS_OPCODE_TEXT && plen == 13 && strcmp(payload, "masked client") == 0,
          "masked client payload roundtrip");

    /* Server frames are unmasked and must be rejected by the masked parser. */
    n = ws_encode_frame(WS_OPCODE_BINARY, "\x00\x01\x02", 3, frame, sizeof(frame));
    check(ws_parse_frame_unmasked(frame, (size_t)n, &consumed, &opcode, &fin,
                                  payload, sizeof(payload), &plen) == 0,
          "unmasked server frame parses");
    check(opcode == WS_OPCODE_BINARY && plen == 3 && (unsigned char)payload[2] == 0x02,
          "unmasked server payload");
    check(ws_parse_frame(frame, (size_t)n, &consumed, &opcode, &fin,
                         payload, sizeof(payload), &plen) == -1,
          "unmasked frame rejected by masked parser");

    /* 64-bit masked frame from a client. */
    char huge2[66000];
    memset(huge2, 'c', sizeof(huge2));
    n = ws_encode_frame_masked(WS_OPCODE_BINARY, huge2, sizeof(huge2), frame, sizeof(frame));
    char *huge_payload = malloc(sizeof(huge2) + 1);
    check(n > 0 && huge_payload != NULL, "64-bit masked encode");
    if (n > 0 && huge_payload) {
        check(ws_parse_frame(frame, (size_t)n, &consumed, &opcode, &fin,
                             huge_payload, sizeof(huge2) + 1, &plen) == 0 &&
              plen == sizeof(huge2) && memcmp(huge_payload, huge2, sizeof(huge2)) == 0,
              "64-bit masked roundtrip");
    }
    free(huge_payload);

    /* ---- message reassembly over a socketpair ---- */
    {
        int sv[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
        if (sv[0] >= 0) {
            int bufsz = 1024 * 1024;
            setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
            setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
            setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
            setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
            unsigned char frame[30000];
            char *payload = NULL;
            size_t plen = 0;
            int op = 0;

            /* fragmented text message */
            size_t n = make_client_frame_fin(WS_OPCODE_TEXT, 0, "abc", 3, frame);
            write_fully(sv[1], frame, n);
            n = make_client_frame_fin(WS_OPCODE_CONT, 1, "def", 3, frame);
            write_fully(sv[1], frame, n);
            int frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == 0 &&
                  op == WS_OPCODE_TEXT && plen == 6 &&
                  payload && strcmp(payload, "abcdef") == 0,
                  "fragmented message reassembled");
            free(payload);
            payload = NULL;

            /* single frame larger than the 16 KiB single-frame limit */
            char bigmsg[20000];
            memset(bigmsg, 'x', sizeof(bigmsg));
            n = make_client_frame_fin(WS_OPCODE_BINARY, 1, bigmsg, sizeof(bigmsg), frame);
            write_fully(sv[1], frame, n);
            frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == 0 &&
                  op == WS_OPCODE_BINARY && plen == sizeof(bigmsg) &&
                  payload && memcmp(payload, bigmsg, sizeof(bigmsg)) == 0,
                  "large single frame received");
            free(payload);
            payload = NULL;

            /* large message split across many fragments */
            char part1[12000], part2[10000];
            memset(part1, 'a', sizeof(part1));
            memset(part2, 'b', sizeof(part2));
            n = make_client_frame_fin(WS_OPCODE_TEXT, 0, part1, sizeof(part1), frame);
            write_fully(sv[1], frame, n);
            n = make_client_frame_fin(WS_OPCODE_CONT, 1, part2, sizeof(part2), frame);
            write_fully(sv[1], frame, n);
            frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == 0 &&
                  plen == sizeof(part1) + sizeof(part2) &&
                  payload && memcmp(payload, part1, sizeof(part1)) == 0 &&
                  memcmp(payload + sizeof(part1), part2, sizeof(part2)) == 0,
                  "large fragmented message reassembled");
            free(payload);
            payload = NULL;

            /* control frames are returned as-is */
            n = make_client_frame_fin(WS_OPCODE_PING, 1, "hb", 2, frame);
            write_fully(sv[1], frame, n);
            frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == 0 &&
                  op == WS_OPCODE_PING && plen == 2 &&
                  payload && strcmp(payload, "hb") == 0,
                  "ping frame passthrough");
            free(payload);
            payload = NULL;

            /* continuation without a start is a protocol error */
            n = make_client_frame_fin(WS_OPCODE_CONT, 1, "x", 1, frame);
            write_fully(sv[1], frame, n);
            frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == -2 && !payload,
                  "stray continuation rejected");
            /* The rejected frame's payload is still in the stream; a real
               server closes on protocol error, so start a fresh pair. */
            close(sv[0]);
            close(sv[1]);
            check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair 2");

            /* a new data frame cannot interrupt a fragmented message */
            n = make_client_frame_fin(WS_OPCODE_TEXT, 0, "abc", 3, frame);
            write_fully(sv[1], frame, n);
            n = make_client_frame_fin(WS_OPCODE_TEXT, 1, "def", 3, frame);
            write_fully(sv[1], frame, n);
            frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == -2 && !payload,
                  "interrupted fragment rejected");
            close(sv[0]);
            close(sv[1]);
            check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair 3");
            {
                int bufsz = 1024 * 1024;
                setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
                setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
                setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
                setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
            }

            /* too many fragments is rejected. The writer forks so the
               parent can consume frames while the child fills the socket
               buffer (which is smaller than the full fragment stream). */
            n = make_client_frame_fin(WS_OPCODE_TEXT, 0, "s", 1, frame);
            write_fully(sv[1], frame, n);
            signal(SIGPIPE, SIG_IGN);
            pid_t writer = fork();
            check(writer >= 0, "fork fragment writer");
            if (writer == 0) {
                close(sv[0]);
                for (int i = 0; i < WS_MSG_MAX_FRAGMENTS + 1; i++) {
                    size_t fn = make_client_frame_fin(
                        WS_OPCODE_CONT, i == WS_MSG_MAX_FRAGMENTS, "x", 1, frame);
                    write_fully(sv[1], frame, fn);
                }
                close(sv[1]);
                _exit(0);
            }
            close(sv[1]);
            frc = ws_recv_message(sv[0], &op, &payload, &plen);
            check(frc == -2 && !payload,
                  "fragment count limit enforced");
            int wstatus = 0;
            if (writer > 0) waitpid(writer, &wstatus, 0);
            close(sv[0]);

            close(sv[0]);
            close(sv[1]);
        }
    }

    /* ---- close frame helpers ---- */
    {
        int sv[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "close socketpair");
        if (sv[0] >= 0) {
            check(ws_send_close(sv[0], 1000, NULL, 0) == 0, "send close");
            unsigned char buf[16];
            ssize_t n = read(sv[1], buf, sizeof(buf));
            int op = 0, fin = 0;
            char payload[128];
            size_t plen = 0, consumed = 0;
            check(n == 4 &&
                  ws_parse_frame_unmasked(buf, (size_t)n, &consumed, &op, &fin,
                                          payload, sizeof(payload), &plen) == 0 &&
                  op == WS_OPCODE_CLOSE && fin == 1 && plen == 2,
                  "close frame wire format");
            check((unsigned char)payload[0] == 0x03 && (unsigned char)payload[1] == 0xe8,
                  "close status code 1000");

            check(ws_parse_close_code("", 0, &op) == 0 && op == 1000,
                  "empty close body means 1000");
            char body[2] = {0x03, (char)0xf4};
            check(ws_parse_close_code(body, 2, &op) == 0 && op == 1012,
                  "close body decodes code");
            char one[1] = {0x03};
            check(ws_parse_close_code(one, 1, &op) == -1, "one-byte close body rejected");
            close(sv[0]);
            close(sv[1]);
        }
    }

    /* ---- ws_send_message re-fragments large data messages ---- */
    {
        int sv[2];
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "fragment socketpair");
        if (sv[0] >= 0) {
            char big[20000];
            memset(big, 'z', sizeof(big));
            check(ws_send_message(sv[0], WS_OPCODE_TEXT, big, sizeof(big)) == 0,
                  "send_message large");
            shutdown(sv[0], SHUT_WR);
            unsigned char rbuf[40000];
            size_t total = 0;
            ssize_t n;
            while ((n = read(sv[1], rbuf + total, sizeof(rbuf) - total)) > 0)
                total += (size_t)n;
            char got[21000];
            size_t gotlen = 0;
            size_t off = 0;
            int frags = 0, ok = 1;
            while (off < total && ok) {
                size_t consumed = 0, plen = 0;
                int op = 0, fin = 0;
                char payload[20000];
                if (ws_parse_frame_unmasked(rbuf + off, total - off, &consumed, &op, &fin,
                                            payload, sizeof(payload), &plen) != 0) {
                    ok = 0;
                    break;
                }
                if (frags == 0) {
                    if (!(op == WS_OPCODE_TEXT && !fin)) { ok = 0; break; }
                } else if (op != WS_OPCODE_CONT) {
                    ok = 0;
                    break;
                }
                if (gotlen + plen > sizeof(got)) { ok = 0; break; }
                memcpy(got + gotlen, payload, plen);
                gotlen += plen;
                off += consumed;
                frags++;
                if (fin) break;
            }
            check(ok && frags == 2 && gotlen == sizeof(big) &&
                  memcmp(got, big, sizeof(big)) == 0,
                  "large message re-fragmented with CONT opcodes");
            close(sv[0]);
            close(sv[1]);
        }
    }

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
