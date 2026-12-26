/* SPDX-License-Identifier: MIT */
/* Unit tests for the WebSocket handshake and framing helpers. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static size_t make_client_frame(int opcode, const char *payload, size_t len, unsigned char *out) {
    out[0] = (unsigned char)(0x80 | opcode);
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
    for (size_t i = 0; i < len; i++) out[pos + i] = (unsigned char)payload[i] ^ mask[i % 4];
    return pos + len;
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

    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
