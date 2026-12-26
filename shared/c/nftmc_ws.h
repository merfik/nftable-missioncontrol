/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_WS_H
#define NFTMC_WS_H

#include <stddef.h>
#include "nftmc_tls.h"

/* RFC 6455 opcodes */
#define WS_OPCODE_CONT   0x0
#define WS_OPCODE_TEXT   0x1
#define WS_OPCODE_BINARY 0x2
#define WS_OPCODE_CLOSE  0x8
#define WS_OPCODE_PING   0x9
#define WS_OPCODE_PONG   0xA

/* Sec-WebSocket-Accept for a client key (SHA-1 + base64). 0 on success. */
int ws_accept_key(const char *client_key, char *out, size_t cap);

/* Encode an unmasked server frame. Returns the frame length or -1. */
long ws_encode_frame(int opcode, const void *payload, size_t len,
                     unsigned char *out, size_t cap);

/*
 * Parse one masked client frame. Returns 0 on success, -1 when the frame is
 * incomplete/invalid. payload is NUL-terminated and must have cap >= len+1.
 */
int ws_parse_frame(const unsigned char *buf, size_t len, size_t *consumed,
                   int *opcode, int *fin, char *payload, size_t cap,
                   size_t *payload_len);

/* Blocking socket helpers. 0 on success, -1 on error/EOF. */
int ws_send(int fd, int opcode, const void *payload, size_t len);
int ws_recv(int fd, int *opcode, char *payload, size_t cap, size_t *payload_len);

/* Client-side frame encoding (masked) and server-frame parsing (unmasked). */
long ws_encode_frame_masked(int opcode, const void *payload, size_t len,
                            unsigned char *out, size_t cap);
int ws_parse_frame_unmasked(const unsigned char *buf, size_t len,
                            size_t *consumed, int *opcode, int *fin,
                            char *payload, size_t cap, size_t *payload_len);

/* Connection-abstraction variants used by the cluster proxy. */
int ws_send_io(nftmc_conn_t *conn, int opcode, const void *payload, size_t len);
int ws_send_client_io(nftmc_conn_t *conn, int opcode, const void *payload, size_t len);
int ws_recv_io(nftmc_conn_t *conn, int *opcode, char *payload, size_t cap,
               size_t *payload_len);
int ws_recv_server_io(nftmc_conn_t *conn, int *opcode, char *payload, size_t cap,
                      size_t *payload_len);
int ws_client_handshake_io(nftmc_conn_t *conn, const char *host, const char *path,
                           const char *subprotocol, char *err, size_t errcap);

#endif
