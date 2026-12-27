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

/* Largest payload placed in a single frame; larger data messages are
   re-fragmented by ws_send_message*(). */
#define WS_FRAME_MAX 16384

/* Send one logical message, fragmenting data payloads over WS_FRAME_MAX.
   Control frames are never fragmented. */
int ws_send_message(int fd, int opcode, const void *payload, size_t len);
int ws_send_message_io(nftmc_conn_t *conn, int masked, int opcode,
                       const void *payload, size_t len);

/* Largest reassembled data message accepted by ws_recv_message*(). Terminal
   input (including large pastes) may exceed the 16 KiB single-frame limit, so
   fragmented messages are reassembled up to this cap. */
#define WS_MSG_MAX (1024 * 1024)
#define WS_MSG_MAX_FRAGMENTS 1024

/*
 * Receive one complete message, reassembling fragmented data frames. The
 * returned payload is malloc'd and NUL-terminated (free() it). Control frames
 * are returned as-is and must not be fragmented. Returns 0 on success, -1 on
 * EOF/hangup, and -2 on a protocol violation or oversize message.
 */
int ws_recv_message(int fd, int *opcode, char **payload, size_t *payload_len);
int ws_recv_message_io(nftmc_conn_t *conn, int require_mask, int *opcode,
                       char **payload, size_t *payload_len);

/*
 * Send a CLOSE frame. `code` 0 sends an empty body; otherwise the frame
 * carries the 2-byte RFC 6455 status code (and any caller-supplied reason).
 */
int ws_send_close(int fd, int code, const void *reason, size_t reason_len);
int ws_send_client_close(nftmc_conn_t *conn, int code, const void *reason,
                         size_t reason_len);

/* Decode a CLOSE frame body. Empty bodies mean 1000; a one-byte body is a
   protocol violation. Returns 0 on success, -1 on invalid input. */
int ws_parse_close_code(const char *payload, size_t len, int *code);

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
