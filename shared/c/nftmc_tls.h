/* SPDX-License-Identifier: MIT */
#ifndef NFTMC_TLS_H
#define NFTMC_TLS_H

#include <stddef.h>
#include <sys/types.h>

/* A connection that may be plain TCP or TLS. */
typedef struct {
    int fd;
    void *ssl; /* SSL* when TLS, NULL for plain TCP */
} nftmc_conn_t;

typedef struct {
    const char *ca_file;    /* optional extra trust store (PEM) */
    const char *client_cert; /* optional client certificate (PEM) */
    const char *client_key;  /* optional client key (PEM) */
    int verify;              /* verify chain + hostname (1) or not (0) */
    const char *pin_sha256;  /* optional SHA-256 certificate pin (hex) */
    int timeout_ms;          /* connect/read/write timeout */
    /*
     * Optional literal IP address to connect to instead of resolving `host`.
     * Used to pin a pre-validated address (SSRF protection): TLS still uses
     * `host` for SNI and certificate/hostname verification.
     */
    const char *connect_ip;
} nftmc_tls_opts_t;

/*
 * Connect to host:port. When tls is non-zero a TLS handshake is performed.
 * Returns 0 on success, -1 on error (err receives a short description).
 */
int nftmc_conn_connect(nftmc_conn_t *conn, const char *host, int port, int tls,
                       const nftmc_tls_opts_t *opts, char *err, size_t errcap);

ssize_t nftmc_conn_read(nftmc_conn_t *conn, void *buf, size_t len);
ssize_t nftmc_conn_write(nftmc_conn_t *conn, const void *buf, size_t len);
int nftmc_conn_write_all(nftmc_conn_t *conn, const void *buf, size_t len);
int nftmc_conn_pending(const nftmc_conn_t *conn);
int nftmc_conn_fd(const nftmc_conn_t *conn);
void nftmc_conn_close(nftmc_conn_t *conn);

#endif
