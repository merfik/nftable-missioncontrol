/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include "nftmc_tls.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void set_err(char *err, size_t cap, const char *msg) {
    if (!err || cap == 0) return;
    snprintf(err, cap, "%s", msg);
}

static void set_ssl_err(char *err, size_t cap, const char *prefix) {
    if (!err || cap == 0) return;
    unsigned long code = ERR_get_error();
    if (code) {
        char detail[160];
        ERR_error_string_n(code, detail, sizeof(detail));
        snprintf(err, cap, "%s: %s", prefix, detail);
    } else {
        snprintf(err, cap, "%s", prefix);
    }
}

static int set_socket_timeout(int fd, int timeout_ms) {
    struct timeval tv;
    if (timeout_ms <= 0) timeout_ms = 3000;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
    return 0;
}

static int tcp_connect(const char *host, const char *connect_ip, int port,
                       int timeout_ms, char *err, size_t errcap) {
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    /* connect_ip (when set) is a pre-validated literal address: resolve that
       instead of `host` so DNS cannot rebind the connection elsewhere. TLS
       verification/SNI keep using `host`. */
    const char *target = (connect_ip && *connect_ip) ? connect_ip : host;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(target, portstr, &hints, &res);
    if (gai != 0) {
        set_err(err, errcap, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT};
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr > 0) {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                    rc = 0;
                } else {
                    errno = soerr;
                    rc = -1;
                }
            } else {
                if (pr == 0) errno = ETIMEDOUT;
                rc = -1;
            }
        }
        if (rc == 0) {
            if (flags >= 0) (void)fcntl(fd, F_SETFL, flags);
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        set_err(err, errcap, strerror(errno));
        return -1;
    }
    (void)set_socket_timeout(fd, timeout_ms);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static int normalize_hex(const char *in, char *out, size_t cap) {
    size_t o = 0;
    if (!in || !out || cap < 2) return -1;
    for (const char *p = in; *p; p++) {
        if (*p == ':' || *p == ' ' || *p == '-') continue;
        if (!isxdigit((unsigned char)*p)) return -1;
        if (o + 1 >= cap) return -1;
        out[o++] = (char)tolower((unsigned char)*p);
    }
    out[o] = '\0';
    return 0;
}

static int verify_pin(SSL *ssl, const char *pin, char *err, size_t errcap) {
    char want[80];
    if (normalize_hex(pin, want, sizeof(want)) != 0) {
        set_err(err, errcap, "invalid certificate pin");
        return -1;
    }
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (!cert) {
        set_err(err, errcap, "server presented no certificate");
        return -1;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    int ok = X509_digest(cert, EVP_sha256(), digest, &dlen);
    X509_free(cert);
    if (!ok || dlen == 0) {
        set_err(err, errcap, "cannot compute certificate digest");
        return -1;
    }
    char got[EVP_MAX_MD_SIZE * 2 + 1];
    size_t o = 0;
    for (unsigned int i = 0; i < dlen; i++) {
        int n = snprintf(got + o, sizeof(got) - o, "%02x", digest[i]);
        if (n < 0 || (size_t)n >= sizeof(got) - o) return -1;
        o += (size_t)n;
    }
    if (strcasecmp(got, want) != 0) {
        set_err(err, errcap, "server certificate pin mismatch");
        return -1;
    }
    return 0;
}

int nftmc_conn_connect(nftmc_conn_t *conn, const char *host, int port, int tls,
                       const nftmc_tls_opts_t *opts, char *err, size_t errcap) {
    if (!conn || !host || !*host || port <= 0 || port > 65535) {
        set_err(err, errcap, "invalid connection target");
        return -1;
    }
    memset(conn, 0, sizeof(*conn));
    conn->fd = -1;

    int timeout_ms = (opts && opts->timeout_ms > 0) ? opts->timeout_ms : 3000;
    int fd = tcp_connect(host, opts ? opts->connect_ip : NULL, port, timeout_ms, err, errcap);
    if (fd < 0) return -1;
    conn->fd = fd;

    if (!tls) return 0;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        set_ssl_err(err, errcap, "cannot create TLS context");
        nftmc_conn_close(conn);
        return -1;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    int verify = opts ? opts->verify : 1;
    int pin_set = opts && opts->pin_sha256 && *opts->pin_sha256;
    /* A pinned certificate identifies the node on its own; chain/hostname
       verification is skipped so private self-signed nodes are usable. */
    int verify_chain = verify && !pin_set;
    if (verify_chain) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (!SSL_CTX_set_default_verify_paths(ctx)) {
            set_ssl_err(err, errcap, "cannot load default trust store");
            SSL_CTX_free(ctx);
            nftmc_conn_close(conn);
            return -1;
        }
        if (opts && opts->ca_file && *opts->ca_file) {
            if (SSL_CTX_load_verify_locations(ctx, opts->ca_file, NULL) != 1) {
                set_ssl_err(err, errcap, "cannot load cluster CA");
                SSL_CTX_free(ctx);
                nftmc_conn_close(conn);
                return -1;
            }
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    if (opts && opts->client_cert && *opts->client_cert) {
        if (SSL_CTX_use_certificate_file(ctx, opts->client_cert, SSL_FILETYPE_PEM) != 1) {
            set_ssl_err(err, errcap, "cannot load client certificate");
            SSL_CTX_free(ctx);
            nftmc_conn_close(conn);
            return -1;
        }
        if (!opts->client_key || SSL_CTX_use_PrivateKey_file(ctx, opts->client_key, SSL_FILETYPE_PEM) != 1) {
            set_ssl_err(err, errcap, "cannot load client key");
            SSL_CTX_free(ctx);
            nftmc_conn_close(conn);
            return -1;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            set_err(err, errcap, "client certificate/key mismatch");
            SSL_CTX_free(ctx);
            nftmc_conn_close(conn);
            return -1;
        }
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        set_ssl_err(err, errcap, "cannot create TLS session");
        SSL_CTX_free(ctx);
        nftmc_conn_close(conn);
        return -1;
    }
    if (SSL_set_fd(ssl, fd) != 1) {
        set_ssl_err(err, errcap, "cannot attach TLS session");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        nftmc_conn_close(conn);
        return -1;
    }
    (void)SSL_set_tlsext_host_name(ssl, host);
    if (verify_chain) {
        struct in_addr in4;
        struct in6_addr in6;
        if (inet_pton(AF_INET, host, &in4) == 1 || inet_pton(AF_INET6, host, &in6) == 1) {
            if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) != 1) {
                set_err(err, errcap, "cannot set TLS IP verification");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                nftmc_conn_close(conn);
                return -1;
            }
        } else {
            if (SSL_set1_host(ssl, host) != 1) {
                set_err(err, errcap, "cannot set TLS hostname verification");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                nftmc_conn_close(conn);
                return -1;
            }
        }
    }

    if (SSL_connect(ssl) != 1) {
        long vr = SSL_get_verify_result(ssl);
        if (vr != X509_V_OK) {
            snprintf(err, errcap, "TLS verification failed: %s", X509_verify_cert_error_string(vr));
        } else {
            set_ssl_err(err, errcap, "TLS handshake failed");
        }
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        nftmc_conn_close(conn);
        return -1;
    }
    /* The SSL object owns a reference to the context until SSL_free. */
    SSL_CTX_free(ctx);

    if (pin_set) {
        if (verify_pin(ssl, opts->pin_sha256, err, errcap) != 0) {
            SSL_free(ssl);
            nftmc_conn_close(conn);
            return -1;
        }
    }

    conn->ssl = ssl;
    return 0;
}

ssize_t nftmc_conn_read(nftmc_conn_t *conn, void *buf, size_t len) {
    if (!conn || conn->fd < 0) return -1;
    if (!conn->ssl) {
        for (;;) {
            ssize_t n = read(conn->fd, buf, len);
            if (n < 0 && errno == EINTR) continue;
            return n;
        }
    }
    SSL *ssl = conn->ssl;
    int n = SSL_read(ssl, buf, (int)len);
    if (n > 0) return n;
    if (SSL_get_error(ssl, n) == SSL_ERROR_ZERO_RETURN) return 0;
    /*
     * The socket is blocking with SO_RCVTIMEO, so WANT_READ/WANT_WRITE means
     * the timeout fired. Returning -1 prevents an unbounded retry loop
     * against a stalled node.
     */
    return -1;
}

ssize_t nftmc_conn_write(nftmc_conn_t *conn, const void *buf, size_t len) {
    if (!conn || conn->fd < 0) return -1;
    if (!conn->ssl) {
        for (;;) {
            ssize_t n = write(conn->fd, buf, len);
            if (n < 0 && errno == EINTR) continue;
            return n;
        }
    }
    SSL *ssl = conn->ssl;
    int n = SSL_write(ssl, buf, (int)len);
    if (n > 0) return n;
    /* See nftmc_conn_read(): blocking socket + SO_SNDTIMEO. */
    return -1;
}

int nftmc_conn_write_all(nftmc_conn_t *conn, const void *buf, size_t len) {
    const char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = nftmc_conn_write(conn, p + off, len - off);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int nftmc_conn_pending(const nftmc_conn_t *conn) {
    if (!conn || !conn->ssl) return 0;
    return SSL_pending((SSL *)conn->ssl);
}

int nftmc_conn_fd(const nftmc_conn_t *conn) {
    return conn ? conn->fd : -1;
}

void nftmc_conn_close(nftmc_conn_t *conn) {
    if (!conn) return;
    if (conn->ssl) {
        SSL *ssl = conn->ssl;
        (void)SSL_shutdown(ssl);
        SSL_free(ssl);
        conn->ssl = NULL;
    }
    if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
}
