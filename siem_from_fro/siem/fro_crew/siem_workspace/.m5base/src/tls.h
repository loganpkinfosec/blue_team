/* tls.h — OpenSSL 3 wrapper for non-blocking server TLS. OWNER: crew-1. */
#ifndef SIEM_TLS_H
#define SIEM_TLS_H
#include "common.h"
#include <sys/types.h>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;

/* TLS1.2+ only, AEAD+PFS ciphers, no compression/renegotiation. Key file must be mode 0600-ish. */
int tls_ctx_new(const char *cert, const char *key, SSL_CTX **out);
void tls_ctx_free(SSL_CTX *ctx);
int tls_conn_new(SSL_CTX *ctx, int fd, SSL **out);
/* Returns 0 = handshake done, 1 = need more I/O (retry on next epoll edge), <0 = fatal. */
int tls_accept(SSL *s);
/* Returns >0 bytes, 0 = clean EOF, -EAGAIN = would block, other <0 = error. */
ssize_t tls_read(SSL *s, void *buf, size_t n);
ssize_t tls_write(SSL *s, const void *buf, size_t n);
void tls_conn_free(SSL *s); /* best-effort close_notify then free */
#endif
