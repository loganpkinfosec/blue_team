/* tls.c — SSL_CTX setup + non-blocking accept/read/write. OWNER: crew-1. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tls.h"
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>

static void tls_log_errors(const char *what) {
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        char b[160];
        ERR_error_string_n(e, b, sizeof b);
        fprintf(stderr, "siemd: tls: %s: %s\n", what, b);
    }
}

int tls_ctx_new(const char *cert, const char *key, SSL_CTX **out) {
    struct stat st;
    if (stat(key, &st) < 0) return -errno;
    if (st.st_uid != geteuid()) { fprintf(stderr, "siemd: tls: key %s is not owned by the running user\n", key); return -EACCES; }
    if (st.st_mode & 077) { fprintf(stderr, "siemd: tls: key %s must not be group/world accessible\n", key); return -EACCES; }
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { tls_log_errors("SSL_CTX_new"); return -ENOMEM; }
    int rc = -EIO;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) goto fail;
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE |
                             SSL_OP_NO_TICKET | SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_PRIORITIZE_CHACHA);
    (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS);
    if (SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!RC4:!3DES") != 1) goto fail;
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256") != 1) goto fail;
    if (SSL_CTX_set1_groups_list(ctx, "X25519:P-256") != 1) goto fail;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1) { rc = -ENOENT; goto fail; }
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) { rc = -EINVAL; goto fail; }
    if (SSL_CTX_check_private_key(ctx) != 1) { rc = -EINVAL; goto fail; }
    *out = ctx;
    return 0;
fail:
    tls_log_errors("ctx setup");
    SSL_CTX_free(ctx);
    return rc;
}

void tls_ctx_free(SSL_CTX *ctx) { SSL_CTX_free(ctx); }

int tls_conn_new(SSL_CTX *ctx, int fd, SSL **out) {
    SSL *s = SSL_new(ctx);
    if (!s) { ERR_clear_error(); return -ENOMEM; }
    if (SSL_set_fd(s, fd) != 1) { ERR_clear_error(); SSL_free(s); return -EIO; }
    SSL_set_accept_state(s);
    *out = s;
    return 0;
}

static inline int classify(SSL *s, int ret) {
    int e = SSL_get_error(s, ret);
    switch (e) {
    case SSL_ERROR_WANT_READ: case SSL_ERROR_WANT_WRITE: return -EAGAIN;
    case SSL_ERROR_ZERO_RETURN: return 0;
    case SSL_ERROR_SYSCALL: { /* errno is cleared before each SSL_* call; never map it to "retry" */
        int e = errno;
        return (e && e != EAGAIN && e != EWOULDBLOCK && e != EINTR) ? -e : -ECONNRESET;
    }
    default: return -EIO;
    }
}

int tls_accept(SSL *s) {
    ERR_clear_error();
    errno = 0;
    int r = SSL_accept(s);
    if (r == 1) return 0;
    int c = classify(s, r);
    ERR_clear_error();
    return c == -EAGAIN ? 1 : (c == 0 ? -ECONNRESET : c);
}

ssize_t tls_read(SSL *s, void *buf, size_t n) {
    if (n == 0) return -EINVAL;
    if (n > INT_MAX) n = INT_MAX;
    ERR_clear_error();
    errno = 0;
    int r = SSL_read(s, buf, (int)n);
    if (r > 0) return r;
    int c = classify(s, r);
    ERR_clear_error();
    return c;
}

ssize_t tls_write(SSL *s, const void *buf, size_t n) {
    if (n == 0) return 0;
    if (n > INT_MAX) n = INT_MAX;
    ERR_clear_error();
    errno = 0;
    int r = SSL_write(s, buf, (int)n);
    if (r > 0) return r;
    int c = classify(s, r);
    ERR_clear_error();
    return c == 0 ? -ECONNRESET : c;
}

void tls_conn_free(SSL *s) {
    if (!s) return;
    ERR_clear_error();
    (void)SSL_shutdown(s); /* best effort; socket is non-blocking */
    ERR_clear_error();
    SSL_free(s);
}
