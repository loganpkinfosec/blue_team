/* smtp.c — implicit-TLS SMTP client for the M13 mailer (D62). OWNER: crew-1.
 * Blocking socket with SO_RCVTIMEO/SO_SNDTIMEO per op plus an overall deadline (slow-drip servers). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "smtp.h"
#include "common.h"
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define REPLY_MAX 4096   /* bounded reply buffer: one line must fit (RFC 5321 says 512) */
#define REPLY_LINES 64

typedef struct {
    int fd;
    SSL *s;
    size_t rl;
    int64_t deadline;
    char rb[REPLY_MAX];
} sconn;

static int64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Printable ASCII only (header values / envelope): no CR, LF, NUL or other control chars. */
static int hdr_ok(const char *s, size_t max) {
    size_t n = 0;
    for (; s[n]; n++)
        if ((unsigned char)s[n] < 0x20 || (unsigned char)s[n] >= 0x7f || n >= max) return 0;
    return n > 0;
}
static int env_addr_ok(const char *s) { return hdr_ok(s, 254) && !strpbrk(s, "<> \t\""); }
/* Subject: no control chars (CR/LF/NUL/DEL...), UTF-8 allowed, ≤ SUBJ_MAX bytes. */
#define SUBJ_MAX 400
static int subj_ok(const char *s) {
    size_t n = 0;
    for (; s[n]; n++)
        if ((unsigned char)s[n] < 0x20 || (unsigned char)s[n] == 0x7f || n >= SUBJ_MAX) return 0;
    return n > 0;
}

/* Subject value: verbatim if ASCII, else RFC 2047 =?UTF-8?B?..?= words (≤ 75 chars, UTF-8 sequences kept whole),
 * folded with CRLF SP. */
static int subj_encode(char *out, size_t on, const char *s) {
    size_t n = strlen(s), o = 0;
    int ascii = 1;
    for (size_t i = 0; i < n; i++) ascii &= (unsigned char)s[i] < 0x80;
    if (ascii) { if (n >= on) return -E2BIG; memcpy(out, s, n + 1); return 0; }
    for (size_t i = 0; i < n;) {
        size_t k = n - i > 45 ? 45 : n - i;   /* 45 bytes -> 60 base64 chars + 12 = 72 */
        while (k < n - i && k > 1 && ((unsigned char)s[i + k] & 0xC0) == 0x80) k--;
        unsigned char b64[64];
        int bl = EVP_EncodeBlock(b64, (const unsigned char *)s + i, (int)k);
        if (bl <= 0) return -EINVAL;
        int w = snprintf(out + o, on - o, "%s=?UTF-8?B?%.*s?=", o ? "\r\n " : "", bl, (const char *)b64);
        if (w < 0 || (size_t)w >= on - o) return -E2BIG;
        o += (size_t)w; i += k;
    }
    return 0;
}


static int dial(const char *host, int port, int connect_ms, int io_ms, char *err, size_t errn) {
    char ps[8];
    (void)snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_ADDRCONFIG }, *res = NULL;
    int gr = getaddrinfo(host, ps, &hints, &res);
    if (gr != 0) { (void)snprintf(err, errn, "dns: %s", gai_strerror(gr)); return -EHOSTUNREACH; }
    int fd = -1, e = ETIMEDOUT;
    for (struct addrinfo *a = res; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) { e = errno; continue; }
        if (connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            int so = 0; socklen_t sl = sizeof so;
            if (errno != EINPROGRESS) e = errno;
            else if (poll(&p, 1, connect_ms) != 1) e = ETIMEDOUT;
            else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so, &sl) != 0) e = errno;
            else if (so != 0) e = so;
            else goto connected;
            close(fd); fd = -1;
            continue;
        }
connected:;
        struct timeval tv = { .tv_sec = io_ms / 1000, .tv_usec = (io_ms % 1000) * 1000 };
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) != 0) { e = errno; close(fd); fd = -1; }
    }
    freeaddrinfo(res);
    if (fd < 0) (void)snprintf(err, errn, "connect: %s", strerror(e));
    return fd < 0 ? -e : fd;
}

static int io_fail(char *err, size_t errn, const char *step) {
    int e = errno;
    (void)snprintf(err, errn, "%s: %s", step, (e == EAGAIN || e == EWOULDBLOCK) ? "timeout" : "connection lost");
    return -((e == EAGAIN || e == EWOULDBLOCK) ? ETIMEDOUT : EIO);
}

/* One (possibly multi-line) reply; *code = its 3-digit code. Every line must carry the same code. */
static int read_reply(sconn *c, int *code, const char *step, char *err, size_t errn) {
    *code = 0;
    for (int lines = 0; lines < REPLY_LINES; ) {
        char *nl = memchr(c->rb, '\n', c->rl);
        if (!nl) {
            if (c->rl == sizeof c->rb) { (void)snprintf(err, errn, "%s: reply too long", step); return -EPROTO; }
            if (mono_ms() > c->deadline) { (void)snprintf(err, errn, "%s: timeout", step); return -ETIMEDOUT; }
            errno = 0;
            int r = SSL_read(c->s, c->rb + c->rl, (int)(sizeof c->rb - c->rl));
            if (r <= 0) return io_fail(err, errn, step);
            c->rl += (size_t)r;
            continue;
        }
        size_t ll = (size_t)(nl - c->rb);
        if (ll && c->rb[ll - 1] == '\r') ll--;
        const char *l = c->rb;
        if (ll < 3 || l[0] < '2' || l[0] > '5' || l[1] < '0' || l[1] > '9' || l[2] < '0' || l[2] > '9' ||
            (ll > 3 && l[3] != ' ' && l[3] != '-')) {
            (void)snprintf(err, errn, "%s: malformed reply", step); return -EPROTO;
        }
        int cd = (l[0] - '0') * 100 + (l[1] - '0') * 10 + (l[2] - '0');
        if (*code && cd != *code) { (void)snprintf(err, errn, "%s: inconsistent reply", step); return -EPROTO; }
        *code = cd;
        int last = ll == 3 || l[3] == ' ';
        size_t used = (size_t)(nl - c->rb) + 1;
        memmove(c->rb, c->rb + used, c->rl - used);
        c->rl -= used;
        lines++;
        if (last) return 0;
    }
    (void)snprintf(err, errn, "%s: too many reply lines", step);
    return -EPROTO;
}

static int send_all(sconn *c, const void *p, size_t n, const char *step, char *err, size_t errn) {
    while (n) {
        int chunk = n > (1u << 30) ? (1 << 30) : (int)n;
        errno = 0;
        int w = SSL_write(c->s, p, chunk);
        if (w <= 0) return io_fail(err, errn, step);
        p = (const char *)p + w; n -= (size_t)w;
    }
    return 0;
}

/* Send `line` (may be NULL: just read), expect code a or b. */
static int step(sconn *c, const char *line, size_t n, int a, int b, const char *name, char *err, size_t errn) {
    int code, rc;
    if (line && (rc = send_all(c, line, n, name, err, errn))) return rc;
    if ((rc = read_reply(c, &code, name, err, errn))) return rc;
    if (code != a && code != b) { (void)snprintf(err, errn, "%s: %d", name, code); return -EPROTO; }
    return 0;
}

static int cmdf(sconn *c, int a, int b, const char *name, char *err, size_t errn, const char *verb, const char *arg) {
    char line[600];
    int n = snprintf(line, sizeof line, "%s:<%s>\r\n", verb, arg);
    if (n < 0 || (size_t)n >= sizeof line) { (void)snprintf(err, errn, "%s: too long", name); return -E2BIG; }
    return step(c, line, (size_t)n, a, b, name, err, errn);
}

/* RFC 5322 message: headers, then body with CRLF line ends and dot-stuffing, then the terminator. */
static int build_msg(buf_t *m, const char *from, const char *to, const char *subject, const char *body) {
    char date[64], mid[33];
    uint8_t rnd[16];
    time_t t = time(NULL);
    struct tm tm;
    if (!gmtime_r(&t, &tm) || strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S +0000", &tm) == 0) return -EINVAL;
    if (RAND_bytes(rnd, sizeof rnd) != 1) return -EIO;
    for (int i = 0; i < 16; i++) (void)snprintf(mid + 2 * i, 3, "%02x", rnd[i]);
    const char *dom = strchr(from, '@');
    char h[2048], sj[1024];
    if (subj_encode(sj, sizeof sj, subject)) return -E2BIG;
    int n = snprintf(h, sizeof h, "Date: %s\r\nMessage-ID: <%s@%s>\r\nFrom: %s\r\nTo: %s\r\nSubject: %s\r\n"
                     "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
                     date, mid, dom ? dom + 1 : "gaia", from, to, sj);
    if (n < 0 || (size_t)n >= sizeof h || buf_append(m, h, (size_t)n)) return -ENOMEM;
    int bol = 1;
    for (const char *p = body; *p; p++) {
        if (*p == '\r') continue;   /* re-added before every LF */
        if (bol && *p == '.' && buf_append_byte(m, '.')) return -ENOMEM;
        if (*p == '\n' ? buf_append(m, "\r\n", 2) : buf_append_byte(m, (uint8_t)*p)) return -ENOMEM;
        bol = *p == '\n';
    }
    return buf_append_str(m, bol ? ".\r\n" : "\r\n.\r\n") ? -ENOMEM : 0;
}

int smtp_send(const smtp_cfg *cf, const char *from, const char *to, const char *subject, const char *body,
              char *err, size_t errn) {
    if (!err || errn == 0) return -EINVAL;
    err[0] = 0;
    if (!cf || !cf->host || !cf->user || !cf->pass || !body || !env_addr_ok(from) || !env_addr_ok(to) ||
        !subject || !subj_ok(subject) || !hdr_ok(cf->host, 253) || !hdr_ok(cf->user, 255) || strlen(cf->pass) > 255 ||
        cf->port < 1 || cf->port > 65535 || cf->connect_ms < 1 || cf->io_ms < 1) {
        (void)snprintf(err, errn, "invalid message or settings");
        return -EINVAL;
    }
    buf_t msg = { 0 };
    int rc = build_msg(&msg, from, to, subject, body);
    if (rc) { buf_free(&msg); (void)snprintf(err, errn, "message build failed"); return rc; }

    sconn *c = calloc(1, sizeof *c);
    SSL_CTX *ctx = NULL;
    if (!c) { buf_free(&msg); (void)snprintf(err, errn, "out of memory"); return -ENOMEM; }
    c->deadline = mono_ms() + cf->connect_ms + 10LL * cf->io_ms;
    c->fd = dial(cf->host, cf->port, cf->connect_ms, cf->io_ms, err, errn);
    if (c->fd < 0) { rc = c->fd; goto out; }
    rc = -EPROTO;
    if (!(ctx = SSL_CTX_new(TLS_client_method())) || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_default_verify_paths(ctx) != 1) { (void)snprintf(err, errn, "tls: init failed"); goto out; }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (!(c->s = SSL_new(ctx)) || SSL_set_fd(c->s, c->fd) != 1 || SSL_set_tlsext_host_name(c->s, cf->host) != 1 ||
        SSL_set1_host(c->s, cf->host) != 1) { (void)snprintf(err, errn, "tls: init failed"); goto out; }
    errno = 0;
    if (SSL_connect(c->s) != 1) {
        long v = SSL_get_verify_result(c->s);
        if (v != X509_V_OK) (void)snprintf(err, errn, "tls: certificate verify failed (%s)", X509_verify_cert_error_string(v));
        else if (errno == EAGAIN || errno == EWOULDBLOCK) { (void)snprintf(err, errn, "tls: timeout"); rc = -ETIMEDOUT; }
        else (void)snprintf(err, errn, "tls: handshake failed");
        goto out;
    }

    /* AUTH PLAIN: base64(user \0 user \0 pass); every copy of the password is wiped below. */
    size_t ul = strlen(cf->user), pl = strlen(cf->pass), al = 2 * ul + pl + 2;
    unsigned char plain[800], b64[1100];
    char line[1200];
    memcpy(plain, cf->user, ul); plain[ul] = 0;
    memcpy(plain + ul + 1, cf->user, ul); plain[2 * ul + 1] = 0;
    memcpy(plain + 2 * ul + 2, cf->pass, pl);
    int bl = EVP_EncodeBlock(b64, plain, (int)al);
    int ln = bl > 0 ? snprintf(line, sizeof line, "AUTH PLAIN %s\r\n", (char *)b64) : -1;
    if ((rc = step(c, NULL, 0, 220, 220, "greeting", err, errn)) == 0 &&
        (rc = step(c, "EHLO gaia\r\n", 11, 250, 250, "EHLO", err, errn)) == 0) {
        if (ln < 0 || (size_t)ln >= sizeof line) { rc = -E2BIG; (void)snprintf(err, errn, "AUTH: too long"); }
        else rc = step(c, line, (size_t)ln, 235, 235, "AUTH", err, errn);
    }
    explicit_bzero(plain, sizeof plain); explicit_bzero(b64, sizeof b64); explicit_bzero(line, sizeof line);
    if (rc == 0) rc = cmdf(c, 250, 250, "MAIL FROM", err, errn, "MAIL FROM", from);
    if (rc == 0) rc = cmdf(c, 250, 251, "RCPT TO", err, errn, "RCPT TO", to);
    if (rc == 0) rc = step(c, "DATA\r\n", 6, 354, 354, "DATA", err, errn);
    if (rc == 0) rc = step(c, (const char *)msg.p, msg.len, 250, 250, "end of data", err, errn);
    if (rc == 0) { char qe[64]; (void)step(c, "QUIT\r\n", 6, 221, 221, "QUIT", qe, sizeof qe); }   /* already accepted */
out:
    if (c->s) { if (rc == 0) (void)SSL_shutdown(c->s); SSL_free(c->s); }
    SSL_CTX_free(ctx);
    if (c->fd >= 0) close(c->fd);
    secure_zero(c, sizeof *c);
    free(c);
    buf_free(&msg);
    ERR_clear_error();
    return rc;
}
