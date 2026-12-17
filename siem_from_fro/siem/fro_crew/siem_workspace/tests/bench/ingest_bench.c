/* ingest_bench.c — TLS keep-alive load generator for POST /hook/<token>.
 *   ingest_bench [-t threads] [-c conns_per_thread] [-d seconds] [-p json512|json8k|text]
 *                [-H host] [-P port] [-C cafile] [-n servername] <token>
 * Each thread multiplexes its connections with poll() + non-blocking OpenSSL; one request in
 * flight per connection. Server cert is always verified against cafile with a name check. */
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HB_SUB 64
#define HB_N   (128 + 40 * HB_SUB)
typedef struct { uint64_t b[HB_N]; uint64_t n, max; } hist;
static inline size_t hb_idx(uint64_t v) {
    if (v < 128) return (size_t)v;
    int e = 63 - __builtin_clzll(v);
    size_t i = 128 + (size_t)(e - 7) * HB_SUB + ((v >> (e - 6)) & (HB_SUB - 1));
    return i < HB_N ? i : HB_N - 1;
}
static uint64_t hb_val(size_t i) {   /* lower bound of bucket */
    if (i < 128) return i;
    size_t e = (i - 128) / HB_SUB + 7, s = (i - 128) % HB_SUB;
    return ((uint64_t)1 << e) | (s << (e - 6));
}
static inline void hb_add(hist *h, uint64_t v) { h->b[hb_idx(v)]++; h->n++; if (v > h->max) h->max = v; }
static uint64_t hb_pct(const hist *h, double p) {
    uint64_t want = (uint64_t)((double)h->n * p / 100.0 + 0.5), acc = 0;
    if (want == 0) want = 1;
    for (size_t i = 0; i < HB_N; i++) { acc += h->b[i]; if (acc >= want) return hb_val(i); }
    return h->max;
}

static inline uint64_t now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000; }

typedef struct { int threads, conns, secs, port; const char *host, *cafile, *sni, *token, *payload; } cfg_t;
static cfg_t cfg = { 1, 1, 15, 9443, "127.0.0.1", "deploy/certs/gaia.crt", "gaia", NULL, "json512" };
static SSL_CTX *g_ctx;
static volatile int g_stop;

enum { S_CLOSED, S_HS, S_SEND, S_RECV };
typedef struct {
    int fd, st; SSL *ssl;
    size_t sent; uint64_t t0;
    char rx[4096]; size_t rxn;
    long need;        /* total response bytes expected once headers parsed, -1 unknown */
    int status, closing;
} conn_t;

typedef struct {
    hist h; uint64_t ok, err_transport, reconnects; uint64_t status[600];
    uint8_t *req; size_t reqn;
} tstat;

static char *make_payload(const char *kind, size_t *n, const char **ctype) {
    static const char text_line[] = "Nov 26 11:52:01 gaia sshd[4242]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2\n";
    char *b = malloc(16384); if (!b) return NULL;
    *ctype = "application/json";
    if (!strcmp(kind, "text")) {
        *ctype = "text/plain"; size_t o = 0;
        while (o + sizeof text_line < 600) { memcpy(b + o, text_line, sizeof text_line - 1); o += sizeof text_line - 1; }
        *n = o; return b;
    }
    size_t target = !strcmp(kind, "json8k") ? 8192 : 512, o = 0;
    o += (size_t)snprintf(b, 1024, "{\"timestamp\":\"2026-11-26T11:52:01.123Z\",\"host\":\"web-01.gaia\",\"service\":\"auth\","
        "\"level\":\"warn\",\"event\":\"login_failed\",\"user\":{\"name\":\"admin\",\"id\":1042,\"groups\":[\"ops\",\"wheel\"]},"
        "\"src\":{\"ip\":\"203.0.113.7\",\"port\":51234,\"geo\":{\"cc\":\"NL\",\"lat\":52.37,\"lon\":4.89}},\"attempts\":3,\"mfa\":false,\"msg\":\"");
    while (o + 4 < target) { b[o] = (char)('a' + (o * 7) % 26); o++; }
    o += (size_t)snprintf(b + o, 8, "\"}");
    *n = o; return b;
}

static int tcp_open(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)cfg.port) };
    if (inet_pton(AF_INET, cfg.host, &a.sin_addr) != 1) { close(fd); return -1; }
    int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0 && errno != EINPROGRESS) { close(fd); return -1; }
    return fd;
}
static void c_close(conn_t *c) {
    if (c->ssl) { SSL_free(c->ssl); c->ssl = NULL; }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
    c->st = S_CLOSED;
}
static int c_open(conn_t *c) {
    c->fd = tcp_open(); if (c->fd < 0) return -1;
    c->ssl = SSL_new(g_ctx);
    if (!c->ssl) { c_close(c); return -1; }
    SSL_set_fd(c->ssl, c->fd);
    SSL_set_tlsext_host_name(c->ssl, cfg.sni);
    if (!SSL_set1_host(c->ssl, cfg.sni)) { c_close(c); return -1; }
    SSL_set_verify(c->ssl, SSL_VERIFY_PEER, NULL);
    SSL_set_connect_state(c->ssl);
    c->st = S_HS; return 0;
}
static void c_fail(conn_t *c, tstat *s) { s->err_transport++; s->status[0]++; c_close(c); }

static void c_start_req(conn_t *c, tstat *s) { (void)s; c->sent = 0; c->rxn = 0; c->need = -1; c->closing = 0; c->status = 0; c->t0 = now_us(); c->st = S_SEND; }

/* parse headers if complete; returns 1 when full response is in */
static int resp_done(conn_t *c) {
    if (c->need < 0) {
        c->rx[c->rxn < sizeof c->rx ? c->rxn : sizeof c->rx - 1] = 0;
        char *e = memmem(c->rx, c->rxn, "\r\n\r\n", 4);
        if (!e) return 0;
        if (c->rxn < 12 || memcmp(c->rx, "HTTP/1.", 7)) { c->status = -1; return 1; }
        c->status = atoi(c->rx + 9);
        long cl = 0; size_t hl = (size_t)(e - c->rx) + 4;
        for (char *p = c->rx; p < e;) {
            char *nl = memchr(p, '\n', (size_t)(e - p) + 1); if (!nl) nl = e;
            if (!strncasecmp(p, "content-length:", 15)) cl = atol(p + 15);
            else if (!strncasecmp(p, "connection:", 11) && memmem(p + 11, (size_t)(nl - p) - 11, "close", 5)) c->closing = 1;
            p = nl + 1;
        }
        c->need = (long)hl + cl;
    }
    return (long)c->rxn >= c->need;
}

static void *worker(void *arg) {
    tstat *s = arg;
    conn_t *cs = calloc((size_t)cfg.conns, sizeof *cs);
    struct pollfd *pf = calloc((size_t)cfg.conns, sizeof *pf);
    for (int i = 0; i < cfg.conns; i++) { cs[i].fd = -1; if (c_open(&cs[i])) s->err_transport++; }
    char scratch[8192];
    uint64_t drain_t0 = 0;
    for (;;) {
        if (g_stop) {   /* drain: finish requests already started, start none */
            if (!drain_t0) drain_t0 = now_us();
            int busy = 0; for (int i = 0; i < cfg.conns; i++) if (cs[i].st == S_SEND || cs[i].st == S_RECV) busy = 1;
            if (!busy || now_us() - drain_t0 > 5000000) break;
        }
        for (int i = 0; i < cfg.conns; i++) {   /* ensure open; (re)connect closed ones */
            if (cs[i].st == S_CLOSED && !g_stop) { if (c_open(&cs[i]) == 0) s->reconnects++; else { usleep(1000); } }
        }
        int np = 0; int idx[1024];
        for (int i = 0; i < cfg.conns && np < 1024; i++) {
            if (cs[i].st == S_CLOSED) continue;
            pf[np].fd = cs[i].fd; pf[np].revents = 0;
            pf[np].events = (cs[i].st == S_RECV) ? POLLIN : POLLIN | POLLOUT;
            idx[np++] = i;
        }
        if (!np) { usleep(1000); continue; }
        int r = poll(pf, (nfds_t)np, 100);
        if (r < 0) { if (errno == EINTR) continue; break; }
        for (int k = 0; k < np; k++) {
            conn_t *c = &cs[idx[k]];
            if (!pf[k].revents) continue;
            for (int guard = 0; guard < 8; guard++) {
                if (c->st == S_HS) {
                    int rc = SSL_do_handshake(c->ssl);
                    if (rc == 1) { if (g_stop) { c_close(c); break; } c_start_req(c, s); continue; }
                    int e = SSL_get_error(c->ssl, rc);
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) break;
                    if (!g_stop) { fprintf(stderr, "handshake failed: %s\n", ERR_error_string(ERR_get_error(), scratch)); }
                    c_fail(c, s); break;
                } else if (c->st == S_SEND) {
                    int rc = SSL_write(c->ssl, s->req + c->sent, (int)(s->reqn - c->sent));
                    if (rc > 0) { c->sent += (size_t)rc; if (c->sent == s->reqn) { c->st = S_RECV; continue; } continue; }
                    int e = SSL_get_error(c->ssl, rc);
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) break;
                    c_fail(c, s); break;
                } else if (c->st == S_RECV) {
                    int rc = SSL_read(c->ssl, c->rx + c->rxn, (int)(sizeof c->rx - c->rxn));
                    if (rc > 0) {
                        c->rxn += (size_t)rc;
                        if (resp_done(c)) {
                            uint64_t el = now_us() - c->t0;
                            hb_add(&s->h, el);
                            int st = c->status > 0 && c->status < 600 ? c->status : 0;
                            s->status[st]++; if (st == 202 || st == 200) s->ok++;
                            if (c->status <= 0 || c->closing) { c_close(c); break; }
                            if (!g_stop) { c_start_req(c, s); continue; }
                            c_close(c); break;
                        }
                        if (c->rxn == sizeof c->rx) { c_fail(c, s); break; }
                        continue;
                    }
                    int e = SSL_get_error(c->ssl, rc);
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) break;
                    c_fail(c, s); break;
                } else break;
            }
        }
    }
    for (int i = 0; i < cfg.conns; i++) c_close(&cs[i]);
    free(cs); free(pf);
    return NULL;
}

static void usage(void) { fprintf(stderr, "usage: ingest_bench [-t threads] [-c conns/thread] [-d secs] [-p json512|json8k|text] [-H host] [-P port] [-C cafile] [-n sni] <token>\n"); exit(2); }

int main(int argc, char **argv) {
    int o;
    while ((o = getopt(argc, argv, "t:c:d:p:H:P:C:n:")) != -1) {
        switch (o) {
        case 't': cfg.threads = atoi(optarg); break; case 'c': cfg.conns = atoi(optarg); break;
        case 'd': cfg.secs = atoi(optarg); break; case 'p': cfg.payload = optarg; break;
        case 'H': cfg.host = optarg; break; case 'P': cfg.port = atoi(optarg); break;
        case 'C': cfg.cafile = optarg; break; case 'n': cfg.sni = optarg; break;
        default: usage();
        }
    }
    if (optind + 1 != argc) usage();
    cfg.token = argv[optind];
    if (cfg.threads < 1 || cfg.threads > 256 || cfg.conns < 1 || cfg.conns > 1024 || cfg.secs < 1) usage();
    if (strlen(cfg.token) > 128 || strspn(cfg.token, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != strlen(cfg.token)) { fprintf(stderr, "bad token\n"); return 2; }

    g_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_ctx || !SSL_CTX_set_min_proto_version(g_ctx, TLS1_2_VERSION)) { fprintf(stderr, "ssl ctx\n"); return 1; }
    if (SSL_CTX_load_verify_locations(g_ctx, cfg.cafile, NULL) != 1) { fprintf(stderr, "cannot load %s\n", cfg.cafile); return 1; }
    SSL_CTX_set_verify(g_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(g_ctx, SSL_SESS_CACHE_OFF);

    size_t pn; const char *ct; char *pl = make_payload(cfg.payload, &pn, &ct);
    if (!pl) return 1;
    char hdr[512];
    int hn = snprintf(hdr, sizeof hdr, "POST /hook/%s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: %s\r\nContent-Length: %zu\r\nUser-Agent: ingest_bench\r\n\r\n",
                      cfg.token, cfg.sni, cfg.port, ct, pn);
    size_t reqn = (size_t)hn + pn;
    uint8_t *req = malloc(reqn); memcpy(req, hdr, (size_t)hn); memcpy(req + hn, pl, pn); free(pl);

    tstat *st = calloc((size_t)cfg.threads, sizeof *st);
    pthread_t *th = calloc((size_t)cfg.threads, sizeof *th);
    for (int i = 0; i < cfg.threads; i++) { st[i].req = req; st[i].reqn = reqn; }
    uint64_t t0 = now_us();
    for (int i = 0; i < cfg.threads; i++) if (pthread_create(&th[i], NULL, worker, &st[i])) { fprintf(stderr, "pthread_create\n"); return 1; }
    struct timespec ts = { cfg.secs, 0 }; nanosleep(&ts, NULL);
    uint64_t t_stop = now_us(); g_stop = 1;
    for (int i = 0; i < cfg.threads; i++) pthread_join(th[i], NULL);
    double el = (double)(t_stop - t0) / 1e6;

    static hist H; static uint64_t status[600]; uint64_t trans = 0, recon = 0;
    for (int i = 0; i < cfg.threads; i++) {
        for (size_t k = 0; k < HB_N; k++) H.b[k] += st[i].h.b[k];
        H.n += st[i].h.n; if (st[i].h.max > H.max) H.max = st[i].h.max;
        for (int k = 0; k < 600; k++) status[k] += st[i].status[k];
        trans += st[i].err_transport; recon += st[i].reconnects;
    }
    printf("conns=%d (threads=%d x %d) payload=%s (%zu B body) duration=%.1fs\n", cfg.threads * cfg.conns, cfg.threads, cfg.conns, cfg.payload, pn, el);
    printf("requests=%llu  req/s=%.0f\n", (unsigned long long)H.n, (double)H.n / el);
    printf("latency_us p50=%llu p90=%llu p99=%llu max=%llu\n", (unsigned long long)hb_pct(&H, 50), (unsigned long long)hb_pct(&H, 90),
           (unsigned long long)hb_pct(&H, 99), (unsigned long long)H.max);
    printf("status:");
    for (int k = 1; k < 600; k++) if (status[k]) printf(" %d=%llu", k, (unsigned long long)status[k]);
    printf(" transport_err=%llu reconnects=%llu\n", (unsigned long long)trans, (unsigned long long)recon);
    free(req); free(st); free(th); SSL_CTX_free(g_ctx);
    return 0;
}
