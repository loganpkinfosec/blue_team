/* tests/ws_client.c - independent RFC 6455 client for the /hook/ WebSocket ingest (M7-N, PLAN.md D41-D44).
 * Written from RFC 6455, not from server/src/ws.c, so it cross-checks the server. Needs a live server: not a unit test.
 * usage: ws_client [--host gaia] [--port 8080] [--cafile deploy/certs/gaia.crt] [-n N] [--max-body B] [--abuse|--bench] [token]
 * token: last argument or $SIEM_HOOK_TOKEN; never printed beyond 6 chars. Exit 0 = all pass, 1 = a check failed, 2 = usage/setup. */
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#define GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

static const char *g_host = "gaia", *g_port = "8080", *g_ca = "deploy/certs/gaia.crt", *g_connect;   /* g_connect: TCP target if not g_host */
static size_t g_maxbody = 1048576;   /* = max_body in deploy/siemd.conf */
static SSL_CTX *g_ctx;
static int g_fail;
static _Thread_local uint8_t g_rx[1 << 16];        /* replies are small JSON; anything bigger is a server bug */
static _Thread_local size_t g_rxn;

typedef struct { SSL *ssl; int fd; uint8_t buf[16384]; size_t off, len; } conn;

static void result(const char *name, const char *why) {
    if (why) { g_fail = 1; printf("FAIL  %s: %s\n", name, why); } else printf("PASS  %s\n", name);
}

static int wr(conn *c, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n) {
        size_t w;
        if (SSL_write_ex(c->ssl, b, n, &w) != 1) return -1;
        b += w; n -= w;
    }
    return 0;
}

static int rd(conn *c, void *dst, size_t n) {
    uint8_t *d = dst;
    while (n) {
        if (c->off == c->len) {
            size_t r;
            if (SSL_read_ex(c->ssl, c->buf, sizeof c->buf, &r) != 1) return -1;
            c->off = 0; c->len = r;
        }
        size_t k = c->len - c->off < n ? c->len - c->off : n;
        memcpy(d, c->buf + c->off, k);
        c->off += k; d += k; n -= k;
    }
    return 0;
}

static void ws_free(conn *c) {
    if (c->ssl) SSL_free(c->ssl);
    if (c->fd >= 0) close(c->fd);
    c->ssl = NULL; c->fd = -1;
}

/* RFC 6455 4.2.2: base64(SHA-1(key + GUID)) into out[29] */
static int accept_key(const char *key, char out[29]) {
    unsigned char md[20];
    char cat[64];
    int n = snprintf(cat, sizeof cat, "%s%s", key, GUID);
    if (n < 0 || (size_t)n >= sizeof cat || EVP_Digest(cat, (size_t)n, md, NULL, EVP_sha1(), NULL) != 1) return -1;
    EVP_EncodeBlock((unsigned char *)out, md, sizeof md);
    return 0;
}

/* TCP + verified TLS to g_connect|g_host:g_port. 0 or -1. */
static int tls_open(conn *c) {
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *ai, *a;
    memset(c, 0, sizeof *c);
    c->fd = -1;
    if (getaddrinfo(g_connect ? g_connect : g_host, g_port, &hints, &ai) != 0) return -1;
    for (a = ai; a; a = a->ai_next) {
        if ((c->fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol)) < 0) continue;
        if (connect(c->fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(c->fd); c->fd = -1;
    }
    freeaddrinfo(ai);
    if (c->fd < 0) return -1;
    struct timeval tv = { 10, 0 };
    int one = 1;
    if (setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) || setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv)
        || setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one)) return -1;
    if (!(c->ssl = SSL_new(g_ctx)) || SSL_set_fd(c->ssl, c->fd) != 1 || SSL_set_tlsext_host_name(c->ssl, g_host) != 1
        || SSL_set1_host(c->ssl, g_host) != 1 || SSL_connect(c->ssl) != 1) { ERR_print_errors_fp(stderr); return -1; }
    return 0;
}

/* TLS connect + opening handshake. Returns the HTTP status (101 only with a verified Sec-WebSocket-Accept), -1 on error. */
static int ws_open(conn *c, const char *tok) {
    if (tls_open(c)) return -1;
    uint8_t raw[16];
    char key[25], req[512];
    if (RAND_bytes(raw, sizeof raw) != 1) return -1;
    EVP_EncodeBlock((unsigned char *)key, raw, sizeof raw);   /* 24 chars + NUL */
    int n = snprintf(req, sizeof req, "GET /hook/%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", tok, g_host, key);
    if (n < 0 || (size_t)n >= sizeof req || wr(c, req, (size_t)n)) return -1;

    char *end;
    while (!(end = memmem(c->buf, c->len, "\r\n\r\n", 4))) {
        size_t r;
        if (c->len >= sizeof c->buf - 1 || SSL_read_ex(c->ssl, c->buf + c->len, sizeof c->buf - 1 - c->len, &r) != 1) return -1;
        c->len += r;
    }
    c->off = (size_t)((uint8_t *)end - c->buf) + 4;   /* frame bytes after the head stay buffered */
    *end = '\0';
    const char *head = (const char *)c->buf;
    int st;
    if (sscanf(head, "HTTP/1.1 %3d", &st) != 1) return -1;
    if (st != 101) return st;

    char want[29];
    if (accept_key(key, want)) return -1;
    static const char acc[] = "\r\nsec-websocket-accept:";
    const char *h = strcasestr(head, acc);
    if (!h) { fprintf(stderr, "101 without Sec-WebSocket-Accept\n"); return -1; }
    for (h += sizeof acc - 1; *h == ' ' || *h == '\t'; h++) ;
    if (strncmp(h, want, 28) != 0 || (h[28] && h[28] != '\r' && h[28] != ' ')) { fprintf(stderr, "wrong Sec-WebSocket-Accept\n"); return -1; }
    if (!strcasestr(head, "\r\nupgrade: websocket")) { fprintf(stderr, "101 without Upgrade: websocket\n"); return -1; }
    if (strcasestr(head, "\r\nsec-websocket-extensions:") || strcasestr(head, "\r\nsec-websocket-protocol:")) {
        fprintf(stderr, "server negotiated an extension/subprotocol nobody asked for\n"); return -1;   /* RFC 6455 4.1 */
    }
    return 101;
}

/* b0 = FIN|RSV|opcode exactly as sent; claim = the length put in the header (differs from n only in abuse cases). */
static int send_frame(conn *c, uint8_t b0, int mask, const void *payload, size_t n, uint64_t claim) {
    const uint8_t *p = payload;
    uint8_t h[14], mk[4] = { 0 }, tmp[4096];
    size_t hl = 2;
    h[0] = b0;
    if (claim < 126) h[1] = (uint8_t)claim;
    else if (claim <= 0xffff) { h[1] = 126; h[2] = (uint8_t)(claim >> 8); h[3] = (uint8_t)claim; hl = 4; }
    else { h[1] = 127; for (int i = 0; i < 8; i++) h[2 + i] = (uint8_t)(claim >> (56 - 8 * i)); hl = 10; }
    if (mask) {
        h[1] |= 0x80;
        if (RAND_bytes(mk, 4) != 1) return -1;
        memcpy(h + hl, mk, 4); hl += 4;
    }
    if (wr(c, h, hl)) return -1;
    for (size_t o = 0; o < n; ) {
        size_t k = n - o < sizeof tmp ? n - o : sizeof tmp;
        for (size_t i = 0; i < k; i++) tmp[i] = p[o + i] ^ mk[(o + i) & 3];
        if (wr(c, tmp, k)) return -1;
        o += k;
    }
    return 0;
}

/* One server frame into g_rx. Returns the opcode, or -1 with *why set. */
static int recv_frame(conn *c, const char **why) {
    uint8_t h[8];
    if (rd(c, h, 2)) { *why = "connection ended / timed out"; return -1; }
    if (h[0] & 0x70) { *why = "server frame has RSV bits"; return -1; }
    if (h[1] & 0x80) { *why = "server frame is masked"; return -1; }        /* RFC 6455 5.1 */
    if (!(h[0] & 0x80)) { *why = "server fragmented a frame (D43: one frame per reply)"; return -1; }
    uint64_t len = h[1] & 0x7f;
    if (len >= 126) {
        size_t k = len == 126 ? 2 : 8;
        if (rd(c, h, k)) { *why = "truncated length"; return -1; }
        len = 0;
        for (size_t i = 0; i < k; i++) len = len << 8 | h[i];
    }
    if (len > sizeof g_rx) { *why = "server frame too large"; return -1; }
    if (rd(c, g_rx, (size_t)len)) { *why = "truncated payload"; return -1; }
    g_rxn = (size_t)len;
    return h[0] & 0x0f;
}

/* g_rx is the 202 body {"status":"accepted","id":"<24 hex>"}: 0 with id copied out, else -1 (g_rx NUL-terminated either way). */
static int accepted_id(char id[25]) {
    if (g_rxn >= sizeof g_rx) return -1;
    g_rx[g_rxn] = 0;
    const char *s = strstr((char *)g_rx, "\"status\":\"accepted\""), *i = strstr((char *)g_rx, "\"id\":\"");
    if (!s || !i || strlen(i + 6) < 25 || i[30] != '"') return -1;
    memcpy(id, i + 6, 24); id[24] = 0;
    return 0;
}

/* One HTTP/1.1 response (Content-Length bodies only): status, body in g_rx, *cl = server ends the connection. -1 = none. */
static int http_resp(conn *c, int *cl) {
    char h[4096];
    size_t n = 0;
    while (n < 4 || memcmp(h + n - 4, "\r\n\r\n", 4)) { if (n == sizeof h - 1 || rd(c, h + n, 1)) return -1; n++; }
    h[n] = 0;
    const char *p = strcasestr(h, "\r\ncontent-length:");
    long len = p ? atol(p + 17) : 0;
    int st;
    if (sscanf(h, "HTTP/1.1 %3d", &st) != 1 || len < 0 || len >= (long)sizeof g_rx || rd(c, g_rx, (size_t)len)) return -1;
    g_rxn = (size_t)len;
    *cl = strcasestr(h, "\r\nconnection: close") != NULL;
    return st;
}

/* Reply to one data message: a text frame {"status":"accepted","id":"<24 hex>"}; id copied out. */
static const char *expect_reply(conn *c, char id[25]) {
    const char *why = NULL;
    int op = recv_frame(c, &why);
    if (op < 0) return why;
    if (op != 1) return "reply is not a text frame";
    if (accepted_id(id)) { fprintf(stderr, "  reply: %.200s\n", (char *)g_rx); return "reply is not the 202 body"; }
    return NULL;
}

/* Read until a close frame; check its status code; echo a close as RFC 6455 5.5.1 asks. */
static const char *expect_close(conn *c, int code) {
    static char msg[96];
    const char *why = NULL;
    for (int k = 0; k < 4; k++) {
        int op = recv_frame(c, &why);
        if (op < 0) return why;
        if (op != 8) continue;
        int got = g_rxn >= 2 ? g_rx[0] << 8 | g_rx[1] : -1;
        uint8_t echo[2] = { g_rx[0], g_rx[1] };
        (void)send_frame(c, 0x88, 1, echo, g_rxn >= 2 ? 2 : 0, g_rxn >= 2 ? 2 : 0);   /* best effort: peer may be gone */
        if (got == code) return NULL;
        snprintf(msg, sizeof msg, "close code %d, want %d", got, code);
        return msg;
    }
    return "no close frame";
}

static const char *expect_pong(conn *c, const char *payload) {
    const char *why = NULL;
    int op = recv_frame(c, &why);
    if (op < 0) return why;
    if (op != 0xA) return "expected a pong";
    if (g_rxn != strlen(payload) || memcmp(g_rx, payload, g_rxn)) return "pong payload differs from ping";
    return NULL;
}

/* Default mode: N pipelined messages, N in-order replies (ObjectIds from one connection increase), clean close. */
static void run_basic(const char *tok, int n) {
    conn c;
    char name[64], id[25], prev[25] = "", msg[96];
    const char *why = NULL;
    snprintf(name, sizeof name, "%d messages -> %d in-order replies", n, n);
    if (ws_open(&c, tok) != 101) { ws_free(&c); result("handshake 101", "failed"); return; }
    result("handshake 101 + Sec-WebSocket-Accept", NULL);
    for (int i = 0; i < n && !why; i++) {
        int l = snprintf(msg, sizeof msg, "{\"ws_client\":%d,\"msg\":\"hello\"}", i);
        if (send_frame(&c, 0x81, 1, msg, (size_t)l, (uint64_t)l)) why = "send failed";
    }
    for (int i = 0; i < n && !why; i++) {
        if ((why = expect_reply(&c, id))) break;
        if (strcmp(id, prev) <= 0) why = "reply ids out of order";
        memcpy(prev, id, sizeof prev);
    }
    result(name, why);
    if (!why) {
        uint8_t cl[2] = { 1000 >> 8, 1000 & 0xff };
        why = send_frame(&c, 0x88, 1, cl, 2, 2) ? "send failed" : expect_close(&c, 1000);
        result("close 1000 echoed", why);
    }
    ws_free(&c);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + t.tv_nsec / 1e9;
}

static int cmpd(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* --bench: one connection, request/reply in lock-step so each latency is a real round trip. */
static void run_bench(const char *tok, int n) {
    conn c;
    char id[25], msg[96];
    double *lat = calloc((size_t)n, sizeof *lat);
    const char *why = NULL;
    if (!lat) { result("bench", "out of memory"); return; }
    if (ws_open(&c, tok) != 101) { ws_free(&c); free(lat); result("bench handshake", "failed"); return; }
    double t0 = now();
    for (int i = 0; i < n && !why; i++) {
        int l = snprintf(msg, sizeof msg, "{\"ws_bench\":%d}", i);
        double s = now();
        if (send_frame(&c, 0x81, 1, msg, (size_t)l, (uint64_t)l)) why = "send failed";
        else why = expect_reply(&c, id);
        lat[i] = now() - s;
    }
    double total = now() - t0;
    ws_free(&c);
    if (!why) {
        qsort(lat, (size_t)n, sizeof *lat, cmpd);
        printf("bench: %d msgs in %.3f s = %.0f msgs/s, p50 %.2f ms, p99 %.2f ms\n", n, total, n / total,
               lat[n / 2] * 1e3, lat[(n * 99 + 99) / 100 - 1] * 1e3);
    }
    result("bench", why);
    free(lat);
}

/* --abuse: one fresh connection per raw-frame case, asserting the D42 close codes. */
static void run_abuse(const char *tok) {
    uint8_t *big = calloc(g_maxbody + 1, 1);
    if (!big) { result("abuse", "out of memory"); return; }
    memset(big, 'a', g_maxbody + 1);
    const struct { const char *name; uint8_t b0; int mask; const void *p; size_t n; uint64_t claim; int code; } t[] = {
        { "unmasked frame -> 1002",       0x81, 0, "{}", 2, 2, 1002 },
        { "RSV1 bit -> 1002",             0xC1, 1, "{}", 2, 2, 1002 },
        { "unknown opcode 0x3 -> 1002",   0x83, 1, "{}", 2, 2, 1002 },
        { "64-bit length top bit -> 1002", 0x82, 1, "", 0, 1ull << 63, 1002 },
        { "ping > 125 B -> 1002",         0x89, 1, big, 126, 126, 1002 },
        { "fragmented ping -> 1002",      0x09, 1, "x", 1, 1, 1002 },
        { "bad UTF-8 text -> 1007",       0x81, 1, "\xc3\x28", 2, 2, 1007 },
        { "oversize (max_body+1) -> 1009", 0x82, 1, big, g_maxbody + 1, g_maxbody + 1, 1009 },
    };
    conn c;
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        if (ws_open(&c, tok) != 101) { result(t[i].name, "handshake failed"); ws_free(&c); continue; }
        (void)send_frame(&c, t[i].b0, t[i].mask, t[i].p, t[i].n, t[i].claim);   /* server may close mid-send: read anyway */
        result(t[i].name, expect_close(&c, t[i].code));
        ws_free(&c);
    }
    free(big);

    char id[25];
    const char *why;
    if (ws_open(&c, tok) != 101) why = "handshake failed";
    else if (send_frame(&c, 0x89, 1, "ping-123", 8, 8)) why = "send failed";
    else why = expect_pong(&c, "ping-123");
    result("ping -> pong, same payload", why);
    ws_free(&c);

    /* RFC 6455 5.4: control frames may be injected between fragments */
    if (ws_open(&c, tok) != 101) why = "handshake failed";
    else if (send_frame(&c, 0x01, 1, "{\"frag\":", 8, 8) || send_frame(&c, 0x89, 1, "mid", 3, 3)
             || send_frame(&c, 0x80, 1, "1}", 2, 2)) why = "send failed";
    else if (!(why = expect_pong(&c, "mid"))) why = expect_reply(&c, id);
    result("fragmented message (ping between fragments) reassembled", why);
    ws_free(&c);

    /* well-formed but unknown token (43 chars like a real one) */
    int st = ws_open(&c, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    char m[48];
    snprintf(m, sizeof m, "HTTP %d, want 404", st);
    result("unknown token -> HTTP 404", st == 404 ? NULL : m);
    ws_free(&c);
}

/* --pipe: capacity run. C connections, each a thread keeping W messages in flight; replies are FIFO per connection.
 * Every message carries a unique seq (payload {"ws_bench":"<10-digit seq>xxx..."}); --log FILE writes one line per message:
 * "A seq id" acked, "E seq status" explicit error reply, "N seq" no reply (connection ended). --post: HTTP/1.1 pipelined POST. */
typedef struct { conn c; float *lat; size_t nlat, cap; unsigned long acked, err; const char *why; } bconn;
static atomic_int g_phase;                       /* 0 warm-up, 1 measure, 2 stop */
static atomic_ulong g_sent, g_acks, g_errs;      /* g_sent: whole run (cap, seq source); g_acks: measure phase; g_errs: whole run */
static int g_win = 1, g_size = 256, g_secs = 15, g_warm = 300, g_conns = 1, g_post;
static unsigned long g_cap;                      /* max messages per run incl. warm-up; 0 = none */
static uint8_t *g_frame, g_mk[4];                /* one prebuilt message (WS: masked frame; POST: request); seq patched per send */
static size_t g_framen, g_seqoff;
static FILE *g_log;
static struct { const char *name; int pid; unsigned long t0, t1; } g_watch[32];   /* repeated names (e.g. nginx workers) are summed */
static int g_nwatch;
#define POST_PER_CONN 1000                       /* = collector MAX_REQS_PER_CONN and nginx keepalive_requests: reconnect before it */

static int build_frame(const char *tok) {
    size_t n = (size_t)g_size, hl = n < 126 ? 6 : 8;
    char h[512];
    if (g_post) {
        int k = snprintf(h, sizeof h, "POST /hook/%s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n", tok, g_host, n);
        if (k < 0 || (size_t)k >= sizeof h) return -1;
        hl = (size_t)k;
    }
    if (n < 32 || !(g_frame = malloc(hl + n)) || RAND_bytes(g_mk, 4) != 1) return -1;
    uint8_t *p = g_frame + hl;
    memset(p, 'x', n);
    memcpy(p, "{\"ws_bench\":\"", 13); p[n - 2] = '"'; p[n - 1] = '}';   /* valid JSON of exactly g_size bytes */
    g_seqoff = hl + 13;
    g_framen = hl + n;
    if (g_post) { memcpy(g_frame, h, hl); return 0; }
    g_frame[0] = 0x81;
    if (n < 126) g_frame[1] = (uint8_t)(0x80 | n);
    else { g_frame[1] = 0x80 | 126; g_frame[2] = (uint8_t)(n >> 8); g_frame[3] = (uint8_t)n; }
    memcpy(g_frame + hl - 4, g_mk, 4);   /* the same mask on every frame is legal; only unpredictability is lost */
    for (size_t i = 0; i < n; i++) p[i] ^= g_mk[i & 3];
    return 0;
}

static void put_seq(uint8_t *f, unsigned long s) {   /* 10 digits at payload[13..22], masked like the rest of a WS payload */
    for (int k = 9; k >= 0; k--, s /= 10) f[g_seqoff + (size_t)k] = (uint8_t)('0' + s % 10) ^ (g_post ? 0 : g_mk[(13 + k) & 3]);
}

static void *bench_thread(void *arg) {
    bconn *b = arg;
    double ts[64];                     /* send times, ring of g_win (<= 64); < 0 = sent outside the measure phase */
    unsigned long sq[64];              /* seqs, same ring */
    int head = 0, inflight = 0, nreq = 0, cl = 0;
    char id[25];
    uint8_t *f = malloc(g_framen);
    if (!f) { b->why = "out of memory"; b->err++; atomic_fetch_add(&g_errs, 1); return NULL; }
    memcpy(f, g_frame, g_framen);
    for (;;) {
        int ph = atomic_load(&g_phase);
        if (ph < 2 && inflight < g_win && !cl && (!g_post || nreq < POST_PER_CONN)) {
            unsigned long s = atomic_fetch_add(&g_sent, 1);
            if (g_cap && s >= g_cap) { atomic_fetch_sub(&g_sent, 1); atomic_store(&g_phase, 2); continue; }
            put_seq(f, s);
            int slot = (head + inflight++) % g_win;
            ts[slot] = ph == 1 ? now() : -1; sq[slot] = s; nreq++;
            if (wr(&b->c, f, g_framen)) { b->why = "send failed"; break; }
            if (inflight < g_win && (!g_post || nreq < POST_PER_CONN)) continue;
        }
        if (!inflight) {
            if (ph == 2) break;
            ws_free(&b->c);   /* POST connection used up (or closed by the server): a fresh one */
            if (tls_open(&b->c)) { b->why = "reconnect failed"; break; }
            nreq = 0; cl = 0;
            continue;
        }
        int ok, st = 0, op = 1;
        if (g_post) {
            if ((st = http_resp(&b->c, &cl)) < 0) { b->why = "connection ended / timed out"; break; }
            ok = st == 202 && !accepted_id(id);
        } else {
            if ((op = recv_frame(&b->c, &b->why)) < 0) break;
            ok = op == 1 && !accepted_id(id);
        }
        double s = ts[head], t = now();
        unsigned long q = sq[head];
        head = (head + 1) % g_win; inflight--;
        if (!ok) {   /* an explicit answer that is not the 202: an error reply, not a silent drop */
            b->err++; atomic_fetch_add(&g_errs, 1);
            if (g_log) { if (g_post) fprintf(g_log, "E %lu http:%d\n", q, st); else fprintf(g_log, "E %lu ws:op%d:%.60s\n", q, op, op == 1 ? (char *)g_rx : ""); }
            if (op != 1) { b->why = "server sent a non-text frame (close?)"; break; }
            continue;
        }
        if (g_log) fprintf(g_log, "A %lu %s\n", q, id);
        if (atomic_load(&g_phase) != 1) continue;
        atomic_fetch_add(&g_acks, 1); b->acked++;
        if (s < 0) continue;
        if (b->nlat == b->cap) {
            size_t nc = b->cap ? b->cap * 2 : 4096;
            float *nl = realloc(b->lat, nc * sizeof *nl);
            if (!nl) { b->why = "out of memory"; break; }
            b->lat = nl; b->cap = nc;
        }
        b->lat[b->nlat++] = (float)((t - s) * 1e3);
    }
    if (b->why) {
        for (int i = 0; i < inflight && g_log; i++) fprintf(g_log, "N %lu\n", sq[(head + i) % g_win]);
        b->err += (unsigned long)inflight; atomic_fetch_add(&g_errs, (unsigned long)inflight);
    }
    free(f);
    return NULL;
}

static int cmpf(const void *a, const void *b) {
    float x = *(const float *)a, y = *(const float *)b;
    return (x > y) - (x < y);
}

static int read_cpu(int pid, unsigned long *ticks) {   /* utime+stime of a whole process from /proc/<pid>/stat */
    char path[64], buf[1024];
    unsigned long u, s;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    const char *p = strrchr(buf, ')');   /* comm may hold spaces */
    if (!p || sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu", &u, &s) != 2) return -1;
    *ticks = u + s;
    return 0;
}

static double self_cpu(void) {
    struct rusage r;
    if (getrusage(RUSAGE_SELF, &r)) return 0;
    return (double)r.ru_utime.tv_sec + r.ru_utime.tv_usec / 1e6 + (double)r.ru_stime.tv_sec + r.ru_stime.tv_usec / 1e6;
}

static void run_pipe(const char *tok) {
    bconn *b = calloc((size_t)g_conns, sizeof *b);
    pthread_t *th = calloc((size_t)g_conns, sizeof *th);
    int up = 0;
    if (!b || !th || build_frame(tok)) { free(b); free(th); result("pipe setup", "out of memory / bad --size"); return; }
    int nc = 0;   /* open every connection before any thread sends, so warm-up starts together */
    for (int i = 0; i < g_conns; i++) {
        if (g_post ? tls_open(&b[nc].c) : ws_open(&b[nc].c, tok) != 101) { ws_free(&b[nc].c); continue; }
        nc++;
    }
    for (; up < nc; up++) if (pthread_create(&th[up], NULL, bench_thread, &b[up])) break;
    for (int i = up; i < nc; i++) ws_free(&b[i].c);
    struct timespec tick = { 0, 100000000 };
    for (int i = 0; i < g_warm / 100 && atomic_load(&g_phase) < 2; i++) nanosleep(&tick, NULL);
    for (int i = 0; i < g_nwatch; i++) if (read_cpu(g_watch[i].pid, &g_watch[i].t0)) g_watch[i].pid = 0;
    double c0 = self_cpu(), t0 = now(), t1;
    int capped = 0;
    int ph0 = 0;
    atomic_compare_exchange_strong(&g_phase, &ph0, 1);   /* not if the cap already stopped it during warm-up */
    for (int i = 0; i < g_secs * 10 && atomic_load(&g_phase) == 1; i++) {
        nanosleep(&tick, NULL);
        unsigned long e = atomic_load(&g_errs), a = atomic_load(&g_acks);
        if (e && e * 100 > a + e) break;   /* > 1 % errors: stop early */
    }
    int ph = 1;
    if (!atomic_compare_exchange_strong(&g_phase, &ph, 2)) capped = 1;   /* the cap stopped it */
    t1 = now();
    double c1 = self_cpu();
    for (int i = 0; i < g_nwatch; i++) if (g_watch[i].pid && read_cpu(g_watch[i].pid, &g_watch[i].t1)) g_watch[i].pid = 0;
    unsigned long acks = atomic_load(&g_acks);   /* acks after t1 are not counted */
    size_t nl = 0;
    unsigned long err = 0, closes = 0;
    for (int i = 0; i < up; i++) { pthread_join(th[i], NULL); nl += b[i].nlat; err += b[i].err; closes += b[i].why != NULL; }
    float *all = malloc((nl ? nl : 1) * sizeof *all);
    size_t k = 0;
    for (int i = 0; i < up; i++) {
        if (all) { memcpy(all + k, b[i].lat, b[i].nlat * sizeof *all); k += b[i].nlat; }
        if (b[i].why) fprintf(stderr, "  conn %d: %s\n", i, b[i].why);
        free(b[i].lat); ws_free(&b[i].c);
    }
    double dt = t1 - t0, hz = (double)sysconf(_SC_CLK_TCK);
    if (!all || !nl) printf("pipe: no measured messages (conns %d/%d, sent %lu, acks %lu, errors %lu)\n", up, g_conns, atomic_load(&g_sent), acks, err);
    else {
        qsort(all, nl, sizeof *all, cmpf);
        printf("RESULT C=%d W=%d size=%d conns_up=%d secs=%.2f%s sent=%lu acks=%lu msg/s=%.0f MB/s=%.2f p50=%.2f p99=%.2f p99.9=%.2f ms errors=%lu closes=%lu cpu%%: client=%.0f",
               g_conns, g_win, g_size, up, dt, capped ? "(cap)" : "", atomic_load(&g_sent), acks, acks / dt,
               acks * (double)g_size / 1e6 / dt, all[nl / 2], all[(nl * 99) / 100], all[(nl * 999) / 1000], err, closes,
               (c1 - c0) / dt * 100);
        for (int i = 0; i < g_nwatch; ) {
            unsigned long d = 0;
            int j = i;
            for (; j < g_nwatch && !strcmp(g_watch[j].name, g_watch[i].name); j++) if (g_watch[j].pid) d += g_watch[j].t1 - g_watch[j].t0;
            printf(" %s=%.0f", g_watch[i].name, (double)d / hz / dt * 100);
            i = j;
        }
        putchar('\n');
    }
    result("pipe", up == g_conns && !err ? NULL : "connections refused or messages failed (see RESULT)");
    free(all); free(b); free(th); free(g_frame);
}

static int usage(void) {
    fprintf(stderr, "usage: ws_client [--host H] [--port P] [--cafile F] [-n N] [--max-body B] [--abuse|--bench|--pipe] [token]\n"
                    "       --pipe [--connect ADDR] [--conns C] [--window W<=64] [--size B] [--secs S] [--warm MS] [--cap N] [--watch name=pid]... [--post] [--log FILE]\n"
                    "       token defaults to $SIEM_HOOK_TOKEN\n");
    return 2;
}

int main(int argc, char **argv) {
    const char *tok = getenv("SIEM_HOOK_TOKEN");
    int mode = 0, n = 0;   /* mode: 0 basic, 1 abuse, 2 bench, 3 pipe */
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--abuse")) mode = 1;
        else if (!strcmp(a, "--bench")) mode = 2;
        else if (!strcmp(a, "--pipe")) mode = 3;
        else if (!strcmp(a, "--post")) g_post = 1;
        else if (v && !strcmp(a, "--log")) { if (!(g_log = fopen(argv[++i], "w"))) { perror("--log"); return 2; } }
        else if (v && !strcmp(a, "--connect")) g_connect = argv[++i];
        else if (v && !strcmp(a, "--conns")) { g_conns = atoi(argv[++i]); if (g_conns < 1 || g_conns > 1024) return usage(); }
        else if (v && !strcmp(a, "--window")) { g_win = atoi(argv[++i]); if (g_win < 1 || g_win > 64) return usage(); }
        else if (v && !strcmp(a, "--size")) { g_size = atoi(argv[++i]); if (g_size < 32 || g_size > 65535) return usage(); }
        else if (v && !strcmp(a, "--secs")) { g_secs = atoi(argv[++i]); if (g_secs < 1 || g_secs > 600) return usage(); }
        else if (v && !strcmp(a, "--warm")) { g_warm = atoi(argv[++i]); if (g_warm < 0 || g_warm > 60000) return usage(); }
        else if (v && !strcmp(a, "--cap")) { long x = atol(argv[++i]); if (x < 0 || x > 100000000L) return usage(); g_cap = (unsigned long)x; }
        else if (v && !strcmp(a, "--watch")) {   /* name=pid, CPU% of that process over the measured window */
            char *eq = strchr(argv[++i], '=');
            if (!eq || g_nwatch == 32 || (g_watch[g_nwatch].pid = atoi(eq + 1)) < 1) return usage();
            *eq = 0; g_watch[g_nwatch++].name = argv[i];
        }
        else if (v && !strcmp(a, "--host")) g_host = argv[++i];
        else if (v && !strcmp(a, "--port")) g_port = argv[++i];
        else if (v && !strcmp(a, "--cafile")) g_ca = argv[++i];
        else if (v && !strcmp(a, "-n")) { n = atoi(argv[++i]); if (n < 1 || n > 1000000) return usage(); }
        else if (v && !strcmp(a, "--max-body")) { long b = atol(argv[++i]); if (b < 1 || b > (64L << 20)) return usage(); g_maxbody = (size_t)b; }
        else if (a[0] != '-') tok = a;
        else return usage();
    }
    /* the token goes into the request line: allow only the base64url alphabet */
    if (!tok || !*tok || strlen(tok) > 128 || tok[strspn(tok, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")]) {
        fprintf(stderr, "ws_client: missing or malformed token\n");
        return usage();
    }
    char ak[29];   /* self-check against the RFC 6455 1.3 example */
    if (accept_key("dGhlIHNhbXBsZSBub25jZQ==", ak) || strcmp(ak, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")) { fprintf(stderr, "ws_client: accept-key self-check failed\n"); return 2; }
    if (!n) n = mode == 2 ? 1000 : 10;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
    if (!(g_ctx = SSL_CTX_new(TLS_client_method())) || SSL_CTX_set_min_proto_version(g_ctx, TLS1_2_VERSION) != 1
        || SSL_CTX_load_verify_locations(g_ctx, g_ca, NULL) != 1) {
        fprintf(stderr, "ws_client: TLS setup failed (cafile %s)\n", g_ca);
        ERR_print_errors_fp(stderr);
        return 2;
    }
    SSL_CTX_set_verify(g_ctx, SSL_VERIFY_PEER, NULL);
    printf("%s://%s:%s/hook/%.6s... (cafile %s)\n", g_post ? "https" : "wss", g_host, g_port, tok, g_ca);
    if (mode == 1) run_abuse(tok);
    else if (mode == 2) run_bench(tok, n);
    else if (mode == 3) run_pipe(tok);
    else run_basic(tok, n);
    SSL_CTX_free(g_ctx);
    if (g_log && fclose(g_log)) { perror("--log"); g_fail = 1; }
    puts(g_fail ? "SOME CHECKS FAILED" : "ALL CHECKS PASSED");
    return g_fail;
}
