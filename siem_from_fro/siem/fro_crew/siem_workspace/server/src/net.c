/* net.c — N workers, each: own SO_REUSEPORT listener + edge-triggered epoll + connection state
 * machine (TLS handshake → HTTP parse → dispatch → write). No shared mutable state between workers
 * other than the stop flag. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "net.h"
#include "http.h"
#include "router.h"
#include "ws.h"
#include "hook.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CONN_TIMEOUT_MS 10000
#define HANDSHAKE_TIMEOUT_MS 5000
#define DEFAULT_CONNS_PER_IP 64
#define DRIVE_MAX_REQS 16          /* fairness budget per conn_drive call (M3) */
#define DRIVE_MAX_BYTES 262144
#define IP_BUCKETS 1024
#define MAX_CONNS_PER_WORKER 4096
#define MAX_REQS_PER_CONN 1000
#define READ_CHUNK 16384
#define LINGER_MS 2000             /* M7-C: max time to drain a closed WebSocket */
#define MAX_EVENTS 256

static volatile sig_atomic_t g_stop;
const char *siem_log_name = "siemd";
void net_stop(void) { g_stop = 1; }

void siem_log(const char *fmt, ...) {
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    fprintf(stderr, "%s: %s\n", siem_log_name, b);
}

static inline int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- process-wide per-source-IP concurrent connection counter (M1). IPv6 is keyed by /64. ---- */
typedef struct ipent { struct ipent *next; uint8_t key[16]; unsigned cnt; } ipent;
static ipent *g_ip[IP_BUCKETS];
static pthread_mutex_t g_ip_mu = PTHREAD_MUTEX_INITIALIZER;

static inline unsigned ip_hash(const uint8_t k[16]) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) { h ^= k[i]; h *= 16777619u; }
    return h % IP_BUCKETS;
}
/* 0 = accepted (counted), -EBUSY = over the cap, -ENOMEM. */
static int ip_acquire(const uint8_t k[16], unsigned cap) {
    unsigned b = ip_hash(k);
    int rc = 0;
    if (pthread_mutex_lock(&g_ip_mu) != 0) return -EIO;
    ipent *e = g_ip[b];
    while (e && memcmp(e->key, k, 16) != 0) e = e->next;
    if (e) {
        if (e->cnt >= cap) rc = -EBUSY; else e->cnt++;
    } else if ((e = calloc(1, sizeof *e)) == NULL) {
        rc = -ENOMEM;
    } else {
        memcpy(e->key, k, 16); e->cnt = 1; e->next = g_ip[b]; g_ip[b] = e;
    }
    pthread_mutex_unlock(&g_ip_mu);
    return rc;
}
static void ip_release(const uint8_t k[16]) {
    unsigned b = ip_hash(k);
    if (pthread_mutex_lock(&g_ip_mu) != 0) return;
    for (ipent **pp = &g_ip[b]; *pp; pp = &(*pp)->next) {
        if (memcmp((*pp)->key, k, 16) != 0) continue;
        if (--(*pp)->cnt == 0) { ipent *d = *pp; *pp = d->next; free(d); }
        break;
    }
    pthread_mutex_unlock(&g_ip_mu);
}

enum { ST_HANDSHAKE, ST_ACTIVE, ST_LINGER, ST_DEAD };

/* D59: responses in request order (I2). While a conn has a batched (pending) request, every later output goes into
 * this ring behind it; done entries at the head are moved to wb. I8 bounds it: at most DRIVE_MAX_REQS pending. */
#define PQ_MAX (2 * DRIVE_MAX_REQS + 4)
typedef struct { uint8_t done, keep, ws; buf_t out; } pqent;
/* I7: the batch holds ticket = id << SLOT_BITS | slot; a closed (or reused) slot no longer matches and the response is dropped. */
#define SLOT_BITS 12
_Static_assert(MAX_CONNS_PER_WORKER <= (1 << SLOT_BITS), "slot index must fit SLOT_BITS");

struct tlist;
typedef struct conn {
    int fd, state, in_req, close_after, nreq, in_ready, ip_held;
    uint8_t ipkey[16];
    size_t scan;                  /* rb.len at the last incomplete-head parse (L1) */
    struct tlist *list;
    SSL *ssl;
    buf_t rb, wb;
    size_t wpos, need;
    size_t lin_left;              /* M7-C: bytes still allowed to be discarded while lingering */
    int64_t deadline;
    struct conn *prev, *next, *dead_next, *ready_next;
    char peer[46];
    http_parsed parsed;
    ws_conn ws;                   /* M7: on once upgraded; rb/wb then carry frames */
    uint64_t id;                  /* D59: unique per worker, never 0 */
    unsigned slot, pq_head, pq_n, npend;
    pqent pq[PQ_MAX];
} conn;

/* Timeout lists, each ordered by deadline because every entry gets now+(fixed timeout). */
typedef struct tlist { conn *head, *tail; int64_t timeout; } tlist;

typedef struct worker {
    int idx, ep, lfd, nconn, spare_fd, retry_accept;
    unsigned ip_cap;
    pthread_t th;
    const net_opts *o;
    void *wctx;
    tlist hs, act, wsl, lin;    /* handshake (5 s), request/idle (10 s), WebSocket idle (ws_idle_secs/2), linger (2 s) lists */
    conn *dead, *ready;
    int tag; /* address used as epoll marker for the listener */
    uint64_t next_id;
    unsigned nfree;
    conn *slots[MAX_CONNS_PER_WORKER];
    uint16_t freel[MAX_CONNS_PER_WORKER];
} worker;

static inline void list_unlink(conn *c) {
    tlist *l = c->list;
    if (!l) return;
    if (c->prev) c->prev->next = c->next; else l->head = c->next;
    if (c->next) c->next->prev = c->prev; else l->tail = c->prev;
    c->prev = c->next = NULL;
    c->list = NULL;
}
static inline void list_push(tlist *l, conn *c) {
    c->prev = l->tail; c->next = NULL;
    if (l->tail) l->tail->next = c; else l->head = c;
    l->tail = c;
    c->list = l;
    c->deadline = now_ms() + l->timeout;
}
static inline void touch(worker *w, conn *c) {
    tlist *l = c->state == ST_HANDSHAKE ? &w->hs : c->ws.on ? &w->wsl : &w->act;
    list_unlink(c);
    list_push(l, c);
}

static void conn_close(worker *w, conn *c) {
    if (c->state == ST_DEAD) return;
    c->state = ST_DEAD;
    list_unlink(c);
    if (c->ip_held) { ip_release(c->ipkey); c->ip_held = 0; }
    if (epoll_ctl(w->ep, EPOLL_CTL_DEL, c->fd, NULL) != 0 && errno != ENOENT && errno != EBADF)
        siem_log("epoll_ctl DEL: %s", strerror(errno));
    tls_conn_free(c->ssl);
    c->ssl = NULL;
    close(c->fd);
    c->fd = -1;
    buf_free(&c->rb);
    buf_free(&c->wb);
    ws_free(&c->ws);
    for (unsigned k = 0; k < PQ_MAX; k++) buf_free(&c->pq[k].out);
    c->pq_n = c->npend = 0;
    w->slots[c->slot] = NULL;   /* I7: tickets for this conn now miss */
    w->freel[w->nfree++] = (uint16_t)c->slot;
    c->dead_next = w->dead; /* freed after the current epoll batch (events may still reference it) */
    w->dead = c;
    w->nconn--;
}

static void reap(worker *w) {
    conn *keep = NULL;
    while (w->dead) {
        conn *c = w->dead;
        w->dead = c->dead_next;
        /* D59: a flush can close a conn that is already queued on the next ready list; free it once popped */
        if (c->in_ready) { c->dead_next = keep; keep = c; continue; }
        free(c);
    }
    w->dead = keep;
}

static inline void ready_push(worker *w, conn *c) {
    if (!c->in_ready) { c->in_ready = 1; c->ready_next = w->ready; w->ready = c; }
}

/* Where the next immediate output goes: wb, or (behind a pending response) a done ring entry. NULL = ring full. */
static buf_t *obuf(conn *c) {
    if (!c->pq_n) return &c->wb;
    pqent *t = &c->pq[(c->pq_head + c->pq_n - 1) % PQ_MAX];
    if (t->done) return &t->out;
    if (c->pq_n >= PQ_MAX) return NULL;
    t = &c->pq[(c->pq_head + c->pq_n++) % PQ_MAX];
    t->done = 1; t->ws = 0; t->out.len = 0;
    return &t->out;
}

/* Reserves the in-order slot for a request just queued in the batch (reuses an empty done tail from obuf). */
static int pend_push(conn *c, int keep, int ws) {
    pqent *t = c->pq_n ? &c->pq[(c->pq_head + c->pq_n - 1) % PQ_MAX] : NULL;
    if (!t || !t->done || t->out.len) {
        if (c->pq_n >= PQ_MAX) return -ENOBUFS;
        t = &c->pq[(c->pq_head + c->pq_n++) % PQ_MAX];
        t->out.len = 0;
    }
    t->done = 0; t->keep = (uint8_t)keep; t->ws = (uint8_t)ws;
    c->npend++;
    return 0;
}

static int pq_drain(conn *c) {
    while (c->pq_n) {
        pqent *h = &c->pq[c->pq_head];
        if (!h->done) break;
        if (h->out.len && buf_append(&c->wb, h->out.p, h->out.len) != 0) return -ENOMEM;
        h->out.len = 0;
        if (h->out.cap > 65536) buf_free(&h->out);
        c->pq_head = (c->pq_head + 1) % PQ_MAX;
        c->pq_n--;
    }
    return 0;
}

static inline uint64_t conn_ticket(const conn *c) { return c->id << SLOT_BITS | c->slot; }

/* hook_batch_flush completion: the oldest pending entry of that conn gets the response (I2), or it is dropped (I7). */
static void on_done(void *ctx, uint64_t t, http_resp *r) {
    worker *w = ctx;
    conn *c = w->slots[t & ((1u << SLOT_BITS) - 1)];
    if (!c || c->id != t >> SLOT_BITS || c->state == ST_DEAD) return;
    pqent *e = NULL;
    for (unsigned k = 0; k < c->pq_n && !e; k++) if (!c->pq[(c->pq_head + k) % PQ_MAX].done) e = &c->pq[(c->pq_head + k) % PQ_MAX];
    if (!e) return;
    int rc = e->ws ? ws_write(&e->out, 1, r->body.p, r->body.len) : http_resp_write(&e->out, r, e->keep, 0);
    e->done = 1;
    c->npend--;
    if (rc != 0 || pq_drain(c) != 0) { conn_close(w, c); return; }
    ready_push(w, c);
}


static void queue_error(worker *w, conn *c, int status) {
    http_resp resp = {0};
    const char *code = status == 413 ? "payload_too_large" : status == 431 ? "headers_too_large" :
                       status == 501 ? "not_implemented" : status == 405 ? "method_not_allowed" :
                       status == 414 ? "uri_too_long" : status == 505 ? "http_version" : "bad_request";
    buf_t *ob = obuf(c);
    if (ob && resp_error(&resp, status, code, http_status_text(status)) == 0 &&
        http_resp_write(ob, &resp, 0, 0) == 0) {
        c->close_after = 1;
    } else {
        conn_close(w, c);
    }
    http_resp_free(&resp);
}

static inline struct mongo_conn *conn_db(worker *w) {
    return w->o->worker_db ? (struct mongo_conn *)w->o->worker_db(w->wctx, w->o->ud) : (struct mongo_conn *)w->wctx;
}

static void batch_flush(worker *w) { hook_batch_flush(conn_db(w), on_done, w); }

static void handle_request(worker *w, conn *c) {
    http_parsed *p = &c->parsed;
    memcpy(p->req.peer_ip, c->peer, sizeof p->req.peer_ip);
    http_real_ip(&p->req, w->o->trust_proxy);
    p->req.db = conn_db(w);
    http_resp resp = {0};
    buf_t *ob = obuf(c);
    if (!ob) { conn_close(w, c); return; }
    int up = -1;   /* D41 hand-off: GET /hook/<token> + Upgrade: websocket, collector only (ws_idle_secs > 0) */
    if (w->o->ws_idle_secs && p->ws_upgrade && p->req.method == HTTP_GET && p->req.path.n >= 6 && !memcmp(p->req.path.p, "/hook/", 6))
        up = ws_open(&c->ws, &p->req, p->ws_key, p->ws_ver, &resp, ob);
    else (void)router_dispatch(&p->req, &resp);
    int keep = up == 1 || (up == -1 && p->keepalive && !g_stop && ++c->nreq < MAX_REQS_PER_CONN);
    if (up == -1 && resp.status == HOOK_PENDING) {   /* D59: the response comes from on_done */
        hook_batch_bind(conn_ticket(c));
        if (pend_push(c, keep, 0) != 0) up = -2;   /* cannot happen: conn_drive checks room first */
    } else if (up != 1 && up >= -1 && http_resp_write(ob, &resp, keep, p->req.method == HTTP_HEAD) != 0) up = -2;
    if (up < -1) {
        http_resp_free(&resp);
        conn_close(w, c);
        return;
    }
    http_resp_free(&resp);
    c->close_after = !keep;
    /* consume request bytes */
    size_t used = p->consumed;
    if (used < c->rb.len) memmove(c->rb.p, c->rb.p + used, c->rb.len - used);
    c->rb.len -= used;
    c->need = 0;
    c->scan = 0;
    if (c->rb.len == 0 && c->rb.cap > 65536) buf_free(&c->rb);
    touch(w, c); /* write timeout */
}

/* M7-C lingering close. Our WebSocket close frame is flushed: send close_notify + FIN, then read and discard raw input
 * (never buffered) until the peer's EOF, LINGER_MS, or 2×max_body bytes. A peer still sending (nginx relaying a big
 * frame) then receives the close frame instead of an RST that would destroy it. The per-IP slot is held until conn_close. */
static void linger_drain(worker *w, conn *c) {
    uint8_t junk[READ_CHUNK];
    size_t got = 0;
    for (;;) {
        if (got >= DRIVE_MAX_BYTES) {   /* fairness: resume after the epoll batch */
            if (!c->in_ready) { c->in_ready = 1; c->ready_next = w->ready; w->ready = c; }
            return;
        }
        ssize_t n = read(c->fd, junk, sizeof junk);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n <= 0 || (size_t)n >= c->lin_left) { conn_close(w, c); return; }   /* EOF, error, or cap */
        c->lin_left -= (size_t)n;
        got += (size_t)n;
    }
}

static void linger_start(worker *w, conn *c) {
    tls_conn_free(c->ssl);   /* best-effort close_notify, then no more TLS on this fd */
    c->ssl = NULL;
    if (shutdown(c->fd, SHUT_WR) != 0) { conn_close(w, c); return; }
    buf_free(&c->rb);
    buf_free(&c->wb);
    c->wpos = 0;
    c->state = ST_LINGER;
    c->lin_left = w->o->max_body <= SIZE_MAX / 2 ? 2 * w->o->max_body : SIZE_MAX;
    list_unlink(c);
    list_push(&w->lin, c);
    linger_drain(w, c);
}

/* Single state machine; runs until blocked (EAGAIN) or closed. */
static void conn_drive(worker *w, conn *c) {
    int reqs = 0;
    size_t rbytes = 0;
    for (;;) {
        if (c->state == ST_DEAD) return;
        if (c->state == ST_LINGER) { linger_drain(w, c); return; }
        if (reqs >= DRIVE_MAX_REQS || rbytes >= DRIVE_MAX_BYTES) {   /* M3: yield, resume after the epoll batch */
            if (!c->in_ready) { c->in_ready = 1; c->ready_next = w->ready; w->ready = c; }
            return;
        }
        if (c->state == ST_HANDSHAKE) {
            int r = tls_accept(c->ssl);
            if (r < 0) { conn_close(w, c); return; }
            if (r == 1) return;
            c->state = ST_ACTIVE;
            touch(w, c);  /* moves from the 5 s handshake list to the 10 s list */
        }
        /* 1. flush pending output */
        if (c->wb.len > c->wpos) {
            ssize_t n = tls_write(c->ssl, c->wb.p + c->wpos, c->wb.len - c->wpos);
            if (n == -EAGAIN) return;
            if (n <= 0) { conn_close(w, c); return; }
            c->wpos += (size_t)n;
            if (c->wpos < c->wb.len) continue;
            c->wpos = 0; c->wb.len = 0;
            if (c->wb.cap > 262144) buf_free(&c->wb);
            if (c->close_after && !c->pq_n) { if (c->ws.on) linger_start(w, c); else conn_close(w, c); return; }
            c->in_req = 0;
            touch(w, c); /* idle keep-alive timeout */
        }
        /* D59: input stops while responses are owed: on close_after until they are written, and at I8's per-conn cap.
         * on_done (via the ready list) resumes it. A full batch is flushed before anything more is parsed (I8). */
        if (c->close_after) {
            if (c->pq_n) return;
            if (c->ws.on) linger_start(w, c); else conn_close(w, c);
            return;
        }
        if (c->npend >= DRIVE_MAX_REQS || c->pq_n + 2 > PQ_MAX) return;
        if (hook_batch_full()) { batch_flush(w); continue; }
        /* 2a. M7: an upgraded connection carries frames; one frame per step counts against the budget */
        if (c->ws.on) {
            if (c->rb.len >= c->need) {
                buf_t *ob = obuf(c);
                if (!ob) { conn_close(w, c); return; }
                int r = ws_step(&c->ws, &c->rb, ob, conn_db(w), w->o->max_body, &c->need);
                if (r == WS_PENDING) {
                    hook_batch_bind(conn_ticket(c));
                    if (pend_push(c, 1, 1) != 0) r = -ENOBUFS;
                }
                if (r < 0) { conn_close(w, c); return; }
                if (c->rb.len == 0 && c->rb.cap > 65536) buf_free(&c->rb);   /* M7-F: don't pin a big frame's buffer */
                if (r != WS_MORE) {
                    reqs++;
                    if (r == WS_DONE) c->close_after = 1; else touch(w, c);
                    continue;
                }
            }
        } else {
        /* 2. parse if we may have a full request */
        int skip = 0;   /* L1: head still incomplete and no new CRLFCRLF in the new bytes → don't re-parse */
        if (c->need == 0 && c->scan > 0 && c->rb.len > c->scan && c->rb.len < HTTP_MAX_HEADER_BYTES) {
            size_t from = c->scan > 3 ? c->scan - 3 : 0;
            skip = memmem(c->rb.p + from, c->rb.len - from, "\r\n\r\n", 4) == NULL;
        } else if (c->need == 0 && c->scan > 0 && c->rb.len == c->scan) skip = 1;
        if (!skip && c->rb.len > 0 && (c->need == 0 || c->rb.len >= c->need)) {
            int r = http_parse(c->rb.p, c->rb.len, w->o->max_body, &c->parsed);
            if (r == HTTP_PARSE_DONE) { reqs++; handle_request(w, c); continue; }
            if (r < 0) { queue_error(w, c, c->parsed.err_status ? c->parsed.err_status : 400); continue; }
            c->need = c->parsed.need; /* MORE */
            c->scan = c->rb.len;
        }
        }
        /* 3. read more (a WebSocket reads whole chunks: frames may be pipelined) */
        size_t lim = c->ws.on ? (c->need > HTTP_MAX_HEADER_BYTES ? c->need : HTTP_MAX_HEADER_BYTES)
                              : c->need ? c->need : HTTP_MAX_HEADER_BYTES;
        size_t want = lim > c->rb.len ? lim - c->rb.len : 0;
        if (want == 0) { queue_error(w, c, 431); continue; }
        if (want > READ_CHUNK) want = READ_CHUNK;
        if (buf_reserve(&c->rb, want) != 0) { conn_close(w, c); return; }
        ssize_t n = tls_read(c->ssl, c->rb.p + c->rb.len, want);
        if (n == -EAGAIN) return;
        if (n <= 0) {
            if (c->pq_n) { c->close_after = 1; return; }   /* EOF behind pipelined requests: answer them first */
            conn_close(w, c);
            return;
        }
        c->rb.len += (size_t)n;
        rbytes += (size_t)n;
        if (!c->in_req) { c->in_req = 1; touch(w, c); } /* request clock starts at first byte, never reset */
    }
}

/* Normalised per-IP key: IPv4 (and v4-mapped) as ::ffff:a.b.c.d, IPv6 reduced to its /64. */
static void peer_key(const struct sockaddr_storage *ss, uint8_t key[16], char *peer, size_t peern) {
    memset(key, 0, 16);
    peer[0] = 0;
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) {
            memcpy(key, a->sin6_addr.s6_addr, 16);
            if (!inet_ntop(AF_INET, &a->sin6_addr.s6_addr[12], peer, (socklen_t)peern)) peer[0] = 0;
        } else {
            memcpy(key, a->sin6_addr.s6_addr, 8);
            if (!inet_ntop(AF_INET6, &a->sin6_addr, peer, (socklen_t)peern)) peer[0] = 0;
        }
    } else if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
        key[10] = key[11] = 0xff;
        memcpy(key + 12, &a->sin_addr, 4);
        if (!inet_ntop(AF_INET, &a->sin_addr, peer, (socklen_t)peern)) peer[0] = 0;
    }
}

/* EMFILE/ENFILE: free the reserve fd, accept-and-close the queued connections, re-take the reserve (M2). */
static void drain_on_emfile(worker *w) {
    if (w->spare_fd >= 0) { close(w->spare_fd); w->spare_fd = -1; }
    for (int n = 0; n < 1024; n++) {
        int fd = accept4(w->lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EMFILE || errno == ENFILE) w->retry_accept = 1;   /* another thread took the slot */
            break;
        }
        close(fd);
    }
    w->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (w->spare_fd < 0) { w->retry_accept = 1; siem_log("reserve fd: %s", strerror(errno)); }
}

static void accept_loop(worker *w) {
    w->retry_accept = 0;
    for (;;) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        int fd = accept4(w->lfd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if (errno == EMFILE || errno == ENFILE) { siem_log("accept: %s (draining)", strerror(errno)); drain_on_emfile(w); return; }
            if (errno != EAGAIN && errno != EWOULDBLOCK) siem_log("accept: %s", strerror(errno));
            return;
        }
        if (w->nconn >= MAX_CONNS_PER_WORKER || !w->nfree) { close(fd); continue; }
        int one = 1;
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0) { /* non-fatal */ }
        conn *c = calloc(1, sizeof *c);
        if (!c) { close(fd); continue; }
        c->fd = fd;
        c->state = ST_HANDSHAKE;
        peer_key(&ss, c->ipkey, c->peer, sizeof c->peer);
        /* D37: with trust_proxy the loopback peer is nginx (it enforces limit_conn per client); no per-IP cap. */
        if (!(w->o->trust_proxy && (strcmp(c->peer, "127.0.0.1") == 0 || strcmp(c->peer, "::1") == 0))) {
            if (ip_acquire(c->ipkey, w->ip_cap) != 0) { close(fd); free(c); continue; }   /* over the per-IP cap (or OOM): drop silently */
            c->ip_held = 1;
        }
        if (tls_conn_new(w->o->ctx, fd, &c->ssl) != 0) { if (c->ip_held) ip_release(c->ipkey); close(fd); free(c); continue; }
        struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, .data.ptr = c };
        if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
            siem_log("epoll_ctl ADD: %s", strerror(errno));
            if (c->ip_held) { ip_release(c->ipkey); }
            tls_conn_free(c->ssl); close(fd); free(c); continue;
        }
        w->nconn++;
        c->slot = w->freel[--w->nfree];
        c->id = ++w->next_id;
        w->slots[c->slot] = c;
        list_push(&w->hs, c);
    }
}

static void sweep_timeouts(worker *w) {
    int64_t t = now_ms();
    while (w->hs.head && w->hs.head->deadline <= t) conn_close(w, w->hs.head);
    while (w->act.head && w->act.head->deadline <= t) conn_close(w, w->act.head);
    while (w->lin.head && w->lin.head->deadline <= t) conn_close(w, w->lin.head);
    /* D44: first expiry (ws_idle_secs/2 of silence) sends a ping, the second closes 1001. touch() first
     * moves the conn to the tail, so this loop always terminates. */
    while (w->wsl.head && w->wsl.head->deadline <= t) {
        conn *c = w->wsl.head;
        if (c->ws.closing) { conn_close(w, c); continue; }
        buf_t *ob = obuf(c);
        int r = ob ? ws_idle(&c->ws, ob) : -ENOBUFS;
        if (r < 0) { conn_close(w, c); continue; }
        if (r == WS_DONE) c->close_after = 1;
        touch(w, c);
        conn_drive(w, c);
    }
}

static void *worker_main(void *arg) {
    worker *w = arg;
    if (w->o->worker_init) w->wctx = w->o->worker_init(w->idx, w->o->ud);
    struct epoll_event evs[MAX_EVENTS];
    while (!g_stop) {
        /* D59 (I5): flush the batch when the worker would block, or when its oldest entry is max_wait_us old */
        int idle = !(w->ready || w->retry_accept);
        if (hook_batch_due(idle)) { batch_flush(w); idle = !(w->ready || w->retry_accept); }
        int n = epoll_wait(w->ep, evs, MAX_EVENTS, idle ? 250 : 0);
        if (n < 0) { if (errno == EINTR) continue; siem_log("epoll_wait: %s", strerror(errno)); break; }
        for (int i = 0; i < n; i++) {
            if (evs[i].data.ptr == &w->tag) { accept_loop(w); continue; }
            conn *c = evs[i].data.ptr;
            if (c->state == ST_DEAD) continue;
            if (evs[i].events & EPOLLERR) { conn_close(w, c); continue; }
            conn_drive(w, c);
        }
        if (w->retry_accept) accept_loop(w);
        sweep_timeouts(w);
        /* Resume connections that exhausted their fairness budget. Dead ones are skipped; none is
         * freed before reap() below, which runs after this list is fully consumed. */
        conn *r = w->ready;
        w->ready = NULL;
        while (r) {
            conn *c = r;
            r = c->ready_next;
            c->ready_next = NULL;
            c->in_ready = 0;
            if (c->state != ST_DEAD) conn_drive(w, c);
        }
        reap(w);
        if (w->o->worker_tick) w->o->worker_tick(w->wctx, w->o->ud, 0);
        if (w->retry_accept) { struct timespec ts = { 0, 20 * 1000 * 1000 }; (void)nanosleep(&ts, NULL); }
    }
    batch_flush(w);   /* I7: queued events are inserted even though their connections close now */
    for (conn *r = w->ready; r; r = r->ready_next) r->in_ready = 0;
    w->ready = NULL;
    while (w->hs.head) conn_close(w, w->hs.head);
    while (w->act.head) conn_close(w, w->act.head);
    while (w->lin.head) conn_close(w, w->lin.head);
    while (w->wsl.head) {   /* D44: best-effort 1001 Going Away on shutdown */
        conn *c = w->wsl.head;
        if (!c->ws.closing && c->wb.len == c->wpos) {
            c->wb.len = 0; c->wpos = 0;
            if (ws_close(&c->ws, &c->wb, 1001) == WS_DONE) (void)tls_write(c->ssl, c->wb.p, c->wb.len);
        }
        conn_close(w, c);
    }
    reap(w);
    if (w->o->worker_tick) w->o->worker_tick(w->wctx, w->o->ud, 1);
    if (w->o->worker_fini) w->o->worker_fini(w->wctx, w->o->ud);
    return NULL;
}

/* probe!=0: bind only (no SO_REUSEPORT, no listen) to detect an existing listener on the port (M4). */
static int make_listener(const char *addr, int port, int probe, int *out) {
    struct in6_addr a6 = in6addr_any;
    struct in_addr a4 = { .s_addr = htonl(INADDR_ANY) };
    int lo = 0, hi = 2; /* NULL/"" addr: dual-stack any, v4 fallback; literal: that family only (M6) */
    if (addr && *addr) {
        if (inet_pton(AF_INET, addr, &a4) == 1) lo = 1;
        else if (inet_pton(AF_INET6, addr, &a6) == 1) hi = 1;
        else return -EINVAL;
    }
    for (int fam = lo; fam < hi; fam++) {
        int af = fam == 0 ? AF_INET6 : AF_INET;
        int fd = socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) { if (fam == 0 && hi == 2) continue; return -errno; }
        int one = 1, zero = 0, rc = 0;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) rc = -errno;
        if (!rc && !probe && setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0) rc = -errno;
        if (!rc) {
            if (af == AF_INET6) {
                struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port), .sin6_addr = a6 };
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) != 0) rc = -errno;
                else if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) rc = -errno;
            } else {
                struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr = a4 };
                if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) rc = -errno;
            }
        }
        if (!rc && !probe && listen(fd, 1024) != 0) rc = -errno;
        if (rc) { close(fd); if (fam == 0 && hi == 2 && (rc == -EAFNOSUPPORT || rc == -EADDRNOTAVAIL)) continue; return rc; }
        *out = fd;
        return 0;
    }
    return -EAFNOSUPPORT;
}

int net_run(const net_opts *o) {
    if (!o || !o->ctx || o->port < 1 || o->port > 65535) return -EINVAL;
    long nw = o->workers;
    if (nw <= 0) { nw = sysconf(_SC_NPROCESSORS_ONLN); if (nw < 1) nw = 1; if (nw > 16) nw = 16; }  /* D8b */
    if (nw > 64) nw = 64;
    /* M4: a second siemd (or any other listener) on this port must make startup fail. */
    {
        int pfd = -1, prc = make_listener(o->addr, o->port, 1, &pfd);
        if (prc != 0) { siem_log("port %d unavailable: %s", o->port, strerror(-prc)); return prc; }
        close(pfd);
    }
    /* M2: raise the soft fd limit to the hard limit (bounded) so MAX_CONNS_PER_WORKER is reachable. */
    {
        struct rlimit rl;
        rlim_t want = (rlim_t)nw * MAX_CONNS_PER_WORKER + 256;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < want) {
            rl.rlim_cur = want < rl.rlim_max ? want : rl.rlim_max;
            if (setrlimit(RLIMIT_NOFILE, &rl) != 0) siem_log("setrlimit NOFILE: %s", strerror(errno));
        }
    }
    worker *ws = calloc((size_t)nw, sizeof *ws);
    if (!ws) return -ENOMEM;
    int rc = 0;
    long started = 0;
    for (long i = 0; i < nw; i++) { ws[i].idx = (int)i; ws[i].o = o; ws[i].lfd = ws[i].ep = ws[i].spare_fd = -1;
        ws[i].hs.timeout = HANDSHAKE_TIMEOUT_MS; ws[i].act.timeout = CONN_TIMEOUT_MS; ws[i].lin.timeout = LINGER_MS;
        ws[i].wsl.timeout = (int64_t)o->ws_idle_secs * 500;
        ws[i].ip_cap = o->max_conns_per_ip > 0 ? (unsigned)o->max_conns_per_ip : DEFAULT_CONNS_PER_IP;
        for (unsigned k = 0; k < MAX_CONNS_PER_WORKER; k++) ws[i].freel[k] = (uint16_t)k;
        ws[i].nfree = MAX_CONNS_PER_WORKER;
    }
    for (long i = 0; i < nw; i++) {
        worker *w = &ws[i];
        if ((rc = make_listener(o->addr, o->port, 0, &w->lfd))) { siem_log("listen on port %d: %s", o->port, strerror(-rc)); break; }
        w->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (w->spare_fd < 0) { rc = -errno; break; }
        w->ep = epoll_create1(EPOLL_CLOEXEC);
        if (w->ep < 0) { rc = -errno; break; }
        struct epoll_event ev = { .events = EPOLLIN | EPOLLET, .data.ptr = &w->tag };
        if (epoll_ctl(w->ep, EPOLL_CTL_ADD, w->lfd, &ev) != 0) { rc = -errno; break; }
    }
    if (!rc) {
        pthread_attr_t at;
        if (pthread_attr_init(&at) != 0) rc = -ENOMEM;
        else {
            (void)pthread_attr_setstacksize(&at, 1u << 20);
            for (long i = 0; i < nw; i++) {
                int e = pthread_create(&ws[i].th, &at, worker_main, &ws[i]);
                if (e) { rc = -e; siem_log("pthread_create: %s", strerror(e)); g_stop = 1; break; }
                started++;
            }
            pthread_attr_destroy(&at);
        }
        if (!rc) siem_log("listening on port %d with %ld workers", o->port, nw);
    }
    for (long i = 0; i < started; i++) pthread_join(ws[i].th, NULL);
    for (long i = 0; i < nw; i++) {
        if (ws[i].lfd >= 0) close(ws[i].lfd);
        if (ws[i].ep >= 0) close(ws[i].ep);
        if (ws[i].spare_fd >= 0) close(ws[i].spare_fd);
    }
    free(ws);
    return rc;
}
