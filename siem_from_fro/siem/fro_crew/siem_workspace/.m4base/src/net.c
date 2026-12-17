/* net.c — N workers, each: own SO_REUSEPORT listener + edge-triggered epoll + connection state
 * machine (TLS handshake → HTTP parse → dispatch → write). No shared mutable state between workers
 * other than the stop flag. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "net.h"
#include "http.h"
#include "router.h"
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
#define MAX_EVENTS 256

static volatile sig_atomic_t g_stop;
void net_stop(void) { g_stop = 1; }

void siem_log(const char *fmt, ...) {
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    fprintf(stderr, "siemd: %s\n", b);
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

enum { ST_HANDSHAKE, ST_ACTIVE, ST_DEAD };

struct tlist;
typedef struct conn {
    int fd, state, in_req, close_after, nreq, in_ready, ip_held;
    uint8_t ipkey[16];
    size_t scan;                  /* rb.len at the last incomplete-head parse (L1) */
    struct tlist *list;
    SSL *ssl;
    buf_t rb, wb;
    size_t wpos, need;
    int64_t deadline;
    struct conn *prev, *next, *dead_next, *ready_next;
    char peer[46];
    http_parsed parsed;
} conn;

/* Timeout lists, each ordered by deadline because every entry gets now+(fixed timeout). */
typedef struct tlist { conn *head, *tail; int64_t timeout; } tlist;

typedef struct worker {
    int idx, ep, lfd, nconn, spare_fd, retry_accept;
    unsigned ip_cap;
    pthread_t th;
    const net_opts *o;
    void *wctx;
    tlist hs, act;              /* handshake (5 s) and request/idle (10 s) lists */
    conn *dead, *ready;
    int tag; /* address used as epoll marker for the listener */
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
    tlist *l = c->state == ST_HANDSHAKE ? &w->hs : &w->act;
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
    c->dead_next = w->dead; /* freed after the current epoll batch (events may still reference it) */
    w->dead = c;
    w->nconn--;
}

static void reap(worker *w) {
    while (w->dead) { conn *c = w->dead; w->dead = c->dead_next; free(c); }
}

static void queue_error(worker *w, conn *c, int status) {
    http_resp resp = {0};
    const char *code = status == 413 ? "payload_too_large" : status == 431 ? "headers_too_large" :
                       status == 501 ? "not_implemented" : status == 405 ? "method_not_allowed" :
                       status == 414 ? "uri_too_long" : status == 505 ? "http_version" : "bad_request";
    if (resp_error(&resp, status, code, http_status_text(status)) == 0 &&
        http_resp_write(&c->wb, &resp, 0, 0) == 0) {
        c->close_after = 1;
    } else {
        conn_close(w, c);
    }
    http_resp_free(&resp);
}

static void handle_request(worker *w, conn *c) {
    http_parsed *p = &c->parsed;
    memcpy(p->req.peer_ip, c->peer, sizeof p->req.peer_ip);
    p->req.db = w->o->worker_db ? (struct mongo_conn *)w->o->worker_db(w->wctx, w->o->ud) : (struct mongo_conn *)w->wctx;
    http_resp resp = {0};
    (void)router_dispatch(&p->req, &resp);
    int keep = p->keepalive && !g_stop && ++c->nreq < MAX_REQS_PER_CONN;
    if (http_resp_write(&c->wb, &resp, keep, p->req.method == HTTP_HEAD) != 0) {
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

/* Single state machine; runs until blocked (EAGAIN) or closed. */
static void conn_drive(worker *w, conn *c) {
    int reqs = 0;
    size_t rbytes = 0;
    for (;;) {
        if (c->state == ST_DEAD) return;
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
            if (c->close_after) { conn_close(w, c); return; }
            c->in_req = 0;
            touch(w, c); /* idle keep-alive timeout */
        }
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
        /* 3. read more */
        size_t lim = c->need ? c->need : HTTP_MAX_HEADER_BYTES;
        size_t want = lim > c->rb.len ? lim - c->rb.len : 0;
        if (want == 0) { queue_error(w, c, 431); continue; }
        if (want > READ_CHUNK) want = READ_CHUNK;
        if (buf_reserve(&c->rb, want) != 0) { conn_close(w, c); return; }
        ssize_t n = tls_read(c->ssl, c->rb.p + c->rb.len, want);
        if (n == -EAGAIN) return;
        if (n <= 0) { conn_close(w, c); return; }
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
        if (w->nconn >= MAX_CONNS_PER_WORKER) { close(fd); continue; }
        int one = 1;
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0) { /* non-fatal */ }
        conn *c = calloc(1, sizeof *c);
        if (!c) { close(fd); continue; }
        c->fd = fd;
        c->state = ST_HANDSHAKE;
        peer_key(&ss, c->ipkey, c->peer, sizeof c->peer);
        int ar = ip_acquire(c->ipkey, w->ip_cap);
        if (ar != 0) { close(fd); free(c); continue; }   /* over the per-IP cap (or OOM): drop silently */
        c->ip_held = 1;
        if (tls_conn_new(w->o->ctx, fd, &c->ssl) != 0) { ip_release(c->ipkey); close(fd); free(c); continue; }
        struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, .data.ptr = c };
        if (epoll_ctl(w->ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
            siem_log("epoll_ctl ADD: %s", strerror(errno));
            ip_release(c->ipkey); tls_conn_free(c->ssl); close(fd); free(c); continue;
        }
        w->nconn++;
        list_push(&w->hs, c);
    }
}

static void sweep_timeouts(worker *w) {
    int64_t t = now_ms();
    while (w->hs.head && w->hs.head->deadline <= t) conn_close(w, w->hs.head);
    while (w->act.head && w->act.head->deadline <= t) conn_close(w, w->act.head);
}

static void *worker_main(void *arg) {
    worker *w = arg;
    if (w->o->worker_init) w->wctx = w->o->worker_init(w->idx, w->o->ud);
    struct epoll_event evs[MAX_EVENTS];
    while (!g_stop) {
        int n = epoll_wait(w->ep, evs, MAX_EVENTS, (w->ready || w->retry_accept) ? 0 : 250);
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
    while (w->hs.head) conn_close(w, w->hs.head);
    while (w->act.head) conn_close(w, w->act.head);
    reap(w);
    if (w->o->worker_tick) w->o->worker_tick(w->wctx, w->o->ud, 1);
    if (w->o->worker_fini) w->o->worker_fini(w->wctx, w->o->ud);
    return NULL;
}

/* probe!=0: bind only (no SO_REUSEPORT, no listen) to detect an existing listener on the port (M4). */
static int make_listener(int port, int probe, int *out) {
    for (int fam = 0; fam < 2; fam++) {
        int af = fam == 0 ? AF_INET6 : AF_INET;
        int fd = socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) { if (fam == 0) continue; return -errno; }
        int one = 1, zero = 0, rc = 0;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) rc = -errno;
        if (!rc && !probe && setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0) rc = -errno;
        if (!rc) {
            if (af == AF_INET6) {
                struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port), .sin6_addr = in6addr_any };
                if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) != 0) rc = -errno;
                else if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) rc = -errno;
            } else {
                struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_ANY) };
                if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) rc = -errno;
            }
        }
        if (!rc && !probe && listen(fd, 1024) != 0) rc = -errno;
        if (rc) { close(fd); if (fam == 0 && (rc == -EAFNOSUPPORT || rc == -EADDRNOTAVAIL)) continue; return rc; }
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
        int pfd = -1, prc = make_listener(o->port, 1, &pfd);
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
        ws[i].hs.timeout = HANDSHAKE_TIMEOUT_MS; ws[i].act.timeout = CONN_TIMEOUT_MS;
        ws[i].ip_cap = o->max_conns_per_ip > 0 ? (unsigned)o->max_conns_per_ip : DEFAULT_CONNS_PER_IP;
    }
    for (long i = 0; i < nw; i++) {
        worker *w = &ws[i];
        if ((rc = make_listener(o->port, 0, &w->lfd))) { siem_log("listen on port %d: %s", o->port, strerror(-rc)); break; }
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
