/* mongo.c — OP_MSG client. OWNER: crew-2. See mongo.h for the threading/error contract. */
#include "mongo.h"
#include "scram.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define OP_MSG        2013u
#define MSG_HDR       16u
#define MIN_REPLY     (MSG_HDR + 4 + 1 + 5)         /* header + flags + kind0 + empty doc */
#define DEF_MAX_MSG   48000000u
#define HARD_MAX_MSG  (64u * 1024 * 1024)            /* never accept more, whatever the server says */
#define DEF_TIMEOUT   5000

struct mongo_conn {
    int fd;
    int timeout_ms;
    uint32_t reqid;
    size_t max_msg;
    char *host, *user, *pass, *authdb, *db;
    int port;
    buf_t tx, rx;
    char errmsg[256];
    int errcode;
};

static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }  /* LE host assumed; checked below */
static inline void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "mongo.c wire code assumes little-endian host");

static inline int64_t now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void conn_drop(mongo_conn *c) {
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

/* wait for fd readiness until deadline; 0 ready, -ETIMEDOUT, -errno */
static int wait_fd(int fd, short ev, int64_t deadline) {
    for (;;) {
        int64_t left = deadline - now_ms();
        if (left <= 0) return -ETIMEDOUT;
        struct pollfd p = { .fd = fd, .events = ev, .revents = 0 };
        int r = poll(&p, 1, left > 2000000000 ? 2000000000 : (int)left);
        if (r < 0) { if (errno == EINTR) continue; return -errno; }
        if (r == 0) return -ETIMEDOUT;
        return 0;   /* POLLERR/HUP are surfaced by the following send/recv */
    }
}
static int send_all(mongo_conn *c, const uint8_t *p, size_t n, int64_t deadline) {
    while (n) {
        ssize_t w = send(c->fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int rc = wait_fd(c->fd, POLLOUT, deadline); if (rc) return rc; continue;
            }
            return errno == ECONNRESET ? -ECONNRESET : -EPIPE;
        }
        p += (size_t)w; n -= (size_t)w;
    }
    return 0;
}
static int recv_all(mongo_conn *c, uint8_t *p, size_t n, int64_t deadline) {
    while (n) {
        ssize_t r = recv(c->fd, p, n, MSG_DONTWAIT);
        if (r == 0) return -ECONNRESET;
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int rc = wait_fd(c->fd, POLLIN, deadline); if (rc) return rc; continue;
            }
            return errno == ECONNRESET ? -ECONNRESET : -EPIPE;
        }
        p += (size_t)r; n -= (size_t)r;
    }
    return 0;
}

static int tcp_connect(const char *host, int port, int timeout_ms, int *out) {
    char ps[16];
    if (port <= 0 || port > 65535) return -EINVAL;
    snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints; memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_NUMERICSERV;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -EHOSTUNREACH;  /* DNS may block; use numeric hosts */
    int64_t deadline = now_ms() + timeout_ms;
    int rc = -ECONNREFUSED;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        int fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) { rc = -errno; continue; }
        int cr = connect(fd, a->ai_addr, a->ai_addrlen);
        if (cr < 0 && errno == EINPROGRESS) {
            cr = wait_fd(fd, POLLOUT, deadline);
            if (cr == 0) {
                int se = 0; socklen_t sl = sizeof se;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &se, &sl) < 0) cr = -errno;
                else cr = se ? -se : 0;
            }
        } else if (cr < 0) cr = -errno;
        if (cr == 0) {
            int one = 1;
            if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) < 0) { rc = -errno; close(fd); continue; }
            *out = fd; freeaddrinfo(res); return 0;
        }
        rc = cr; close(fd);
    }
    freeaddrinfo(res);
    return rc;
}

/* ---------- error mapping ---------- */
static void set_err(mongo_conn *c, int code, const char *msg, size_t n) {
    c->errcode = code;
    if (n >= sizeof c->errmsg) n = sizeof c->errmsg - 1;
    if (msg) memcpy(c->errmsg, msg, n); else n = 0;
    c->errmsg[n] = 0;
}
static int map_code(int code) {
    switch (code) {
    case 11000: case 11001: case 12582: return -EEXIST;
    case 18: case 334: return -EACCES;    /* AuthenticationFailed / MechanismUnavailable */
    case 13: return -EPERM;               /* Unauthorized */
    default: return -EIO;
    }
}
/* Examine a (validated) reply: ok field, writeErrors, writeConcernError. 0 or negative. */
static int check_reply(mongo_conn *c, const uint8_t *doc, size_t len) {
    bson_iter it; double ok = 0;
    c->errcode = 0; c->errmsg[0] = 0;
    if (bson_find(doc, len, "ok", &it) != 1 || bson_iter_as_double(&it, &ok)) return -EPROTO;
    if (ok != 1.0) {
        int64_t code = 0; str_t m = {0};
        if (bson_find(doc, len, "code", &it) == 1) bson_iter_as_int64(&it, &code);
        if (bson_find(doc, len, "errmsg", &it) == 1 && bson_iter_utf8(&it, &m) == 0) set_err(c, (int)code, m.p, m.n);
        else set_err(c, (int)code, NULL, 0);
        return map_code((int)code);
    }
    if (bson_find(doc, len, "writeErrors.0", &it) == 1) {
        const uint8_t *ed; size_t el; int64_t code = 0; str_t m = {0};
        if (bson_iter_doc(&it, &ed, &el) == 0) {
            if (bson_find(ed, el, "code", &it) == 1) bson_iter_as_int64(&it, &code);
            if (bson_find(ed, el, "errmsg", &it) == 1 && bson_iter_utf8(&it, &m) == 0) set_err(c, (int)code, m.p, m.n);
            else set_err(c, (int)code, NULL, 0);
        }
        return map_code((int)code);
    }
    if (bson_find(doc, len, "writeConcernError", &it) == 1) { set_err(c, 64, "writeConcernError", 17); return -EIO; }
    return 0;
}

/* ---------- OP_MSG round trip ----------
 * Sends cmd (+ $db) [+ kind-1 section] and receives the reply; rdoc/rlen point into c->rx
 * (valid until the next call). Any transport/protocol error drops the connection. */
static int roundtrip(mongo_conn *c, const char *db, const uint8_t *cmd, size_t cmdlen,
                     const char *seq, const uint8_t *sdocs, size_t slen,
                     const uint8_t **rdoc, size_t *rlen) {
    if (c->fd < 0) return -EPIPE;
    if (cmdlen < 5 || (db && strlen(db) > 255)) return -EINVAL;
    size_t dbl = db ? strlen(db) : 0;
    size_t seql = seq ? strlen(seq) : 0;
    /* $db element = type(1) + "$db\0"(4) + int32 len(4) + db + NUL(1) = 10 + dbl */
    size_t total = MSG_HDR + 4 + 1 + (cmdlen + (db ? 10 + dbl : 0));
    if (seq) total += 1 + 4 + seql + 1 + slen;
    if (total > c->max_msg || total > HARD_MAX_MSG) return -E2BIG;

    buf_reset(&c->tx);
    int rc = buf_reserve(&c->tx, total);
    if (rc) return rc;
    uint8_t *w = c->tx.p;
    uint32_t id = ++c->reqid ? c->reqid : (c->reqid = 1);
    wr32(w, (uint32_t)total); wr32(w + 4, id); wr32(w + 8, 0); wr32(w + 12, OP_MSG);
    wr32(w + 16, 0);                        /* flagBits */
    w += 20; *w++ = 0;                      /* kind 0 */
    uint8_t *docstart = w;
    memcpy(w, cmd, cmdlen - 1); w += cmdlen - 1;
    if (db) {
        *w++ = BSON_T_UTF8; memcpy(w, "$db", 4); w += 4;
        wr32(w, (uint32_t)(dbl + 1)); w += 4; memcpy(w, db, dbl + 1); w += dbl + 1;
    }
    *w++ = 0;
    wr32(docstart, (uint32_t)(w - docstart));
    if (seq) {
        *w++ = 1;
        wr32(w, (uint32_t)(4 + seql + 1 + slen)); w += 4;
        memcpy(w, seq, seql + 1); w += seql + 1;
        if (slen) memcpy(w, sdocs, slen);
        w += slen;
    }
    if ((size_t)(w - c->tx.p) != total) { return -EIO; }   /* internal invariant; connection still sane */
    c->tx.len = total;

    int64_t deadline = now_ms() + c->timeout_ms;
    rc = send_all(c, c->tx.p, c->tx.len, deadline);
    if (rc) goto drop;
    uint8_t h[MSG_HDR];
    if ((rc = recv_all(c, h, sizeof h, deadline))) goto drop;
    uint32_t rl = rd32(h), rid = rd32(h + 8), op = rd32(h + 12);
    if (rl < MIN_REPLY || rl > c->max_msg || rl > HARD_MAX_MSG || op != OP_MSG || rid != id) { rc = -EPROTO; goto drop; }
    buf_reset(&c->rx);
    if ((rc = buf_reserve(&c->rx, rl - MSG_HDR))) goto drop;
    if ((rc = recv_all(c, c->rx.p, rl - MSG_HDR, deadline))) goto drop;
    c->rx.len = rl - MSG_HDR;
    const uint8_t *r = c->rx.p;
    uint32_t flags = rd32(r);
    if ((flags & 0xFFFF) != 0) { rc = -EPROTO; goto drop; }   /* checksum / moreToCome / unknown required bits */
    if (r[4] != 0) { rc = -EPROTO; goto drop; }               /* expect kind-0 body first */
    size_t dl = c->rx.len - 5;
    if (dl < 5 || rd32(r + 5) > dl) { rc = -EPROTO; goto drop; }
    dl = rd32(r + 5);
    if (bson_validate(r + 5, dl)) { rc = -EPROTO; goto drop; }
    /* trailing sections must be well-formed kind-1 (size covers itself + identifier cstring) */
    for (size_t off = 5 + dl; off < c->rx.len;) {
        if (r[off] != 1 || c->rx.len - off < 6) { rc = -EPROTO; goto drop; }
        uint32_t sz = rd32(r + off + 1);
        if (sz < 5 || sz > c->rx.len - off - 1 || !memchr(r + off + 5, 0, sz - 4)) { rc = -EPROTO; goto drop; }
        off += 1 + (size_t)sz;
    }
    *rdoc = r + 5; *rlen = dl;
    return 0;
drop:
    conn_drop(c);
    return rc == -ETIMEDOUT ? -ETIMEDOUT : (rc == -EPROTO || rc == -ENOMEM ? rc : (rc == -ECONNRESET ? -ECONNRESET : -EPIPE));
}

/* roundtrip + ok checking */
static int run(mongo_conn *c, const char *db, const bson_t *cmd, const char *seq,
               const uint8_t *sd, size_t sl, const uint8_t **rdoc, size_t *rlen) {
    if (cmd->err) return cmd->err;
    if (cmd->depth >= 0) return -EINVAL;     /* not finished */
    int rc = roundtrip(c, db, cmd->b.p, cmd->b.len, seq, sd, sl, rdoc, rlen);
    if (rc) return rc;
    return check_reply(c, *rdoc, *rlen);
}

/* ---------- handshake & auth ---------- */
static int do_hello(mongo_conn *c) {
    bson_t d; bson_init(&d);
    bson_append_int32(&d, "hello", 1);
    bson_append_bool(&d, "helloOk", 1);
    bson_append_doc_begin(&d, "client");
      bson_append_doc_begin(&d, "application"); bson_append_cstr(&d, "name", "siemd"); bson_append_doc_end(&d);
      bson_append_doc_begin(&d, "driver"); bson_append_cstr(&d, "name", "siem-c"); bson_append_cstr(&d, "version", "1.0"); bson_append_doc_end(&d);
      bson_append_doc_begin(&d, "os"); bson_append_cstr(&d, "type", "Linux"); bson_append_doc_end(&d);
    bson_append_doc_end(&d);
    int rc = bson_finish(&d);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, "admin", &d, NULL, NULL, 0, &r, &rl);
    bson_free(&d);
    if (rc) return rc;
    bson_iter it; int64_t v;
    if (bson_find(r, rl, "maxWireVersion", &it) != 1 || bson_iter_as_int64(&it, &v) || v < 6) return -EPROTONOSUPPORT;
    if (bson_find(r, rl, "maxMessageSizeBytes", &it) == 1 && bson_iter_as_int64(&it, &v) == 0 && v >= 1024) {
        c->max_msg = v > (int64_t)HARD_MAX_MSG ? HARD_MAX_MSG : (size_t)v;
    }
    return 0;
}

/* run a sasl command and extract conversationId/payload/done from the (validated) reply */
static int sasl_exchange(mongo_conn *c, bson_t *cmd, const char *adb, int32_t *conv,
                         buf_t *payload, int *done) {
    const uint8_t *r; size_t rl;
    int rc = bson_finish(cmd);
    if (!rc) rc = run(c, adb, cmd, NULL, NULL, 0, &r, &rl);
    if (rc) return rc;
    bson_iter it; uint8_t st; const uint8_t *pp; size_t pn; int d = 0;
    if (bson_find(r, rl, "conversationId", &it) != 1 || bson_iter_int32(&it, conv)) return -EPROTO;
    if (bson_find(r, rl, "payload", &it) != 1 || bson_iter_binary(&it, &st, &pp, &pn)) return -EPROTO;
    if (bson_find(r, rl, "done", &it) != 1 || bson_iter_bool(&it, &d)) return -EPROTO;
    *done = d;
    buf_reset(payload);
    return buf_append(payload, pp, pn);
}

static int do_auth(mongo_conn *c) {
    const char *adb = c->authdb ? c->authdb : "admin";
    scram_ctx sc; buf_t msg = {0}, pl = {0};
    int rc = scram_start(&sc, c->user, NULL, &msg);
    if (rc) goto out;
    bson_t d; int32_t conv = 0; int done = 0;

    bson_init(&d);
    bson_append_int32(&d, "saslStart", 1);
    bson_append_cstr(&d, "mechanism", "SCRAM-SHA-256");
    bson_append_binary(&d, "payload", 0, msg.p, msg.len);
    bson_append_doc_begin(&d, "options"); bson_append_bool(&d, "skipEmptyExchange", 1); bson_append_doc_end(&d);
    rc = sasl_exchange(c, &d, adb, &conv, &pl, &done);
    bson_free(&d);
    if (rc) goto out;
    if (done) { rc = -EPROTO; goto out; }

    buf_reset(&msg);
    rc = scram_step(&sc, c->pass, pl.p, pl.len, &msg);
    if (rc) goto out;
    bson_init(&d);
    bson_append_int32(&d, "saslContinue", 1);
    bson_append_int32(&d, "conversationId", conv);
    bson_append_binary(&d, "payload", 0, msg.p, msg.len);
    rc = sasl_exchange(c, &d, adb, &conv, &pl, &done);
    bson_free(&d);
    if (rc) goto out;
    rc = scram_finish(&sc, pl.p, pl.len);       /* mutual auth: fails unless server proves knowledge */
    if (rc) goto out;
    for (int i = 0; !done && i < 3; i++) {      /* servers w/o skipEmptyExchange need one empty round */
        bson_init(&d);
        bson_append_int32(&d, "saslContinue", 1);
        bson_append_int32(&d, "conversationId", conv);
        bson_append_binary(&d, "payload", 0, "", 0);
        rc = sasl_exchange(c, &d, adb, &conv, &pl, &done);
        bson_free(&d);
        if (rc) goto out;
    }
    if (!done) rc = -EPROTO;
out:
    scram_clear(&sc); secure_zero(msg.p, msg.cap); buf_free(&msg); buf_free(&pl);
    if (rc == -EPROTO || rc == -EACCES) { /* keep as is */ }
    return rc;
}

static int conn_open(mongo_conn *c) {
    conn_drop(c);
    c->max_msg = DEF_MAX_MSG; c->errcode = 0; c->errmsg[0] = 0;
    int rc = tcp_connect(c->host, c->port, c->timeout_ms, &c->fd);
    if (rc) { c->fd = -1; return rc; }
    if ((rc = do_hello(c))) goto fail;
    if (c->user && *c->user) { if ((rc = do_auth(c))) goto fail; }
    return 0;
fail:
    conn_drop(c);
    return rc;
}

static char *dupz(const char *s) { return s ? strdup(s) : NULL; }
static void wipe_free(char *s) { if (s) { secure_zero(s, strlen(s)); free(s); } }

int mongo_connect(const mongo_cfg *cfg, mongo_conn **out) {
    if (!cfg || !out || !cfg->host || !cfg->db || !*cfg->db) return -EINVAL;
    *out = NULL;
    mongo_conn *c = calloc(1, sizeof *c);
    if (!c) return -ENOMEM;
    c->fd = -1;
    c->port = cfg->port; c->timeout_ms = cfg->timeout_ms > 0 ? cfg->timeout_ms : DEF_TIMEOUT;
    c->host = dupz(cfg->host); c->db = dupz(cfg->db);
    c->user = dupz(cfg->user); c->pass = dupz(cfg->pass); c->authdb = dupz(cfg->authdb);
    if (!c->host || !c->db || (cfg->user && !c->user) || (cfg->pass && !c->pass) || (cfg->authdb && !c->authdb)) {
        mongo_close(c); return -ENOMEM;
    }
    if (c->user && *c->user && !c->pass) { mongo_close(c); return -EINVAL; }
    int rc = conn_open(c);
    if (rc) { mongo_close(c); return rc; }
    *out = c;
    return 0;
}

int mongo_reconnect(mongo_conn *c) { return c ? conn_open(c) : -EINVAL; }
int mongo_is_open(const mongo_conn *c) { return c && c->fd >= 0; }

void mongo_close(mongo_conn *c) {
    if (!c) return;
    conn_drop(c);
    free(c->host); free(c->db); free(c->user); free(c->authdb); wipe_free(c->pass);
    buf_free(&c->tx); buf_free(&c->rx);
    free(c);
}

const char *mongo_last_error(const mongo_conn *c) { return c ? c->errmsg : ""; }
int mongo_last_code(const mongo_conn *c) { return c ? c->errcode : 0; }

/* ---------- commands ---------- */
static inline int doc_ok(const bson_t *d) { return d && d->err == 0 && d->depth < 0; }
static int coll_ok(const char *s) { return s && *s && strlen(s) < 120 && !strchr(s, '$'); }

int mongo_command(mongo_conn *c, const bson_t *cmd, buf_t *reply) {
    if (!c || !cmd || !reply || !doc_ok(cmd)) return -EINVAL;
    bson_iter it;
    const char *db = bson_find(cmd->b.p, cmd->b.len, "$db", &it) == 1 ? NULL : c->db;
    const uint8_t *r; size_t rl;
    int rc = roundtrip(c, db, cmd->b.p, cmd->b.len, NULL, NULL, 0, &r, &rl);
    if (rc) return rc;
    buf_reset(reply);
    int ar = buf_append(reply, r, rl);
    if (ar) return ar;
    return check_reply(c, r, rl);
}

int mongo_insert_one(mongo_conn *c, const char *coll, const bson_t *doc) {
    if (!c || !coll_ok(coll) || !doc_ok(doc)) return -EINVAL;
    bson_t cmd; bson_init(&cmd);
    bson_append_cstr(&cmd, "insert", coll);
    bson_append_bool(&cmd, "ordered", 1);
    int rc = bson_finish(&cmd);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, c->db, &cmd, "documents", doc->b.p, doc->b.len, &r, &rl);
    bson_free(&cmd);
    return rc;
}

static inline int errs_fill(int *e, int from, int to, int rc) {
    if (e) for (int i = from; i < to; i++) e[i] = rc;
    return rc;
}
/* M12 I3: one ordered:false insert reply → per-doc results in e[0..cnt). 0 = parsed (e filled, 0 or -errno per doc);
 * <0 = the whole chunk failed (ok:0, writeConcernError, or a reply that does not account for every doc). */
static int chunk_errs(mongo_conn *c, const uint8_t *r, size_t rl, int *e, int cnt) {
    bson_iter it, ai;
    double ok = 0;
    int64_t nins = -1;
    int rc = check_reply(c, r, rl);   /* ok/errmsg bookkeeping; its writeErrors.0 verdict is refined below */
    if (bson_find(r, rl, "ok", &it) != 1 || bson_iter_as_double(&it, &ok) || ok != 1.0) return rc ? rc : -EPROTO;
    if (bson_find(r, rl, "writeConcernError", &it) == 1) { set_err(c, 64, "writeConcernError", 17); return -EIO; }
    if (bson_find(r, rl, "n", &it) != 1 || bson_iter_as_int64(&it, &nins) || nins < 0 || nins > cnt) return -EPROTO;
    errs_fill(e, 0, cnt, 0);
    int64_t nerr = 0;
    if (bson_find(r, rl, "writeErrors", &it) == 1) {
        const uint8_t *ad; size_t al;
        if (bson_iter_doc(&it, &ad, &al) || bson_iter_init(&ai, ad, al)) return -EPROTO;
        int k;
        while ((k = bson_iter_next(&ai)) > 0) {
            const uint8_t *ed; size_t el; bson_iter x; int64_t idx = -1, code = 0;
            if (bson_iter_doc(&ai, &ed, &el) || bson_find(ed, el, "index", &x) != 1 || bson_iter_as_int64(&x, &idx)) return -EPROTO;
            if (idx < 0 || idx >= cnt || e[idx]) return -EPROTO;   /* hostile/garbled: never ack a doc we cannot place */
            if (bson_find(ed, el, "code", &x) == 1) (void)bson_iter_as_int64(&x, &code);
            e[idx] = map_code((int)code);
            nerr++;
        }
        if (k < 0) return -EPROTO;
    }
    return nins + nerr == cnt ? 0 : -EPROTO;
}

/* One ordered:false insert per chunk; chunks split at 100000 docs / max_msg. A write error on any doc is
 * remembered (first one wins) but the remaining chunks are still sent; transport errors return at once.
 * errs (nullable): per-doc result, 0 = inserted, else the doc's (or its chunk's) -errno; every entry is set. */
int mongo_insert_many_ex(mongo_conn *c, const char *coll, const bson_t *const *docs, int n, int *errs) {
    if (!c || !coll_ok(coll) || n < 0 || (n > 0 && !docs)) return errs_fill(errs, 0, n > 0 ? n : 0, -EINVAL);
    for (int i = 0; i < n; i++) if (!doc_ok(docs[i])) return errs_fill(errs, 0, n, -EINVAL);
    size_t room = c->max_msg < HARD_MAX_MSG ? c->max_msg : HARD_MAX_MSG;
    room = room > 4096 ? room - 4096 : 0;      /* header, command doc, $db, section framing */
    buf_t sb = {0};
    int first_err = 0;
    for (int i = 0; i < n;) {
        buf_reset(&sb);
        int j = i;
        while (j < n && j - i < 100000 && (j == i || sb.len + docs[j]->b.len <= room)) {
            int rc = buf_append(&sb, docs[j]->b.p, docs[j]->b.len);
            if (rc) { buf_free(&sb); errs_fill(errs, i, n, rc); return rc; }
            j++;
        }
        bson_t cmd; bson_init(&cmd);
        bson_append_cstr(&cmd, "insert", coll);
        bson_append_bool(&cmd, "ordered", 0);
        int rc = bson_finish(&cmd);
        const uint8_t *r; size_t rl;
        if (!rc) rc = roundtrip(c, c->db, cmd.b.p, cmd.b.len, "documents", sb.p, sb.len, &r, &rl);
        if (!rc) rc = errs ? chunk_errs(c, r, rl, errs + i, j - i) : check_reply(c, r, rl);
        bson_free(&cmd);
        if (rc) errs_fill(errs, i, j, rc);
        if (rc && !mongo_is_open(c)) { buf_free(&sb); errs_fill(errs, j, n, rc); return rc; }
        if (!rc && errs) for (int k = i; k < j && !first_err; k++) first_err = errs[k];
        if (rc && !first_err) first_err = rc;
        i = j;
    }
    buf_free(&sb);
    return first_err;
}

int mongo_insert_many(mongo_conn *c, const char *coll, const bson_t *const *docs, int n) {
    return mongo_insert_many_ex(c, coll, docs, n, NULL);
}

static int single_write(mongo_conn *c, const char *cmdname, const char *seq, const char *coll,
                        const bson_t *spec, const char *count_field, int64_t *nout) {
    bson_t cmd; bson_init(&cmd);
    bson_append_cstr(&cmd, cmdname, coll);
    bson_append_bool(&cmd, "ordered", 1);
    int rc = bson_finish(&cmd);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, c->db, &cmd, seq, spec->b.p, spec->b.len, &r, &rl);
    bson_free(&cmd);
    if (rc) return rc;
    bson_iter it; int64_t n = 0;
    if (bson_find(r, rl, count_field, &it) != 1 || bson_iter_as_int64(&it, &n)) return -EPROTO;
    if (nout) { *nout = n; return 0; }
    return n > 0 ? 0 : -ENOENT;
}

int mongo_find(mongo_conn *c, const char *coll, const bson_t *filter, const bson_t *sort,
               int64_t limit, mongo_doc_cb cb, void *ud) {
    return mongo_find_ex(c, coll, filter, sort, NULL, limit, 0, cb, ud);
}

static int delete_lim(mongo_conn *c, const char *coll, const bson_t *filter, int32_t limit, int64_t *nout) {
    if (!c || !coll_ok(coll) || !doc_ok(filter)) return -EINVAL;
    bson_t s; bson_init(&s);
    bson_append_raw_doc(&s, "q", BSON_T_DOC, filter->b.p, filter->b.len);
    bson_append_int32(&s, "limit", limit);
    int rc = bson_finish(&s);
    if (!rc) rc = single_write(c, "delete", "deletes", coll, &s, "n", nout);
    bson_free(&s);
    return rc;
}

int mongo_delete_one(mongo_conn *c, const char *coll, const bson_t *filter) {
    return delete_lim(c, coll, filter, 1, NULL);
}

int mongo_delete_many(mongo_conn *c, const char *coll, const bson_t *filter, int64_t *deleted) {
    if (!deleted) return -EINVAL;
    return delete_lim(c, coll, filter, 0, deleted);
}

int mongo_update_one(mongo_conn *c, const char *coll, const bson_t *filter, const bson_t *update) {
    if (!c || !coll_ok(coll) || !doc_ok(filter) || !doc_ok(update)) return -EINVAL;
    bson_t s; bson_init(&s);
    bson_append_raw_doc(&s, "q", BSON_T_DOC, filter->b.p, filter->b.len);
    bson_append_raw_doc(&s, "u", BSON_T_DOC, update->b.p, update->b.len);
    bson_append_bool(&s, "multi", 0);
    int rc = bson_finish(&s);
    if (!rc) rc = single_write(c, "update", "updates", coll, &s, "n", NULL);
    bson_free(&s);
    return rc;
}

int mongo_create_index(mongo_conn *c, const char *coll, const bson_t *keys, const char *name, int unique) {
    return mongo_create_index_partial(c, coll, keys, name, unique, NULL);
}

int mongo_create_index_partial(mongo_conn *c, const char *coll, const bson_t *keys, const char *name, int unique,
                               const bson_t *partial) {
    if (!c || !coll_ok(coll) || !doc_ok(keys) || !name || !*name || (partial && !doc_ok(partial))) return -EINVAL;
    bson_t cmd; bson_init(&cmd);
    bson_append_cstr(&cmd, "createIndexes", coll);
    bson_append_array_begin(&cmd, "indexes");
      bson_append_doc_begin(&cmd, "0");
        bson_append_raw_doc(&cmd, "key", BSON_T_DOC, keys->b.p, keys->b.len);
        bson_append_cstr(&cmd, "name", name);
        if (unique) bson_append_bool(&cmd, "unique", 1);
        if (partial) bson_append_raw_doc(&cmd, "partialFilterExpression", BSON_T_DOC, partial->b.p, partial->b.len);
      bson_append_doc_end(&cmd);
    bson_append_array_end(&cmd);
    int rc = bson_finish(&cmd);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, c->db, &cmd, NULL, NULL, 0, &r, &rl);
    bson_free(&cmd);
    return rc;
}

/* Deliver the docs of cursor.<field> (validated array of docs); returns 1 if cb asked to stop. */
static int deliver(const uint8_t *r, size_t rl, const char *path, int64_t *left, mongo_doc_cb cb, void *ud, int *stop) {
    bson_iter it;
    int rc = bson_find(r, rl, path, &it);
    if (rc != 1) return -EPROTO;
    const uint8_t *a; size_t al;
    if (bson_iter_doc(&it, &a, &al) || it.type != BSON_T_ARRAY) return -EPROTO;
    bson_iter ai;
    if (bson_iter_init(&ai, a, al)) return -EPROTO;
    while ((rc = bson_iter_next(&ai)) > 0) {
        if (ai.type != BSON_T_DOC) return -EPROTO;
        if (*left == 0) { *stop = 1; return 0; }
        if (cb(ai.val, ai.val_len, ud)) { *stop = 1; return 0; }
        if (*left > 0) (*left)--;
    }
    return rc < 0 ? -EPROTO : 0;
}

static int kill_cursor(mongo_conn *c, const char *coll, int64_t id) {
    bson_t k; bson_init(&k);
    bson_append_cstr(&k, "killCursors", coll);
    bson_append_array_begin(&k, "cursors"); bson_append_int64(&k, "0", id); bson_append_array_end(&k);
    int rc = bson_finish(&k);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, c->db, &k, NULL, NULL, 0, &r, &rl);
    bson_free(&k);
    return rc;
}

static int drain(mongo_conn *c, const char *coll, const uint8_t *r, size_t rl, int64_t limit, mongo_doc_cb cb, void *ud);

int mongo_find_ex(mongo_conn *c, const char *coll, const bson_t *filter, const bson_t *sort, const bson_t *proj,
               int64_t limit, int max_time_ms, mongo_doc_cb cb, void *ud) {
    if (!c || !coll_ok(coll) || !cb || (filter && !doc_ok(filter)) || (sort && !doc_ok(sort)) || (proj && !doc_ok(proj)) || max_time_ms < 0) return -EINVAL;
    static const uint8_t empty[5] = {5, 0, 0, 0, 0};
    bson_t cmd; bson_init(&cmd);
    bson_append_cstr(&cmd, "find", coll);
    if (filter) bson_append_raw_doc(&cmd, "filter", BSON_T_DOC, filter->b.p, filter->b.len);
    else bson_append_raw_doc(&cmd, "filter", BSON_T_DOC, empty, 5);
    if (sort) bson_append_raw_doc(&cmd, "sort", BSON_T_DOC, sort->b.p, sort->b.len);
    if (proj) bson_append_raw_doc(&cmd, "projection", BSON_T_DOC, proj->b.p, proj->b.len);
    if (limit > 0) bson_append_int64(&cmd, "limit", limit);
    if (max_time_ms > 0) bson_append_int32(&cmd, "maxTimeMS", max_time_ms);
    int rc = bson_finish(&cmd);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, c->db, &cmd, NULL, NULL, 0, &r, &rl);
    bson_free(&cmd);
    return rc ? rc : drain(c, coll, r, rl, limit, cb, ud);
}

/* Walks a cursor reply (firstBatch, then getMore) through cb; kills the cursor when stopping early. */
static int drain(mongo_conn *c, const char *coll, const uint8_t *r, size_t rl, int64_t limit, mongo_doc_cb cb, void *ud) {
    int rc;
    int64_t left = limit > 0 ? limit : -1;
    const char *path = "cursor.firstBatch";
    for (;;) {
        bson_iter it; int64_t id = 0; int stop = 0;
        if (bson_find(r, rl, "cursor.id", &it) != 1 || bson_iter_int64(&it, &id)) return -EPROTO;
        /* The reply lives in c->rx, which the callback must not outlive; no mongo calls from cb. */
        rc = deliver(r, rl, path, &left, cb, ud, &stop);
        if (rc) { if (id) kill_cursor(c, coll, id); return rc; }
        if (id == 0) return 0;
        if (stop || left == 0) { int kr = kill_cursor(c, coll, id); return kr == -EPIPE || kr == -ECONNRESET || kr == -ETIMEDOUT ? kr : 0; }
        bson_t g; bson_init(&g);
        bson_append_int64(&g, "getMore", id);
        bson_append_cstr(&g, "collection", coll);
        rc = bson_finish(&g);
        if (!rc) rc = run(c, c->db, &g, NULL, NULL, 0, &r, &rl);
        bson_free(&g);
        if (rc) return rc;
        path = "cursor.nextBatch";
    }
}

int mongo_aggregate(mongo_conn *c, const char *coll, const bson_t *pipeline, int max_time_ms, mongo_doc_cb cb, void *ud) {
    if (!c || !coll_ok(coll) || !cb || !doc_ok(pipeline) || max_time_ms < 0) return -EINVAL;
    static const uint8_t empty[5] = {5, 0, 0, 0, 0};
    bson_t cmd; bson_init(&cmd);
    bson_append_cstr(&cmd, "aggregate", coll);
    bson_append_raw_doc(&cmd, "pipeline", BSON_T_ARRAY, pipeline->b.p, pipeline->b.len);
    bson_append_raw_doc(&cmd, "cursor", BSON_T_DOC, empty, 5);
    if (max_time_ms > 0) bson_append_int32(&cmd, "maxTimeMS", max_time_ms);
    int rc = bson_finish(&cmd);
    const uint8_t *r; size_t rl;
    if (!rc) rc = run(c, c->db, &cmd, NULL, NULL, 0, &r, &rl);
    bson_free(&cmd);
    return rc ? rc : drain(c, coll, r, rl, -1, cb, ud);
}
