/* nginxlog.c — M16 D72: nginx access log listener for siem-collector. OWNER: crew-2.
 * One thread: poll(socket, stop pipe) → at most NGINXLOG_BATCH datagrams per wakeup → cred / size / rate / header
 * checks → hook_ingest_local() (same token cache, category, alert_on_hit, D59 batch and event shape as POST
 * /hook/<token>; src_ip "unix:nginx"). The thread owns its Mongo connection, its D59 batch and D13 hit counters
 * (hook.c keeps those per thread). Nothing here logs line text or token characters. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nginxlog.h"
#include "hook.h"
#include "http.h"
#include "net.h"
#include "token.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define NL_LOG_MS   60000
#define NL_MAX_FDS  8   /* room for SCM_RIGHTS a hostile sender attaches, so we can close them */

/* ------------------------------------------------------------------ header parser */

static inline int is_digit(char c) { return c >= '0' && c <= '9'; }
static inline int two_digits(const char *p, int max) {
    if (!is_digit(p[0]) || !is_digit(p[1])) return 0;
    return (p[0] - '0') * 10 + (p[1] - '0') <= max;
}

int nginxlog_parse(const char *dg, size_t n, str_t *body) {
    static const char MON[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    static const char TAG[] = "nginx: ";
    if (!dg || !body || n > NGINXLOG_MAX_DGRAM || n < 3 || dg[0] != '<') return 0;
    size_t i = 1;
    unsigned pri = 0;
    while (i < n && i <= 4 && is_digit(dg[i])) pri = pri * 10 + (unsigned)(dg[i++] - '0');
    size_t nd = i - 1;
    if (nd < 1 || nd > 3 || (nd > 1 && dg[1] == '0') || pri > 191 || i >= n || dg[i] != '>') return 0;
    i++;
    /* "Mmm dd hh:mm:ss " = 16 bytes, then the tag and at least '{'. */
    if (n - i < 16 + sizeof TAG - 1 + 1) return 0;
    const char *t = dg + i;
    int mon_ok = 0;
    for (int m = 0; m < 12; m++) if (!memcmp(t, MON + 3 * m, 3)) { mon_ok = 1; break; }
    if (!mon_ok || t[3] != ' ') return 0;
    int day;
    if (t[4] == ' ' && is_digit(t[5])) day = t[5] - '0';
    else if (is_digit(t[4]) && is_digit(t[5])) day = (t[4] - '0') * 10 + (t[5] - '0');
    else return 0;
    if (day < 1 || day > 31 || t[6] != ' ') return 0;
    if (!two_digits(t + 7, 23) || t[9] != ':' || !two_digits(t + 10, 59) || t[12] != ':' || !two_digits(t + 13, 60) || t[15] != ' ')
        return 0;
    i += 16;
    if (memcmp(dg + i, TAG, sizeof TAG - 1) != 0) return 0;
    i += sizeof TAG - 1;
    if (dg[i] != '{') return 0;
    body->p = dg + i;
    body->n = n - i;
    return 1;
}

/* ------------------------------------------------------------------ socket */

#define ERRF(...) do { if (err && errsz) snprintf(err, errsz, __VA_ARGS__); } while (0)

/* SCM_RIGHTS are refused by the kernel when it knows SO_PASSRIGHTS (Linux 6.16+); older kernels deliver them and
 * recv_one closes them. The value is the asm-generic one, so it is only assumed where that table applies. */
#ifndef SO_PASSRIGHTS
#if defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || defined(__riscv) || defined(__arm__)
#define SO_PASSRIGHTS 83
#endif
#endif

/* Closes any fds in m's SCM_RIGHTS; 1 if m carried anything but one well-formed SCM_CREDENTIALS (then *uc unset). */
static int ctl_scan(struct msghdr *m, struct ucred *uc, int *have_cred) {
    int bad = (m->msg_flags & MSG_CTRUNC) != 0;
    *have_cred = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
        if (c->cmsg_level != SOL_SOCKET) { bad = 1; continue; }
        if (c->cmsg_type == SCM_RIGHTS) {   /* never wanted: close whatever arrived */
            size_t nb = c->cmsg_len > CMSG_LEN(0) ? c->cmsg_len - CMSG_LEN(0) : 0;
            for (size_t k = 0; k + sizeof(int) <= nb; k += sizeof(int)) { int x; memcpy(&x, CMSG_DATA(c) + k, sizeof x); if (x >= 0) close(x); }
            bad = 1;
        } else if (c->cmsg_type == SCM_CREDENTIALS && c->cmsg_len == CMSG_LEN(sizeof *uc) && !*have_cred) {
            memcpy(uc, CMSG_DATA(c), sizeof *uc);
            *have_cred = 1;
        } else bad = 1;
    }
    return bad;
}

typedef union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int) * NL_MAX_FDS)]; } nl_ctl;

/* 0 = nobody is bound at path (ECONNREFUSED: a stale socket file); -EADDRINUSE = a live listener; else -errno. */
static int probe_live(const struct sockaddr_un *sa) {
    int p = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (p < 0) return -errno;
    int rc = connect(p, (const struct sockaddr *)sa, sizeof *sa) == 0 ? -EADDRINUSE : errno == ECONNREFUSED ? 0 : -errno;
    close(p);
    return rc;
}

/* Proves that the inode behind the O_PATH fd o is the socket s is bound to: a nonce sent through /proc/self/fd/<o>
 * must arrive on s. 0, -ESTALE (something else is there), or -errno. Runs before the socket is opened up (0666). */
static int same_socket(int s, int o) {
    struct sockaddr_un pa;
    memset(&pa, 0, sizeof pa);
    pa.sun_family = AF_UNIX;
    int pn = snprintf(pa.sun_path, sizeof pa.sun_path, "/proc/self/fd/%d", o);
    if (pn < 0 || (size_t)pn >= sizeof pa.sun_path) return -ENAMETOOLONG;
    uint8_t nonce[16], got[sizeof nonce + 1];
    ssize_t r;
    do r = getrandom(nonce, sizeof nonce, 0); while (r < 0 && errno == EINTR);
    if (r != (ssize_t)sizeof nonce) return r < 0 ? -errno : -EIO;
    int p = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (p < 0) return -errno;
    int rc = connect(p, (struct sockaddr *)&pa, sizeof pa) != 0 ? -errno
           : send(p, nonce, sizeof nonce, MSG_NOSIGNAL) != (ssize_t)sizeof nonce ? -errno : -ESTALE;
    close(p);
    if (rc == -ECONNREFUSED) rc = -ESTALE;   /* a socket nobody (or someone else) is bound to */
    for (int k = 0; rc == -ESTALE && k < 64; k++) {   /* only our euid (and root) can write to it yet */
        nl_ctl cb;
        struct iovec iov = { got, sizeof got };
        struct msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = cb.b; m.msg_controllen = sizeof cb.b;
        ssize_t n = recvmsg(s, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0) { if (errno == EINTR) continue; break; }
        struct ucred uc;
        int hc;
        (void)ctl_scan(&m, &uc, &hc);
        if (n == (ssize_t)sizeof nonce && !(m.msg_flags & MSG_TRUNC) && !memcmp(got, nonce, sizeof nonce)) rc = 0;
    }
    secure_zero(nonce, sizeof nonce);
    return rc;
}

int nginxlog_open(const char *path, int *fd, dev_t *dev, ino_t *ino, char *err, size_t errsz) {
    struct sockaddr_un sa;
    if (err && errsz) err[0] = '\0';
    if (!path || !fd) { ERRF("no socket path"); return -EINVAL; }
    *fd = -1;
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof sa.sun_path) { ERRF("socket path empty or longer than %zu bytes", sizeof sa.sun_path - 1); return -ENAMETOOLONG; }
    char dir[sizeof sa.sun_path];
    const char *sl = strrchr(path, '/');
    if (!sl) memcpy(dir, ".", 2);
    else if (sl == path) memcpy(dir, "/", 2);
    else { memcpy(dir, path, (size_t)(sl - path)); dir[sl - path] = '\0'; }
    if (sl && sl[1] == '\0') { ERRF("socket path ends in '/'"); return -EINVAL; }
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, len + 1);

    uid_t me = geteuid();
    struct stat st;
    if (lstat(dir, &st) != 0) {
        int e = errno;
        if (e != ENOENT) { ERRF("socket dir %s: %s", dir, strerror(e)); return -e; }
        if (mkdir(dir, 0711) != 0 && errno != EEXIST) { e = errno; ERRF("mkdir %s: %s", dir, strerror(e)); return -e; }
        if (lstat(dir, &st) != 0) { e = errno; ERRF("socket dir %s: %s", dir, strerror(e)); return -e; }
        if (S_ISDIR(st.st_mode) && st.st_uid == me && (st.st_mode & 07777) != 0711 && chmod(dir, 0711) != 0) {   /* umask */
            e = errno; ERRF("chmod 0711 %s: %s", dir, strerror(e)); return -e;
        }
        if (lstat(dir, &st) != 0) { e = errno; ERRF("socket dir %s: %s", dir, strerror(e)); return -e; }
    }
    if (!S_ISDIR(st.st_mode)) { ERRF("socket dir %s is not a directory", dir); return -ENOTDIR; }
    if (st.st_uid != me) { ERRF("socket dir %s is not owned by uid %u", dir, (unsigned)me); return -EPERM; }
    if (st.st_mode & 022) { ERRF("socket dir %s is group/other-writable (mode %04o)", dir, (unsigned)(st.st_mode & 07777)); return -EPERM; }

    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode) || st.st_uid != me) { ERRF("%s exists and is not a socket owned by uid %u; refusing to replace it", path, (unsigned)me); return -EEXIST; }
        int lv = probe_live(&sa);   /* a second collector must not take the socket from the running one */
        if (lv == -EADDRINUSE) { ERRF("%s is in use by a running listener (another siem-collector?); not replacing it", path); return lv; }
        if (lv != 0) { ERRF("probe %s: %s; not replacing it", path, strerror(-lv)); return lv; }
        if (unlink(path) != 0) { int e = errno; ERRF("unlink stale %s: %s", path, strerror(e)); return -e; }
    } else if (errno != ENOENT) { int e = errno; ERRF("%s: %s", path, strerror(e)); return -e; }

    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) { int e = errno; ERRF("socket: %s", strerror(e)); return -e; }
    int one = 1, zero = 0, e = 0;
    if (setsockopt(s, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) != 0) { e = errno; close(s); ERRF("SO_PASSCRED: %s", strerror(e)); return -e; }
#ifdef SO_PASSRIGHTS
    if (setsockopt(s, SOL_SOCKET, SO_PASSRIGHTS, &zero, sizeof zero) != 0 && errno != ENOPROTOOPT && errno != EINVAL) {
        e = errno; close(s); ERRF("SO_PASSRIGHTS: %s", strerror(e)); return -e;
    }
#else
    (void)zero;
#endif
    /* The queue depth of a unix datagram socket is net.unix.max_dgram_qlen (and the sender's SO_SNDBUF), not our
     * SO_RCVBUF, so that is left alone. fchmod before bind: Linux creates the file with this mode & ~umask. */
    if (fchmod(s, 0666) != 0) { e = errno; close(s); ERRF("fchmod socket: %s", strerror(e)); return -e; }
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0) { e = errno; close(s); ERRF("bind %s: %s", path, strerror(e)); return -e; }
    /* No path-based chmod: an O_PATH|O_NOFOLLOW handle, proven to be our socket, is what gets the mode and the
     * dev/ino the shutdown unlink checks. */
    int o = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (o < 0) { e = errno; close(s); ERRF("open %s: %s", path, strerror(e)); return -e; }
    const char *what = "fstat";
    int have = 0;   /* st describes our bound socket */
    if (fstat(o, &st) != 0) e = errno;
    else if (!S_ISSOCK(st.st_mode) || st.st_uid != me) { e = ESTALE; what = "check"; }
    else {   /* prove the inode is ours, then set the mode the umask may have trimmed */
        char pp[32];
        int r = same_socket(s, o);
        have = 1;
        if (r != 0) { e = -r; what = "verify"; have = 0; }
        else if ((st.st_mode & 07777) == 0666) { }
        else if (snprintf(pp, sizeof pp, "/proc/self/fd/%d", o) >= (int)sizeof pp) { e = ENAMETOOLONG; what = "chmod"; }
        else if (fchmodat(AT_FDCWD, pp, 0666, 0) != 0) { e = errno; what = "chmod 0666"; }
        else if (fstat(o, &st) != 0) e = errno;
        else if ((st.st_mode & 07777) != 0666) { e = EPERM; what = "chmod 0666"; }
    }
    close(o);
    if (e) {
        struct stat cur;   /* remove only what we bound, if it is still there */
        if (have && lstat(path, &cur) == 0 && S_ISSOCK(cur.st_mode) && cur.st_dev == st.st_dev && cur.st_ino == st.st_ino) (void)unlink(path);
        close(s);
        ERRF("%s %s: %s", what, path, strerror(e));
        return -e;
    }
    if (dev) *dev = st.st_dev;
    if (ino) *ino = st.st_ino;
    *fd = s;
    return 0;
}

/* ------------------------------------------------------------------ state */

static struct {
    int on, fd, stopfd[2];
    pthread_t thr;
    char path[sizeof ((struct sockaddr_un *)0)->sun_path];
    dev_t dev; ino_t ino;
    char tok[TOKEN_STR_LEN];
    unsigned uids[NGINXLOG_UIDS_MAX]; int uids_n;
    int rate;
    int have_mc; mongo_cfg mc;
} g = { .fd = -1, .stopfd = { -1, -1 } };

static nginxlog_sink_fn g_sink;
static void *g_sink_ud;
void nginxlog_set_sink(nginxlog_sink_fn fn, void *ud) { g_sink = fn; g_sink_ud = ud; }

enum { C_ACC, C_CRED, C_LONG, C_MAL, C_NOWH, C_RATE, C_DB, C_ERR, C_N };
static _Atomic uint64_t g_cnt[C_N];
static uint64_t g_logged[C_N];   /* listener thread only */
static int64_t g_last_log;

void nginxlog_get_stats(nginxlog_stats *o) {
    o->accepted = atomic_load(&g_cnt[C_ACC]); o->cred = atomic_load(&g_cnt[C_CRED]);
    o->too_long = atomic_load(&g_cnt[C_LONG]); o->malformed = atomic_load(&g_cnt[C_MAL]);
    o->no_webhook = atomic_load(&g_cnt[C_NOWH]); o->rate = atomic_load(&g_cnt[C_RATE]);
    o->db = atomic_load(&g_cnt[C_DB]); o->error = atomic_load(&g_cnt[C_ERR]);
}
static inline void cnt(int k) { atomic_fetch_add_explicit(&g_cnt[k], 1, memory_order_relaxed); }

static int64_t mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* At most one line per 60 s, only when something was dropped since the last line (final: whatever is left). */
static void counters_log(int final) {
    int64_t t = mono_us() / 1000;
    if (!final && t - g_last_log < NL_LOG_MS) return;
    uint64_t d[C_N], drops = 0;
    for (int k = 0; k < C_N; k++) { uint64_t v = atomic_load(&g_cnt[k]); d[k] = v - g_logged[k]; if (k != C_ACC) drops += d[k]; }
    if (!drops) return;
    g_last_log = t;
    for (int k = 0; k < C_N; k++) g_logged[k] += d[k];
    siem_log("nginx log: accepted %llu; dropped cred %llu, too_long %llu, malformed %llu, no_webhook %llu, rate %llu, "
             "db %llu, error %llu", (unsigned long long)d[C_ACC], (unsigned long long)d[C_CRED], (unsigned long long)d[C_LONG],
             (unsigned long long)d[C_MAL], (unsigned long long)d[C_NOWH], (unsigned long long)d[C_RATE],
             (unsigned long long)d[C_DB], (unsigned long long)d[C_ERR]);
}

/* ------------------------------------------------------------------ listener thread */

#define NL_BACK_MIN_MS 250    /* database backoff: 250 ms doubling to 5 s, reset by the first success */
#define NL_BACK_MAX_MS 5000

static atomic_int g_stopping;   /* set by nginxlog_stop before the pipe write; checked per datagram */

typedef struct {
    mongo_conn *db;
    int64_t next_try_us; int backoff_ms;   /* mongo_connect retry */
    int64_t until_us; int back_ms;         /* database backoff: lines are dropped (db) until until_us */
    int fl_ok, fl_fail;                    /* outcome of the batch being flushed */
    nl_bucket bk;
    uint8_t buf[NGINXLOG_MAX_DGRAM];
} nl_thr;

static void db_ensure(nl_thr *t) {
    if (!g.have_mc || t->db || mono_us() < t->next_try_us) return;
    mongo_conn *c = NULL;
    int rc = mongo_connect(&g.mc, &c);
    if (rc != 0) {
        if (!t->backoff_ms) siem_log("nginx log: mongo_connect failed (%s); dropping lines (counted as db) and retrying", strerror(-rc));
        t->backoff_ms = t->backoff_ms ? (t->backoff_ms < 15000 ? t->backoff_ms * 2 : 30000) : 1000;
        t->next_try_us = mono_us() + (int64_t)t->backoff_ms * 1000;
        return;
    }
    if (t->backoff_ms) siem_log("nginx log: connected to mongo");
    t->db = c;
    t->backoff_ms = 0;
}

/* One log line per transition: into backoff, and back out of it. */
static void db_failed(nl_thr *t) {
    if (!t->back_ms) siem_log("nginx log: database write failed; dropping lines (counted as db) with backoff up to %d ms", NL_BACK_MAX_MS);
    t->back_ms = t->back_ms ? (t->back_ms < NL_BACK_MAX_MS / 2 ? t->back_ms * 2 : NL_BACK_MAX_MS) : NL_BACK_MIN_MS;
    t->until_us = mono_us() + (int64_t)t->back_ms * 1000;
}
static void db_ok(nl_thr *t) {
    if (t->back_ms) siem_log("nginx log: database writes ok again");
    t->back_ms = 0;
    t->until_us = 0;
}
/* 1 = do not touch the database now: backing off, or (real path) not connected. */
static inline int db_paused(const nl_thr *t, int64_t now) {
    return (t->back_ms && now < t->until_us) || (!g_sink && g.have_mc && !t->db);
}

static void on_done(void *ctx, uint64_t ticket, http_resp *resp) {
    nl_thr *t = ctx;
    (void)ticket;
    int st = resp ? resp->status : 500;
    if (st == 202) { cnt(C_ACC); t->fl_ok++; }
    else if (st == 503) { cnt(C_DB); t->fl_fail++; }
    else cnt(C_ERR);
}

/* Flushes the queued batch; accepted/db are counted per entry by on_done. db NULL fails every entry fast (503)
 * without touching Mongo, and does not move the backoff. */
static void flush_batch(nl_thr *t, mongo_conn *db) {
    t->fl_ok = t->fl_fail = 0;
    hook_batch_flush(db, on_done, t);
    if (!db) return;
    if (t->fl_fail) db_failed(t);
    else if (t->fl_ok) db_ok(t);
}

static void ingest_one(nl_thr *t, str_t body) {
    str_t tok = { g.tok, TOKEN_STR_LEN };
    int st;
    if (g_sink) st = g_sink(g_sink_ud, tok, (const uint8_t *)body.p, body.n);
    else {
        http_resp r = { 0 };
        int rc = hook_ingest_local(t->db, &r, tok, (const uint8_t *)body.p, body.n, NGINXLOG_SRC);
        st = rc < 0 ? -1 : r.status;
        http_resp_free(&r);
        if (rc == HOOK_PENDING) {   /* counted when its batch is flushed */
            hook_batch_bind(1);
            if (hook_batch_full()) flush_batch(t, t->db);
            return;
        }
    }
    if (st == 202) { cnt(C_ACC); db_ok(t); }
    else if (st == 503) { cnt(C_DB); db_failed(t); }
    else cnt(st == 404 ? C_NOWH : C_ERR);
}

static inline int uid_ok(unsigned uid) {
    for (int i = 0; i < g.uids_n; i++) if (g.uids[i] == uid) return 1;
    return 0;
}

/* 1 = socket drained (EAGAIN); 0 = one datagram handled (or EINTR); -1 = receive error (logged). */
static int recv_one(nl_thr *t) {
    nl_ctl cb;
    struct iovec iov = { t->buf, sizeof t->buf };
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &iov; m.msg_iovlen = 1;
    m.msg_control = cb.b; m.msg_controllen = sizeof cb.b;
    ssize_t n = recvmsg(g.fd, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 1;
        if (errno == EINTR) return 0;
        siem_log("nginx log: recvmsg: %s", strerror(errno));
        return -1;
    }
    int have_cred = 0;
    struct ucred uc = { 0, 0, 0 };
    int bad_ctl = ctl_scan(&m, &uc, &have_cred);
    if (bad_ctl || !have_cred || !uid_ok((unsigned)uc.uid)) { cnt(C_CRED); return 0; }
    if (m.msg_flags & MSG_TRUNC) { cnt(C_LONG); return 0; }
    int64_t now = mono_us();
    if (!nl_bucket_take(&t->bk, now)) { cnt(C_RATE); return 0; }
    str_t body;
    if (!nginxlog_parse((const char *)t->buf, (size_t)n, &body)) { cnt(C_MAL); return 0; }
    if (db_paused(t, now)) { cnt(C_DB); return 0; }   /* drained and dropped without touching Mongo */
    ingest_one(t, body);
    return 0;
}

static void *nl_loop(void *arg) {
    nl_thr *t = arg;
    struct pollfd pf[2] = { { .fd = g.fd, .events = POLLIN }, { .fd = g.stopfd[0], .events = POLLIN } };
    nl_bucket_init(&t->bk, g.rate, mono_us());
    db_ensure(t);
    while (!atomic_load(&g_stopping)) {
        int timeout = hook_batch_due(1) ? 1 : 1000;   /* a queued batch: come back soon to honour max_wait */
        int pr = poll(pf, 2, timeout);
        if (pr < 0 && errno != EINTR) { siem_log("nginx log: poll: %s", strerror(errno)); struct timespec z = { 0, 100000000 }; nanosleep(&z, NULL); }
        if (pr > 0 && (pf[1].revents & (POLLIN | POLLHUP | POLLERR))) break;
        db_ensure(t);
        int idle = 1;
        if (pr > 0 && (pf[0].revents & POLLIN)) {
            idle = 0;
            for (int k = 0; k < NGINXLOG_BATCH && !atomic_load(&g_stopping); k++) {
                int r = recv_one(t);
                if (r != 0) { idle = 1; break; }
            }
        }
        int paused = db_paused(t, mono_us());
        if (hook_batch_due(idle)) flush_batch(t, paused ? NULL : t->db);
        hook_worker_tick(paused ? NULL : t->db, 0);
        counters_log(0);
    }
    int paused = db_paused(t, mono_us());
    if (hook_batch_due(1)) flush_batch(t, paused ? NULL : t->db);
    hook_worker_tick(paused ? NULL : t->db, 1);
    counters_log(1);
    if (t->db) mongo_close(t->db);
    free(t);
    return NULL;
}

/* Unlinks path only if it is still the socket we bound. */
static void unlink_ours(const char *path, dev_t dev, ino_t ino) {
    struct stat st;
    if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_dev == dev && st.st_ino == ino && unlink(path) != 0)
        siem_log("nginx log: unlink %s: %s", path, strerror(errno));
}

int nginxlog_start(const nginxlog_opts *o, const mongo_cfg *mc) {
    if (g.on) return -EALREADY;
    if (!o || !o->token || !token_validate(str_from_cstr(o->token)) || o->uids_n < 1 || o->uids_n > NGINXLOG_UIDS_MAX ||
        !o->uids || o->max_per_sec < 1 || o->max_per_sec > 100000 || !o->socket_path || strlen(o->socket_path) >= sizeof g.path) {
        siem_log("nginx log: invalid listener options");
        return -EINVAL;
    }
    char err[300];
    dev_t dev = 0; ino_t ino = 0;
    int fd, rc = nginxlog_open(o->socket_path, &fd, &dev, &ino, err, sizeof err);
    if (rc != 0) { siem_log("nginx log: %s", err); return rc; }
    nl_thr *t = calloc(1, sizeof *t);
    if (!t) { close(fd); unlink_ours(o->socket_path, dev, ino); return -ENOMEM; }
    if (pipe2(g.stopfd, O_CLOEXEC | O_NONBLOCK) != 0) { rc = -errno; free(t); close(fd); unlink_ours(o->socket_path, dev, ino); return rc; }
    g.fd = fd;
    g.dev = dev; g.ino = ino;
    atomic_store(&g_stopping, 0);
    memcpy(g.path, o->socket_path, strlen(o->socket_path) + 1);
    memcpy(g.tok, o->token, TOKEN_STR_LEN);
    memcpy(g.uids, o->uids, sizeof g.uids[0] * (size_t)o->uids_n);
    g.uids_n = o->uids_n;
    g.rate = o->max_per_sec;
    g.have_mc = mc != NULL;
    if (mc) g.mc = *mc;
    g_last_log = mono_us() / 1000;
    if ((rc = pthread_create(&g.thr, NULL, nl_loop, t)) != 0) {
        free(t);
        close(g.stopfd[0]); close(g.stopfd[1]); g.stopfd[0] = g.stopfd[1] = -1;
        close(fd); g.fd = -1; unlink_ours(g.path, dev, ino);
        secure_zero(g.tok, sizeof g.tok);
        return -rc;
    }
    g.on = 1;
    siem_log("nginx log: listening on %s (%d uid(s), max %d/s)", g.path, g.uids_n, g.rate);
    return 0;
}

void nginxlog_stop(void) {
    if (!g.on) return;
    atomic_store(&g_stopping, 1);
    ssize_t w;
    do w = write(g.stopfd[1], "x", 1); while (w < 0 && errno == EINTR);
    if (w != 1) siem_log("nginx log: stop signal: %s", w < 0 ? strerror(errno) : "short write");   /* POLLHUP below still stops it */
    close(g.stopfd[1]); g.stopfd[1] = -1;
    pthread_join(g.thr, NULL);
    close(g.stopfd[0]); g.stopfd[0] = -1;
    close(g.fd); g.fd = -1;
    unlink_ours(g.path, g.dev, g.ino);
    secure_zero(g.tok, sizeof g.tok);
    memset(&g.mc, 0, sizeof g.mc);
    g.on = 0;
}
