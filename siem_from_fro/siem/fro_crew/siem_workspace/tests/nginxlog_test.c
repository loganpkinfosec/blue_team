/* nginxlog_test.c — M16 D72 nginx access log listener. OWNER: crew-2.
 * Header parser table, token bucket, socket path rules, cred filter, size cap, rate cap, sink end-to-end, and the
 * hook_ingest_local entry (no DB: 404/503 paths only; hook.c has no events-collection setter, so lines go to a stub
 * sink instead of a test collection). Temp files under $TMPDIR (default /tmp). Tokens are made up. */
#include "nginxlog.h"
#include "hook.h"
#include "../server/src/http.h"
#include "token.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_run, g_fail;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static const char TOK[] = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcdQ";   /* made up, 43 chars */
static const char HDR[] = "<190>Dec 17 09:37:29 nginx: ";

/* ------------------------------------------------------------------ parser table */
static void test_parse(void) {
    _Static_assert(sizeof TOK - 1 == TOKEN_STR_LEN, "test token length");
    static const struct { const char *in; int ok; const char *body; } T[] = {
        { "<190>Dec 17 09:37:29 nginx: {\"a\":1}", 1, "{\"a\":1}" },
        { "<0>Jan  1 00:00:00 nginx: {}", 1, "{}" },
        { "<191>Feb 28 23:59:60 nginx: {", 1, "{" },
        { "<13>Sep 09 12:00:00 nginx: {\"x\":\"y\"}\n", 1, "{\"x\":\"y\"}\n" },
        { "<192>Dec 17 09:37:29 nginx: {}", 0, NULL },     /* PRI > 191 */
        { "<1900>Dec 17 09:37:29 nginx: {}", 0, NULL },    /* 4 digits */
        { "<019>Dec 17 09:37:29 nginx: {}", 0, NULL },     /* leading zero */
        { "<>Dec 17 09:37:29 nginx: {}", 0, NULL },
        { "190>Dec 17 09:37:29 nginx: {}", 0, NULL },
        { "<1a>Dec 17 09:37:29 nginx: {}", 0, NULL },
        { "<190Dec 17 09:37:29 nginx: {}", 0, NULL },
        { "<190>Dec 17 09:37 nginx: {}", 0, NULL },        /* short timestamp */
        { "<190>Dez 17 09:37:29 nginx: {}", 0, NULL },     /* bad month */
        { "<190>Dec 32 09:37:29 nginx: {}", 0, NULL },
        { "<190>Dec  0 09:37:29 nginx: {}", 0, NULL },
        { "<190>Dec 17 24:37:29 nginx: {}", 0, NULL },
        { "<190>Dec 17 09:60:29 nginx: {}", 0, NULL },
        { "<190>Dec 17 09:37:61 nginx: {}", 0, NULL },
        { "<190>Dec 17 09-37-29 nginx: {}", 0, NULL },
        { "<190>Dec 17 09:37:29 nginy: {}", 0, NULL },     /* wrong tag */
        { "<190>Dec 17 09:37:29 host nginx: {}", 0, NULL },/* hostname present */
        { "<190>Dec 17 09:37:29 nginx:{}", 0, NULL },
        { "<190>Dec 17 09:37:29 nginx: [1]", 0, NULL },    /* no '{' */
        { "<190>Dec 17 09:37:29 nginx: ", 0, NULL },       /* nothing after the tag */
        { "<190>Dec 17 09:37:29 nginx: x{}", 0, NULL },
        { "", 0, NULL },
        { "<", 0, NULL },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        str_t b = { NULL, 0 };
        int r = nginxlog_parse(T[i].in, strlen(T[i].in), &b);
        if (r != T[i].ok) fprintf(stderr, "parse case %zu: got %d\n", i, r);
        CHECK(r == T[i].ok);
        if (T[i].ok && r) CHECK(b.n == strlen(T[i].body) && !memcmp(b.p, T[i].body, b.n));
    }
    /* embedded NUL before the tag; and the cap */
    static const char nul[] = "<190>Dec 17 09:37:29\0nginx: {}";
    str_t b;
    CHECK(nginxlog_parse(nul, sizeof nul - 1, &b) == 0);
    char *big = malloc(NGINXLOG_MAX_DGRAM + 2);
    CHECK(big != NULL);
    if (!big) return;
    size_t h = sizeof HDR - 1;
    memcpy(big, HDR, h);
    memset(big + h, ' ', NGINXLOG_MAX_DGRAM + 1 - h);
    big[h] = '{';
    CHECK(nginxlog_parse(big, NGINXLOG_MAX_DGRAM, &b) == 1 && b.n == NGINXLOG_MAX_DGRAM - h);   /* exactly the cap */
    CHECK(nginxlog_parse(big, NGINXLOG_MAX_DGRAM + 1, &b) == 0);                               /* one over */
    CHECK(nginxlog_parse(NULL, 5, &b) == 0);
    free(big);
}

static void test_bucket(void) {
    nl_bucket b;
    nl_bucket_init(&b, 3, 1000);
    int n = 0;
    for (int i = 0; i < 10; i++) n += nl_bucket_take(&b, 1000);
    CHECK(n == 3);                                   /* burst = rate */
    CHECK(nl_bucket_take(&b, 1000 + 333333) == 0);   /* 0.999 tokens */
    CHECK(nl_bucket_take(&b, 1000 + 333334) == 1);
    n = 0;
    for (int i = 0; i < 10; i++) n += nl_bucket_take(&b, 1000 + 333334 + 50000000);   /* long idle: capped at burst */
    CHECK(n == 3);
    CHECK(nl_bucket_take(&b, 0) == 0);               /* clock going back: no refill, no crash */
    nl_bucket_init(&b, 100000, 0);
    n = 0;
    for (int i = 0; i < 200000; i++) n += nl_bucket_take(&b, 0);
    CHECK(n == 100000);
}

/* ------------------------------------------------------------------ socket rules */
static char g_base[200];

static int mkpath(char *out, size_t n, const char *rel) {
    int r = snprintf(out, n, "%s/%s", g_base, rel);
    return r > 0 && (size_t)r < n;
}

static void test_open(void) {
    char p[256], d[256], err[300];
    int fd = -1;
    struct stat st;
    /* missing dir (one level) → created 0711; socket 0666 */
    CHECK(mkpath(d, sizeof d, "new") && mkpath(p, sizeof p, "new/nginx.sock"));
    CHECK(nginxlog_open(p, &fd, NULL, NULL, err, sizeof err) == 0 && fd >= 0);
    CHECK(lstat(d, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0711);
    CHECK(lstat(p, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0666);
    if (fd >= 0) close(fd);
    /* stale socket owned by us (nobody bound: ECONNREFUSED) → replaced; dev/ino are the new inode */
    fd = -1;
    dev_t dv = 0; ino_t in = 0;
    CHECK(nginxlog_open(p, &fd, &dv, &in, err, sizeof err) == 0 && fd >= 0);
    CHECK(lstat(p, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_dev == dv && st.st_ino == in);
    /* a live socket (a running listener) → EADDRINUSE, left in place and still ours */
    int fd2 = -1;
    CHECK(nginxlog_open(p, &fd2, NULL, NULL, err, sizeof err) == -EADDRINUSE && fd2 == -1 && strstr(err, "in use") != NULL);
    CHECK(lstat(p, &st) == 0 && st.st_ino == in);
    {
        int tx = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        memcpy(sa.sun_path, p, strlen(p) + 1);
        CHECK(tx >= 0 && sendto(tx, "x", 1, 0, (struct sockaddr *)&sa, sizeof sa) == 1);
        char c = 0;
        CHECK(fd >= 0 && recv(fd, &c, 1, 0) == 1 && c == 'x');
        if (tx >= 0) close(tx);
    }
    if (fd >= 0) close(fd);
    /* umask 022 still gives 0666 (fchmod before bind is trimmed by the umask; set again through the fd) */
    CHECK(unlink(p) == 0);
    mode_t um = umask(022);
    fd = -1;
    CHECK(nginxlog_open(p, &fd, &dv, &in, err, sizeof err) == 0 && fd >= 0);
    umask(um);
    CHECK(lstat(p, &st) == 0 && (st.st_mode & 07777) == 0666 && st.st_ino == in);
    if (fd >= 0) close(fd);
    CHECK(unlink(p) == 0);
    /* regular file → refused, left alone */
    FILE *f = fopen(p, "w");
    CHECK(f != NULL);
    if (f) { fputs("keep", f); fclose(f); }
    fd = -1;
    CHECK(nginxlog_open(p, &fd, NULL, NULL, err, sizeof err) == -EEXIST && fd == -1 && strstr(err, "refusing") != NULL);
    CHECK(lstat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 4);
    CHECK(unlink(p) == 0);
    /* symlink (even to a socket of ours) → refused */
    char tgt[256];
    CHECK(mkpath(tgt, sizeof tgt, "new/real.sock"));
    CHECK(nginxlog_open(tgt, &fd, NULL, NULL, err, sizeof err) == 0);
    if (fd >= 0) close(fd);
    CHECK(symlink(tgt, p) == 0);
    CHECK(nginxlog_open(p, &fd, NULL, NULL, err, sizeof err) == -EEXIST);
    CHECK(lstat(p, &st) == 0 && S_ISLNK(st.st_mode));
    CHECK(unlink(p) == 0 && unlink(tgt) == 0);
    /* dir is a symlink → refused; dir group-writable → refused; missing two levels → refused */
    char ld[256], lp[256];
    CHECK(mkpath(ld, sizeof ld, "link") && mkpath(lp, sizeof lp, "link/nginx.sock"));
    CHECK(symlink(d, ld) == 0);
    CHECK(nginxlog_open(lp, &fd, NULL, NULL, err, sizeof err) == -ENOTDIR);
    CHECK(unlink(ld) == 0);
    CHECK(chmod(d, 0775) == 0);
    CHECK(nginxlog_open(p, &fd, NULL, NULL, err, sizeof err) == -EPERM);
    CHECK(chmod(d, 0711) == 0);
    CHECK(mkpath(lp, sizeof lp, "a/b/nginx.sock"));
    CHECK(nginxlog_open(lp, &fd, NULL, NULL, err, sizeof err) == -ENOENT);
    /* path too long for sun_path, empty, trailing slash */
    char lng[200];
    memset(lng, 'x', sizeof lng - 1); lng[0] = '/'; lng[sizeof lng - 1] = '\0';
    CHECK(nginxlog_open(lng, &fd, NULL, NULL, err, sizeof err) == -ENAMETOOLONG);
    CHECK(nginxlog_open("", &fd, NULL, NULL, err, sizeof err) == -ENAMETOOLONG);
    CHECK(mkpath(lp, sizeof lp, "new/"));
    CHECK(nginxlog_open(lp, &fd, NULL, NULL, err, sizeof err) == -EINVAL);
    CHECK(nginxlog_open(NULL, &fd, NULL, NULL, err, sizeof err) == -EINVAL);
    CHECK(rmdir(d) == 0);
}

/* ------------------------------------------------------------------ listener with a stub sink */
static pthread_mutex_t s_mu = PTHREAD_MUTEX_INITIALIZER;
static char s_last[NGINXLOG_MAX_DGRAM + 1];
static size_t s_last_n;
static int s_tok_ok, s_calls;
static _Atomic int s_status = 202, s_delay_ms;

static int sink(void *ud, str_t tok, const uint8_t *body, size_t n) {
    (void)ud;
    pthread_mutex_lock(&s_mu);
    s_tok_ok = tok.n == TOKEN_STR_LEN && !memcmp(tok.p, TOK, TOKEN_STR_LEN);
    if (n <= NGINXLOG_MAX_DGRAM) { memcpy(s_last, body, n); s_last_n = n; }
    s_calls++;
    pthread_mutex_unlock(&s_mu);
    int dl = atomic_load(&s_delay_ms);   /* a hung database */
    if (dl > 0) { struct timespec z = { 0, (long)dl * 1000000L }; nanosleep(&z, NULL); }
    return atomic_load(&s_status);
}

static uint64_t total(const nginxlog_stats *s) {
    return s->accepted + s->cred + s->too_long + s->malformed + s->no_webhook + s->rate + s->db + s->error;
}
/* Waits until the listener has counted `want` datagrams in all (or 3 s). */
static void wait_total(uint64_t want, nginxlog_stats *s) {
    for (int i = 0; i < 300; i++) {
        nginxlog_get_stats(s);
        if (total(s) >= want) return;
        struct timespec z = { 0, 10000000 };
        nanosleep(&z, NULL);
    }
}

static int g_tx = -1;
static int sendto_path(const char *path, const void *b, size_t n) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) return -1;
    memcpy(sa.sun_path, path, strlen(path) + 1);
    return sendto(g_tx, b, n, 0, (struct sockaddr *)&sa, sizeof sa) == (ssize_t)n ? 0 : -1;
}
static int send_line(const char *path, const char *json) {
    char b[1024];
    int n = snprintf(b, sizeof b, "%s%s", HDR, json);
    return n > 0 && (size_t)n < sizeof b ? sendto_path(path, b, (size_t)n) : -1;
}

static void test_listener(void) {
    char p[256];
    CHECK(mkpath(p, sizeof p, "run/nginx.sock"));
    g_tx = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(g_tx >= 0);
    int sb = 1 << 20;
    CHECK(setsockopt(g_tx, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb) == 0);
    nginxlog_set_sink(sink, NULL);
    unsigned me = (unsigned)geteuid(), other[2] = { me + 1, me + 2 };
    nginxlog_opts o = { .socket_path = p, .token = TOK, .uids = &me, .uids_n = 1, .max_per_sec = 100000 };
    nginxlog_stats s, s0;

    /* bad options */
    nginxlog_opts bad = o; bad.token = "short";
    CHECK(nginxlog_start(&bad, NULL) == -EINVAL);
    bad = o; bad.uids_n = 0;
    CHECK(nginxlog_start(&bad, NULL) == -EINVAL);
    bad = o; bad.max_per_sec = 0;
    CHECK(nginxlog_start(&bad, NULL) == -EINVAL);

    CHECK(nginxlog_start(&o, NULL) == 0);
    CHECK(nginxlog_start(&o, NULL) == -EALREADY);
    nginxlog_get_stats(&s0);
    uint64_t base = total(&s0);
    static const char J[] = "{\"source\":\"nginx\",\"uri\":\"/hook/...\",\"status\":202}";
    CHECK(send_line(p, J) == 0);
    wait_total(base + 1, &s);
    CHECK(s.accepted == s0.accepted + 1);
    pthread_mutex_lock(&s_mu);
    CHECK(s_tok_ok && s_last_n == sizeof J - 1 && !memcmp(s_last, J, s_last_n));
    pthread_mutex_unlock(&s_mu);
    /* malformed, bad PRI */
    CHECK(sendto_path(p, "hello", 5) == 0);
    CHECK(sendto_path(p, "<999>Dec 17 09:37:29 nginx: {}", 30) == 0);
    wait_total(base + 3, &s);
    CHECK(s.malformed == s0.malformed + 2);
    /* exactly the cap → accepted; one byte over → too_long */
    char *big = malloc(NGINXLOG_MAX_DGRAM + 1);
    CHECK(big != NULL);
    if (big) {
        size_t h = sizeof HDR - 1;
        memcpy(big, HDR, h);
        memset(big + h, ' ', NGINXLOG_MAX_DGRAM + 1 - h);
        big[h] = '{';
        CHECK(sendto_path(p, big, NGINXLOG_MAX_DGRAM) == 0);
        CHECK(sendto_path(p, big, NGINXLOG_MAX_DGRAM + 1) == 0);
        free(big);
    }
    wait_total(base + 5, &s);
    CHECK(s.accepted == s0.accepted + 2 && s.too_long == s0.too_long + 1);
    pthread_mutex_lock(&s_mu);
    CHECK(s_last_n == NGINXLOG_MAX_DGRAM - (sizeof HDR - 1) && s_last[0] == '{');
    pthread_mutex_unlock(&s_mu);
    /* the hook path's answers map to the counters */
    atomic_store(&s_status, 404);
    CHECK(send_line(p, "{}") == 0);
    wait_total(base + 6, &s);
    atomic_store(&s_status, 503);
    CHECK(send_line(p, "{}") == 0);
    wait_total(base + 7, &s);
    { struct timespec z = { 0, 400000000 }; nanosleep(&z, NULL); }   /* the 503 started a 250 ms backoff */
    atomic_store(&s_status, 500);
    CHECK(send_line(p, "{}") == 0);
    wait_total(base + 8, &s);
    atomic_store(&s_status, 202);
    CHECK(s.no_webhook == s0.no_webhook + 1 && s.db == s0.db + 1 && s.error == s0.error + 1);
    /* SCM_RIGHTS from an allowed uid → dropped as cred, nothing ingested */
    {
        int calls0;
        pthread_mutex_lock(&s_mu); calls0 = s_calls; pthread_mutex_unlock(&s_mu);
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        memcpy(sa.sun_path, p, strlen(p) + 1);
        char line[64];
        int ln = snprintf(line, sizeof line, "%s{}", HDR);
        struct iovec iov = { line, (size_t)ln };
        union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } cb;
        memset(&cb, 0, sizeof cb);
        struct msghdr m = { .msg_name = &sa, .msg_namelen = sizeof sa, .msg_iov = &iov, .msg_iovlen = 1,
                            .msg_control = cb.b, .msg_controllen = sizeof cb.b };
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        int sfd = 0;   /* our stdin */
        memcpy(CMSG_DATA(c), &sfd, sizeof sfd);
        /* SO_PASSRIGHTS=0 (Linux 6.16+): the kernel refuses the send; older kernels deliver it and we close the fd */
        ssize_t sr = sendmsg(g_tx, &m, 0);
        if (sr == ln) { wait_total(base + 9, &s); CHECK(s.cred == s0.cred + 1); }
        else CHECK(sr < 0 && errno == EPERM);
        pthread_mutex_lock(&s_mu); CHECK(s_calls == calls0); pthread_mutex_unlock(&s_mu);
    }
    /* stop: the socket we created is gone */
    nginxlog_stop();
    struct stat st;
    CHECK(lstat(p, &st) != 0 && errno == ENOENT);
    nginxlog_stop();   /* idempotent */

    /* cred filter: our uid not in the list → every line dropped */
    o.uids = other; o.uids_n = 2;
    CHECK(nginxlog_start(&o, NULL) == 0);
    nginxlog_get_stats(&s0);
    base = total(&s0);
    for (int i = 0; i < 5; i++) CHECK(send_line(p, "{}") == 0);
    wait_total(base + 5, &s);
    CHECK(s.cred == s0.cred + 5 && s.accepted == s0.accepted);
    nginxlog_stop();

    /* rate cap: 5/s, 40 sent at once → about 5 accepted (one more may refill), the rest counted */
    o.uids = &me; o.uids_n = 1; o.max_per_sec = 5;
    CHECK(nginxlog_start(&o, NULL) == 0);
    nginxlog_get_stats(&s0);
    base = total(&s0);
    for (int i = 0; i < 40; i++) CHECK(send_line(p, "{}") == 0);
    wait_total(base + 40, &s);
    uint64_t acc = s.accepted - s0.accepted, rt = s.rate - s0.rate;
    CHECK(acc >= 5 && acc <= 6 && acc + rt == 40);
    /* stop must not unlink a path that is no longer our socket */
    CHECK(unlink(p) == 0);
    FILE *f = fopen(p, "w");
    CHECK(f != NULL);
    if (f) fclose(f);
    nginxlog_stop();
    CHECK(lstat(p, &st) == 0 && S_ISREG(st.st_mode));
    CHECK(unlink(p) == 0);

    /* start refuses when the path is not a socket of ours */
    f = fopen(p, "w");
    CHECK(f != NULL);
    if (f) fclose(f);
    CHECK(nginxlog_start(&o, NULL) == -EEXIST);
    CHECK(unlink(p) == 0);
    char d[256];
    CHECK(mkpath(d, sizeof d, "run") && rmdir(d) == 0);
    nginxlog_set_sink(NULL, NULL);
    close(g_tx);
}

/* Finding 1: a hung, failing database (sink sleeps 100 ms, answers 503). The listener backs off (250 ms doubling to
 * 5 s), drops the flood as db without calling the sink, logs one line per transition, and stop returns in < 1 s. */
static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static void test_backoff(void) {
    char p[256], lg[256], d[256];
    CHECK(mkpath(p, sizeof p, "bk/nginx.sock") && mkpath(lg, sizeof lg, "bk.log") && mkpath(d, sizeof d, "bk"));
    g_tx = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(g_tx >= 0);
    fflush(stderr);
    int saved = dup(2), lf = open(lg, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(saved >= 0 && lf >= 0 && dup2(lf, 2) == 2);
    nginxlog_set_sink(sink, NULL);
    unsigned me = (unsigned)geteuid();
    nginxlog_opts o = { .socket_path = p, .token = TOK, .uids = &me, .uids_n = 1, .max_per_sec = 100000 };
    CHECK(nginxlog_start(&o, NULL) == 0);
    nginxlog_stats s0, s;
    nginxlog_get_stats(&s0);
    uint64_t base = total(&s0);
    int calls0;
    pthread_mutex_lock(&s_mu); calls0 = s_calls; pthread_mutex_unlock(&s_mu);
    atomic_store(&s_status, 503);
    atomic_store(&s_delay_ms, 100);
    int sent = 0;
    for (int i = 0; i < 2000; i++) if (send_line(p, "{}") == 0) sent++;   /* ~blocks only while the queue is full */
    CHECK(sent == 2000);
    wait_total(base + (uint64_t)sent, &s);
    CHECK(s.db - s0.db == (uint64_t)sent);
    int calls;
    pthread_mutex_lock(&s_mu); calls = s_calls - calls0; pthread_mutex_unlock(&s_mu);
    CHECK(calls >= 1 && calls <= 8);   /* one per backoff window, not one per line */
    /* recovery: after the window a good answer resets the backoff */
    atomic_store(&s_delay_ms, 0);
    atomic_store(&s_status, 202);
    { struct timespec z = { 5, 100000000 }; nanosleep(&z, NULL); }   /* longer than the 5 s cap */
    CHECK(send_line(p, "{}") == 0);
    wait_total(base + (uint64_t)sent + 1, &s);
    CHECK(s.accepted == s0.accepted + 1);
    /* stop during a flood against a hung sink */
    atomic_store(&s_status, 503);
    atomic_store(&s_delay_ms, 300);
    for (int i = 0; i < 300; i++) (void)send_line(p, "{}");
    int64_t t0 = now_ms();
    nginxlog_stop();
    int64_t dt = now_ms() - t0;
    CHECK(dt < 1000);
    atomic_store(&s_delay_ms, 0);
    atomic_store(&s_status, 202);
    fflush(stderr);
    CHECK(dup2(saved, 2) == 2);
    close(saved); close(lf);
    /* log lines: one into backoff per failure episode (2), one out of it (1), plus the final counters line */
    FILE *f = fopen(lg, "r");
    int into = 0, out = 0, other = 0;
    char line[600];
    while (f && fgets(line, sizeof line, f)) {
        if (strstr(line, "database write failed")) into++;
        else if (strstr(line, "database writes ok again")) out++;
        else other++;
    }
    if (f) fclose(f);
    CHECK(into == 2 && out == 1 && other <= 4);
    if (into != 2 || out != 1 || other > 4) fprintf(stderr, "backoff log: into %d out %d other %d\n", into, out, other);
    fprintf(stderr, "backoff: %d sink calls for %d lines; stop %lld ms\n", calls, sent, (long long)dt);
    if (getenv("NLT_KEEPLOG")) { char cmd[300]; snprintf(cmd, sizeof cmd, "cat %s >&2", lg); if (system(cmd)) {} }
    CHECK(unlink(lg) == 0 && rmdir(d) == 0);
    nginxlog_set_sink(NULL, NULL);
    close(g_tx);
}

/* hook_ingest_local without a DB: malformed token → 404 (never reaches the DB), valid token → 503, bad src → -EINVAL. */
static void test_hook_local(void) {
    http_resp r = { 0 };
    int rc = hook_ingest_local(NULL, &r, (str_t){ TOK, TOKEN_STR_LEN }, (const uint8_t *)"{}", 2, NGINXLOG_SRC);
    CHECK(rc == 0 && r.status == 503);
    http_resp_free(&r);
    memset(&r, 0, sizeof r);
    rc = hook_ingest_local(NULL, &r, (str_t){ TOK, 10 }, (const uint8_t *)"{}", 2, NGINXLOG_SRC);
    CHECK(rc == 0 && r.status == 404);
    http_resp_free(&r);
    memset(&r, 0, sizeof r);
    char longsrc[64];
    memset(longsrc, 'a', sizeof longsrc - 1); longsrc[sizeof longsrc - 1] = '\0';
    CHECK(hook_ingest_local(NULL, &r, (str_t){ TOK, TOKEN_STR_LEN }, (const uint8_t *)"{}", 2, longsrc) == -EINVAL);
    CHECK(hook_ingest_local(NULL, &r, (str_t){ TOK, TOKEN_STR_LEN }, (const uint8_t *)"{}", 2, NULL) == -EINVAL);
    http_resp_free(&r);
}

int main(void) {
    const char *td = getenv("TMPDIR");
    if (!td || !*td || strlen(td) > 100) td = "/tmp";
    int n = snprintf(g_base, sizeof g_base, "%s/nlt_XXXXXX", td);
    if (n < 0 || (size_t)n >= sizeof g_base || !mkdtemp(g_base)) { perror("nginxlog_test: mkdtemp"); return 1; }
    test_parse();
    test_bucket();
    test_open();
    test_listener();
    test_backoff();
    test_hook_local();
    if (rmdir(g_base) != 0) { fprintf(stderr, "nginxlog_test: rmdir %s: %s\n", g_base, strerror(errno)); g_fail++; }
    printf("nginxlog_test: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
