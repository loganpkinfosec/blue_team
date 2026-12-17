/* notify_test.c — M13 D62/D65 email on alert (crew-1). A fake implicit-TLS SMTP server on 127.0.0.1 with a test CA
 * generated here (SSL_CERT_FILE points OpenSSL's default verify paths at it); no real network, no real secret file.
 * smtp_send: happy path transcript, wrong cert host, bad reply codes per step, timeout, header injection.
 * notify: address vectors, secret-file refusal, routes; with live mongo (deploy/siemd.conf creds, own collection,
 * SKIP if unavailable): per-type throttle + coalescing, grouping by recipient, daily cap, retry -> failed, thread. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "bson.h"
#include "config.h"
#include "dbpool.h"
#include "http.h"
#include "json.h"
#include "mongo.h"
#include "notify.h"
#include "smtp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
/* Per-type throttle window for the mongo part. A tick that sends 3 TLS emails can take ~1 s on a loaded host,
 * and the window is counted from the tick's start, so it must be well over that. PAST_US sleeps past it. */
#define THROT_MS 2000
#define THROT_STR "2000"
#define PAST_US ((THROT_MS + 100) * 1000)

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static char g_dir[] = "/tmp/siem_notify_XXXXXX";
static char g_secret[300];
static char COLL[64] = "notify_test_alerts";   /* + pid: parallel `make test` runs must not share it */

/* ---------------- fake SMTP server ---------------- */
enum { ST_GREET, ST_EHLO, ST_AUTH, ST_MAIL, ST_RCPT, ST_DATA, ST_END, ST_N };
static struct {
    int lfd, port, stop;
    int fail_at;    /* step that gets a 5xx reply (-1 none) */
    int stall_at;   /* step whose reply never comes (-1 none) */
    int conns, msgs;
    char auth[512], rcpt[8][256], data[8][8192];   /* last AUTH line; per-message RCPT + DATA */
    SSL_CTX *ctx;
} S;
static pthread_mutex_t S_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_t S_thr;

static int sline(SSL *s, char *out, size_t n) {   /* one CRLF line, without CRLF; <0 on EOF/err/overlong */
    size_t k = 0;
    for (;;) {
        char ch;
        if (SSL_read(s, &ch, 1) != 1) return -1;
        if (ch == '\n') { if (k && out[k - 1] == '\r') k--; out[k] = 0; return (int)k; }
        if (k + 1 >= n) return -1;
        out[k++] = ch;
    }
}
static int sput(SSL *s, const char *t) { return SSL_write(s, t, (int)strlen(t)) > 0 ? 0 : -1; }

static int reply(SSL *s, int step, const char *ok) {
    int stall, fail;
    pthread_mutex_lock(&S_mu); stall = S.stall_at == step; fail = S.fail_at == step; pthread_mutex_unlock(&S_mu);
    if (stall) { for (int i = 0; i < 40; i++) { usleep(50000); pthread_mutex_lock(&S_mu); int st = S.stop; pthread_mutex_unlock(&S_mu); if (st) break; } return -1; }
    return sput(s, fail ? "554 5.0.0 no\r\n" : ok) || fail ? -1 : 0;
}

static void session(SSL *s) {
    char ln[1100];
    if (reply(s, ST_GREET, "220 fake ESMTP\r\n")) return;
    if (sline(s, ln, sizeof ln) < 0 || strncmp(ln, "EHLO ", 5)) return;
    if (reply(s, ST_EHLO, "250-fake hello\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n250 SIZE 1000000\r\n")) return;
    if (sline(s, ln, sizeof ln) < 0) return;
    pthread_mutex_lock(&S_mu); (void)snprintf(S.auth, sizeof S.auth, "%.500s", ln); pthread_mutex_unlock(&S_mu);
    if (strncmp(ln, "AUTH PLAIN ", 11) || reply(s, ST_AUTH, "235 ok\r\n")) return;
    if (sline(s, ln, sizeof ln) < 0 || strncmp(ln, "MAIL FROM:<", 11) || reply(s, ST_MAIL, "250 ok\r\n")) return;
    char rcpt[256];
    if (sline(s, ln, sizeof ln) < 0 || strncmp(ln, "RCPT TO:<", 9)) return;
    (void)snprintf(rcpt, sizeof rcpt, "%.250s", ln + 9);
    char *gt = strchr(rcpt, '>'); if (gt) *gt = 0;
    if (reply(s, ST_RCPT, "250 ok\r\n")) return;
    if (sline(s, ln, sizeof ln) < 0 || strcmp(ln, "DATA") || reply(s, ST_DATA, "354 go\r\n")) return;
    char data[8192]; size_t dn = 0;
    for (;;) {
        int k = sline(s, ln, sizeof ln);
        if (k < 0) return;
        if (strcmp(ln, ".") == 0) break;
        if (dn + (size_t)k + 2 < sizeof data) { memcpy(data + dn, ln, (size_t)k); dn += (size_t)k; data[dn++] = '\r'; data[dn++] = '\n'; }
    }
    data[dn] = 0;
    if (reply(s, ST_END, "250 queued\r\n")) return;
    pthread_mutex_lock(&S_mu);
    if (S.msgs < 8) { memcpy(S.rcpt[S.msgs], rcpt, sizeof rcpt); memcpy(S.data[S.msgs], data, dn + 1); }
    S.msgs++;
    pthread_mutex_unlock(&S_mu);
    if (sline(s, ln, sizeof ln) >= 0 && strcmp(ln, "QUIT") == 0) (void)sput(s, "221 bye\r\n");
}

static void *server(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&S_mu); int st = S.stop; pthread_mutex_unlock(&S_mu);
        if (st) break;
        struct pollfd p = { .fd = S.lfd, .events = POLLIN };
        if (poll(&p, 1, 50) != 1) continue;
        int fd = accept(S.lfd, NULL, NULL);
        if (fd < 0) continue;
        struct timeval tv = { 3, 0 };
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        pthread_mutex_lock(&S_mu); S.conns++; pthread_mutex_unlock(&S_mu);
        SSL *s = SSL_new(S.ctx);
        if (s && SSL_set_fd(s, fd) == 1 && SSL_accept(s) == 1) session(s);
        if (s) { (void)SSL_shutdown(s); SSL_free(s); }
        close(fd);
    }
    return NULL;
}

static void srv_mode(int fail_at, int stall_at) {
    pthread_mutex_lock(&S_mu);
    S.fail_at = fail_at; S.stall_at = stall_at; S.msgs = 0; S.auth[0] = 0;
    memset(S.rcpt, 0, sizeof S.rcpt); memset(S.data, 0, sizeof S.data);
    pthread_mutex_unlock(&S_mu);
}
static int srv_msgs(void) { pthread_mutex_lock(&S_mu); int n = S.msgs; pthread_mutex_unlock(&S_mu); return n; }
static int srv_conns(void) { pthread_mutex_lock(&S_mu); int n = S.conns; pthread_mutex_unlock(&S_mu); return n; }
/* Index of the message whose DATA contains `needle`, or -1. */
static int srv_find(const char *needle) {
    pthread_mutex_lock(&S_mu);
    int r = -1;
    for (int i = 0; i < S.msgs && i < 8 && r < 0; i++) if (strstr(S.data[i], needle)) r = i;
    pthread_mutex_unlock(&S_mu);
    return r;
}

static int sh(const char *cmd) { int rc = system(cmd); return rc == 0 ? 0 : -1; }

static int setup_tls(void) {
    if (!mkdtemp(g_dir)) return -1;
    char cmd[2048];
    (void)snprintf(cmd, sizeof cmd,
        "cd %s && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt "
        "-subj /CN=notify-test-ca -days 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign >/dev/null 2>&1 && "
        "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout srv.key -out srv.csr -subj /CN=localhost >/dev/null 2>&1 && "
        "printf 'subjectAltName=DNS:localhost\\n' > ext && "
        "openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 1 -extfile ext >/dev/null 2>&1", g_dir);
    if (sh(cmd)) return -1;
    char ca[300], crt[300], key[300];
    (void)snprintf(ca, sizeof ca, "%s/ca.crt", g_dir);
    (void)snprintf(crt, sizeof crt, "%s/srv.crt", g_dir);
    (void)snprintf(key, sizeof key, "%s/srv.key", g_dir);
    if (setenv("SSL_CERT_FILE", ca, 1) || setenv("SSL_CERT_DIR", g_dir, 1)) return -1;
    S.ctx = SSL_CTX_new(TLS_server_method());
    if (!S.ctx || SSL_CTX_use_certificate_file(S.ctx, crt, SSL_FILETYPE_PEM) != 1 || SSL_CTX_use_PrivateKey_file(S.ctx, key, SSL_FILETYPE_PEM) != 1) return -1;
    S.lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (S.lfd < 0 || bind(S.lfd, (struct sockaddr *)&a, sizeof a) || listen(S.lfd, 8) || getsockname(S.lfd, (struct sockaddr *)&a, &al)) return -1;
    S.port = ntohs(a.sin_port);
    S.fail_at = S.stall_at = -1;
    return pthread_create(&S_thr, NULL, server, NULL) ? -1 : 0;
}

static int write_file(const char *path, const char *s, mode_t mode) {
    unlink(path);
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    int rc = fputs(s, f) < 0 ? -1 : 0;
    if (fclose(f)) rc = -1;
    return rc || chmod(path, mode) ? -1 : 0;
}

/* ---------------- smtp_send ---------------- */
static int send1(const char *host, const char *subj, const char *body, char *err, size_t en, int io_ms) {
    smtp_cfg c = { .host = host, .port = S.port, .user = "bot@test.org", .pass = "s3cr3t", .connect_ms = 2000, .io_ms = io_ms };
    return smtp_send(&c, "bot@test.org", "dest@test.org", subj, body, err, en);
}

static void test_smtp(void) {
    char err[128];
    srv_mode(-1, -1);
    int rc = send1("localhost", "[gaia SIEM] hello", "line one\n.leading dot\n..two dots\nlast", err, sizeof err, 2000);
    CHECK(rc == 0);
    if (rc) fprintf(stderr, "  smtp_send: %s\n", err);
    CHECK(srv_msgs() == 1);
    /* AUTH PLAIN base64("bot@test.org\0bot@test.org\0s3cr3t") */
    unsigned char want[] = "bot@test.org\0bot@test.org\0s3cr3t", b64[128];
    EVP_EncodeBlock(b64, want, (int)sizeof want - 1);
    char exp[200]; (void)snprintf(exp, sizeof exp, "AUTH PLAIN %s", (char *)b64);
    pthread_mutex_lock(&S_mu);
    CHECK(strcmp(S.auth, exp) == 0);
    CHECK(strcmp(S.rcpt[0], "dest@test.org") == 0);
    const char *d = S.data[0];
    CHECK(strstr(d, "\r\nFrom: bot@test.org\r\n") && strstr(d, "\r\nTo: dest@test.org\r\n") && strstr(d, "\r\nSubject: [gaia SIEM] hello\r\n"));
    CHECK(strncmp(d, "Date: ", 6) == 0 && strstr(d, "\r\nMessage-ID: <") && strstr(d, "@test.org>\r\n") && strstr(d, "\r\nMIME-Version: 1.0\r\n"));
    CHECK(strstr(d, "\r\nContent-Type: text/plain; charset=UTF-8\r\n") != NULL);
    /* server lines are still dot-stuffed as sent on the wire */
    CHECK(strstr(d, "\r\n\r\nline one\r\n..leading dot\r\n...two dots\r\nlast\r\n") != NULL);
    pthread_mutex_unlock(&S_mu);

    /* UTF-8 subject -> RFC 2047 */
    srv_mode(-1, -1);
    CHECK(send1("localhost", "[gaia SIEM] Endpoint hit \xe2\x80\x94 web: 2 new alerts", "b", err, sizeof err, 2000) == 0);
    pthread_mutex_lock(&S_mu);
    char *sj = strstr(S.data[0], "\r\nSubject: =?UTF-8?B?");
    CHECK(sj != NULL);
    if (sj) {   /* decode every encoded word and compare */
        char dec[400] = ""; size_t dn = 0;
        for (char *p = sj; (p = strstr(p, "=?UTF-8?B?")) != NULL && p < strstr(sj, "\r\nMIME"); ) {
            p += 10; char *e = strstr(p, "?="); if (!e) break;
            unsigned char out[128]; int ol = EVP_DecodeBlock(out, (unsigned char *)p, (int)(e - p));
            while (ol > 0 && e - p >= 2 && (e[-1] == '=')) { ol--; e--; }   /* padding */
            if (ol > 0 && dn + (size_t)ol < sizeof dec) { memcpy(dec + dn, out, (size_t)ol); dn += (size_t)ol; dec[dn] = 0; }
            p = strstr(p, "?=") + 2;
        }
        CHECK(strcmp(dec, "[gaia SIEM] Endpoint hit \xe2\x80\x94 web: 2 new alerts") == 0);
    }
    pthread_mutex_unlock(&S_mu);

    /* wrong host: cert is for localhost only */
    srv_mode(-1, -1);
    CHECK(send1("127.0.0.1", "s", "b", err, sizeof err, 2000) < 0 && strstr(err, "verify") != NULL && srv_msgs() == 0);

    /* each step's failure is reported by name with the code */
    static const char *names[] = { "greeting", "EHLO", "AUTH", "MAIL FROM", "RCPT TO", "DATA", "end of data" };
    for (int st = 0; st < ST_N; st++) {
        srv_mode(st, -1);
        rc = send1("localhost", "s", "b", err, sizeof err, 2000);
        CHECK(rc < 0 && strstr(err, names[st]) && strstr(err, "554") && srv_msgs() == 0);
        if (!(rc < 0 && strstr(err, names[st]))) fprintf(stderr, "  step %d: %s\n", st, err);
    }
    /* timeout: the reply to MAIL FROM never comes */
    srv_mode(-1, ST_MAIL);
    struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    rc = send1("localhost", "s", "b", err, sizeof err, 300);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    CHECK(rc < 0 && strstr(err, "MAIL FROM") && strstr(err, "timeout") && ms < 1500);
    srv_mode(-1, -1);

    /* header injection: refused before connecting */
    int c0 = srv_conns();
    CHECK(send1("localhost", "a\r\nBcc: x@evil.org", "b", err, sizeof err, 2000) == -EINVAL);
    CHECK(send1("localhost", "a\nb", "b", err, sizeof err, 2000) == -EINVAL);
    CHECK(send1("localhost", "", "b", err, sizeof err, 2000) == -EINVAL);
    smtp_cfg c = { .host = "localhost", .port = S.port, .user = "bot@test.org", .pass = "s3cr3t", .connect_ms = 2000, .io_ms = 2000 };
    CHECK(smtp_send(&c, "bot@test.org", "d@test.org\r\nRCPT TO:<x@evil.org>", "s", "b", err, sizeof err) == -EINVAL);
    CHECK(smtp_send(&c, "bot@test.org>x", "d@test.org", "s", "b", err, sizeof err) == -EINVAL);
    smtp_cfg c2 = c; c2.user = "u\r\nx";
    CHECK(smtp_send(&c2, "bot@test.org", "d@test.org", "s", "b", err, sizeof err) == -EINVAL);
    CHECK(srv_conns() == c0);
    CHECK(strstr(err, "s3cr3t") == NULL);
}

/* ---------------- notify: pure parts ---------------- */
static void test_addr(void) {
    static const char *good[] = { "a@b.co", "loganpkinfosec@gmail.com", "first.last+tag@sub.example-x.org", "x_y@a1.b2" };
    static const char *bad[] = { "", "a", "@b.co", "a@", "a@b", "a@b.", "a@.b.co", "a@-b.co", "a@b-.co", "a b@c.co", "a@b.co,c@d.co",
                                 "a@b.co\r\n", "<a@b.co>", "\"a\"@b.co", "a..b@c.co", ".a@b.co", "a.@b.co", "a@b..co", "a@b_c.co",
                                 "a@@b.co", "\xc3\xa9@b.co", "a@b.co\x01" };
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) CHECK(notify_addr_ok(good[i], strlen(good[i])) == 1);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        int ok = notify_addr_ok(bad[i], strlen(bad[i]));
        CHECK(ok == 0);
        if (ok) fprintf(stderr, "  accepted bad[%zu]\n", i);
    }
    char l[80], big[300];
    memset(l, 'a', 65); l[65] = 0;
    char t[120]; (void)snprintf(t, sizeof t, "%s@b.co", l);
    CHECK(notify_addr_ok(t, strlen(t)) == 0);                     /* local part 65 */
    l[64] = 0; (void)snprintf(t, sizeof t, "%s@b.co", l);
    CHECK(notify_addr_ok(t, strlen(t)) == 1);                     /* local part 64 */
    memset(big, 'a', sizeof big); memcpy(big, "a@", 2); memcpy(big + 250, ".com", 5);   /* 254 */
    for (int i = 3; i < 250; i += 50) big[i] = '.';
    CHECK(notify_addr_ok(big, 254) == 1 && notify_addr_ok(big, 255) == 0);
    CHECK(notify_addr_ok("a@b.co\0x", 8) == 0);                  /* embedded NUL */
}

static siem_config C;
/* D67: links follow base_url. Most cases use BASE_A (trailing "/" tolerated), the test route BASE_B. */
#define BASE_A "https://siem-a.test:8080/"
#define LINK_A "https://siem-a.test:8080"
#define BASE_B "https://b.example:9443"
static const char *g_base = BASE_A;
static void conf(int max_day) {
    config_defaults(&C);
    (void)snprintf(C.smtp_host, sizeof C.smtp_host, "localhost");
    C.smtp_port = S.port;
    (void)snprintf(C.smtp_secret_file, sizeof C.smtp_secret_file, "%s", g_secret);
    (void)snprintf(C.notify_default_to, sizeof C.notify_default_to, "dest@test.org");
    C.notify_throttle_ms = THROT_MS; C.notify_poll_ms = 100; C.notify_max_per_day = max_day;
    (void)snprintf(C.base_url, sizeof C.base_url, "%s", g_base);
    (void)notify_configure(&C);
}

static int call(int (*h)(const http_req *, http_resp *), mongo_conn *db, const char *body, int *status, char *out, size_t on) {
    http_req q; memset(&q, 0, sizeof q);
    http_resp r; memset(&r, 0, sizeof r);
    q.db = db; q.body = (const uint8_t *)body; q.body_len = body ? strlen(body) : 0;
    int rc = h(&q, &r);
    *status = r.status;
    (void)snprintf(out, on, "%.*s", (int)r.body.len, r.body.p ? (const char *)r.body.p : "");
    buf_free(&r.body); buf_free(&r.extra);
    return rc;
}

static void test_secret_and_routes_nodb(void) {
    int st; char out[1024];
    /* mode 0644 -> refused, email unconfigured */
    CHECK(write_file(g_secret, "user=bot@test.org\npass=s3cr3t\n", 0644) == 0);
    conf(450);
    CHECK(call(notify_test, NULL, NULL, &st, out, sizeof out) == 0 && st == 503 && strstr(out, "\"error\":\"not_configured\""));
    /* symlink to a good file -> refused */
    char ln[400]; (void)snprintf(ln, sizeof ln, "%s/link.secret", g_dir);
    CHECK(chmod(g_secret, 0600) == 0 && symlink(g_secret, ln) == 0);
    (void)snprintf(C.smtp_secret_file, sizeof C.smtp_secret_file, "%s", ln);
    (void)notify_configure(&C);
    CHECK(call(notify_test, NULL, NULL, &st, out, sizeof out) == 0 && st == 503);
    unlink(ln);
    /* junk line -> refused */
    CHECK(write_file(g_secret, "user=bot@test.org\npass=s3cr3t\nother=1\n", 0600) == 0);
    conf(450);
    CHECK(call(notify_test, NULL, NULL, &st, out, sizeof out) == 0 && st == 503);
    /* good */
    CHECK(write_file(g_secret, "# test\nuser=bot@test.org\npass=s3cr3t\n", 0600) == 0);
    conf(450);
    /* D67: an unusable base_url disables email (links would be wrong); the gap stamp is not taken */
    {
        static const char *const badb[] = { "http://gaia:8080", "https://", "https:///", "https://a b", "https://a\r\nBcc: x@y.z",
                                            "https://g\x7f", "", "gaia:8080" };
        for (size_t k = 0; k < sizeof badb / sizeof *badb; k++) {
            g_base = badb[k]; conf(450);
            CHECK(call(notify_test, NULL, NULL, &st, out, sizeof out) == 0 && st == 503 && strstr(out, "\"error\":\"not_configured\""));
        }
        g_base = BASE_A; conf(450);   /* back to a good base for the rest */
    }
    CHECK(call(notify_status, NULL, NULL, &st, out, sizeof out) == 0 && st == 503);   /* no db */
    CHECK(call(notify_test, NULL, "{\"to\":\"a@b.co, c@d.co\"}", &st, out, sizeof out) == 0 && st == 400);
    CHECK(call(notify_test, NULL, "{\"to\":5}", &st, out, sizeof out) == 0 && st == 400);
    CHECK(call(notify_test, NULL, "[1]", &st, out, sizeof out) == 0 && st == 400);
    /* M13-P fail safe: no db -> the day's count is unknown -> no email at all */
    srv_mode(-1, -1);
    CHECK(call(notify_test, NULL, "{\"to\":\"other@test.org\"}", &st, out, sizeof out) == 0 && st == 503 && strstr(out, "\"error\":\"db_unavailable\""));
    CHECK(srv_msgs() == 0);
    CHECK(call(notify_test, NULL, NULL, &st, out, sizeof out) == 0 && st == 429 && strstr(out, "rate_limited"));   /* gap still applies */
}

/* ---------------- notify: with mongo ---------------- */
static char mhost[256] = "127.0.0.1", muser[128], mpass[256], mauthdb[64] = "admin", mdb[64] = "siem";
static int mport = 27017;
static int load_conf(void) {
    const char *path = getenv("SIEM_CONF"); if (!path) path = "deploy/siemd.conf";
    FILE *f = fopen(path, "r"); if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        char *eq = strchr(line, '='); if (line[0] == '#' || !eq) continue;
        *eq = 0; const char *k = line, *v = eq + 1;
        if (!strcmp(k, "mongo_host")) snprintf(mhost, sizeof mhost, "%s", v);
        else if (!strcmp(k, "mongo_port")) mport = atoi(v);
        else if (!strcmp(k, "mongo_user")) snprintf(muser, sizeof muser, "%s", v);
        else if (!strcmp(k, "mongo_pass")) snprintf(mpass, sizeof mpass, "%s", v);
        else if (!strcmp(k, "mongo_authdb")) snprintf(mauthdb, sizeof mauthdb, "%s", v);
        else if (!strcmp(k, "mongo_db")) snprintf(mdb, sizeof mdb, "%s", v);
    }
    explicit_bzero(line, sizeof line);
    fclose(f);
    return muser[0] && mpass[0] ? 0 : -1;
}

static int64_t wall_ms(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }

static int add_alert(mongo_conn *c, int hit, const uint8_t key[12], const char *rule, const char *to, int64_t at, uint8_t id_out[12]) {
    bson_t d; bson_init(&d);
    uint8_t id[12]; if (bson_oid_generate(id)) return -1;
    bson_append_oid(&d, "_id", id);
    if (hit) { bson_append_cstr(&d, "kind", "hit"); bson_append_oid(&d, "webhook_id", key); }
    else { bson_append_cstr(&d, "kind", "rule"); bson_append_oid(&d, "rule_id", key); bson_append_cstr(&d, "rule_name", rule); }
    bson_append_cstr(&d, "category", "test");
    bson_append_cstr(&d, "status", "open");
    bson_append_cstr(&d, "event", "SECRET-PAYLOAD-xyz");
    bson_append_datetime(&d, "matched_at", at);
    bson_append_cstr(&d, "email_state", "pending");
    if (to) bson_append_cstr(&d, "email_to", to);
    int rc = bson_finish(&d);
    if (!rc) rc = mongo_insert_one(c, COLL, &d);
    bson_free(&d);
    if (id_out) memcpy(id_out, id, 12);
    return rc;
}

/* M15: a rule alert with its own category and (optionally) event_id */
static int add_alert_ev(mongo_conn *c, const uint8_t key[12], const char *rule, const char *cat, const uint8_t *eid, int64_t at, uint8_t id_out[12]) {
    bson_t d; bson_init(&d);
    uint8_t id[12]; if (bson_oid_generate(id)) return -1;
    bson_append_oid(&d, "_id", id);
    bson_append_cstr(&d, "kind", "rule"); bson_append_oid(&d, "rule_id", key); bson_append_cstr(&d, "rule_name", rule);
    bson_append_cstr(&d, "category", cat);
    if (eid) bson_append_oid(&d, "event_id", eid);
    bson_append_cstr(&d, "status", "open");
    bson_append_datetime(&d, "matched_at", at);
    bson_append_cstr(&d, "email_state", "pending");
    int rc = bson_finish(&d);
    if (!rc) rc = mongo_insert_one(c, COLL, &d);
    bson_free(&d);
    if (id_out) memcpy(id_out, id, 12);
    return rc;
}

typedef struct { char state[16], status[16], err[128]; int attempts; int64_t at; int found; } adoc;
static int adoc_cb(const uint8_t *d, size_t l, void *ud) {
    adoc *a = ud; bson_iter it; str_t s; int64_t x;
    a->found = 1;
    if (bson_find(d, l, "email_state", &it) == 1 && bson_iter_utf8(&it, &s) == 0) (void)snprintf(a->state, sizeof a->state, "%.*s", (int)s.n, s.p);
    if (bson_find(d, l, "status", &it) == 1 && bson_iter_utf8(&it, &s) == 0) (void)snprintf(a->status, sizeof a->status, "%.*s", (int)s.n, s.p);
    if (bson_find(d, l, "email_err", &it) == 1 && bson_iter_utf8(&it, &s) == 0) (void)snprintf(a->err, sizeof a->err, "%.*s", (int)s.n, s.p);
    if (bson_find(d, l, "email_attempts", &it) == 1 && bson_iter_as_int64(&it, &x) == 0) a->attempts = (int)x;
    if (bson_find(d, l, "email_at", &it) == 1) (void)bson_iter_datetime(&it, &a->at);
    return 0;
}
static adoc get(mongo_conn *c, const uint8_t id[12]) {
    adoc a; memset(&a, 0, sizeof a);
    bson_t f; bson_init(&f); bson_append_oid(&f, "_id", id);
    if (bson_finish(&f) == 0) (void)mongo_find_ex(c, COLL, &f, NULL, NULL, 1, 5000, adoc_cb, &a);
    bson_free(&f);
    return a;
}
static char LOGC[64] = "notify_test_log";   /* + pid, like COLL */
static void drop_coll(mongo_conn *c, const char *name) {
    bson_t d; bson_init(&d); bson_append_cstr(&d, "drop", name);
    buf_t r = { 0 };
    if (bson_finish(&d) == 0) (void)mongo_command(c, &d, &r);
    bson_free(&d); buf_free(&r);
}
static void drop(mongo_conn *c) { drop_coll(c, COLL); }

/* notify_log rows: kind NULL = any; ok -1 = any. -1 on error. */
static int64_t log_rows(mongo_conn *c, const char *kind, int ok) {
    bson_t cmd; bson_init(&cmd);
    bson_append_cstr(&cmd, "count", LOGC);
    bson_append_doc_begin(&cmd, "query");
    if (kind) bson_append_cstr(&cmd, "kind", kind);
    if (ok >= 0) bson_append_bool(&cmd, "ok", ok);
    bson_append_doc_end(&cmd);
    buf_t r = { 0 }; bson_iter it; int64_t n = -1;
    if (bson_finish(&cmd) == 0 && mongo_command(c, &cmd, &r) == 0 && bson_find(r.p, r.len, "n", &it) == 1 && bson_iter_as_int64(&it, &n) != 0) n = -1;
    bson_free(&cmd); buf_free(&r);
    return n;
}
static int add_log(mongo_conn *c, int64_t at, int ok, const char *err) {
    bson_t d; bson_init(&d);
    uint8_t id[12]; if (bson_oid_generate(id)) return -1;
    bson_append_oid(&d, "_id", id);
    bson_append_datetime(&d, "at", at);
    bson_append_cstr(&d, "kind", "digest");
    bson_append_bool(&d, "ok", ok);
    if (err) bson_append_cstr(&d, "err", err);
    int rc = bson_finish(&d);
    if (!rc) rc = mongo_insert_one(c, LOGC, &d);
    bson_free(&d);
    return rc;
}
/* 1 if LOGC has index at_ttl {at:1} with expireAfterSeconds 172800. */
static int log_ttl_ok(mongo_conn *c) {
    bson_t cmd; bson_init(&cmd); bson_append_cstr(&cmd, "listIndexes", LOGC);
    buf_t r = { 0 }; int found = 0;
    bson_iter it, a, e;
    const uint8_t *ad, *ed; size_t al, el;
    if (bson_finish(&cmd) == 0 && mongo_command(c, &cmd, &r) == 0 && bson_find(r.p, r.len, "cursor.firstBatch", &it) == 1 &&
        bson_iter_doc(&it, &ad, &al) == 0 && bson_iter_init(&a, ad, al) == 0) {
        while (bson_iter_next(&a) > 0) {
            str_t nm; int64_t ttl = 0, k = 0;
            if (bson_iter_doc(&a, &ed, &el) != 0) continue;
            if (bson_find(ed, el, "name", &e) != 1 || bson_iter_utf8(&e, &nm) != 0 || nm.n != 6 || memcmp(nm.p, "at_ttl", 6)) continue;
            if (bson_find(ed, el, "expireAfterSeconds", &e) == 1 && bson_iter_as_int64(&e, &ttl) == 0 &&
                bson_find(ed, el, "key.at", &e) == 1 && bson_iter_as_int64(&e, &k) == 0 && ttl == 172800 && k == 1) found = 1;
        }
    }
    bson_free(&cmd); buf_free(&r);
    return found;
}
static int64_t jint(const char *js, const char *key) {   /* "key":<int> in a flat JSON object; -1 if absent */
    char pat[64]; (void)snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(js, pat);
    return p ? strtoll(p + strlen(pat), NULL, 10) : -1;
}

/* M13-P: the send log survives restarts (conf() = restart: memory is reset, the count is re-read from notify_log). */
static void test_send_log(mongo_conn *c) {
    int st; char out[1024];
    int64_t now = wall_ms();
    drop_coll(c, LOGC);
    /* test route: needs a db, writes one row per attempt */
    g_base = BASE_B; conf(450);   /* D67: a second base_url, no trailing '/' */
    srv_mode(-1, -1);
    CHECK(call(notify_test, c, "{\"to\":\"other@test.org\"}", &st, out, sizeof out) == 0 && st == 200 && strcmp(out, "{\"ok\":true,\"to\":\"other@test.org\"}") == 0);
    CHECK(srv_msgs() == 1 && srv_find("Subject: [gaia SIEM] test email") == 0);
    CHECK(srv_find("\r\n\r\n" BASE_B "/\r\n") == 0 && srv_find("https://gaia") < 0 && srv_find("siem-a.test") < 0);
    g_base = BASE_A;
    CHECK(log_rows(c, "test", 1) == 1 && log_rows(c, NULL, -1) == 1);
    CHECK(log_ttl_ok(c) == 1);   /* created at the first seed */
    CHECK(call(notify_test, c, NULL, &st, out, sizeof out) == 0 && st == 429 && strstr(out, "rate_limited"));
    CHECK(log_rows(c, NULL, -1) == 1);
    conf(450);   /* restart: resets the 10 s gap, NOT the count */
    srv_mode(ST_RCPT, -1);
    CHECK(call(notify_test, c, "{}", &st, out, sizeof out) == 0 && st == 502 && strncmp(out, "{\"error\":\"smtp_failed\",\"detail\":\"RCPT TO: 554", 45) == 0);
    CHECK(strstr(out, "s3cr3t") == NULL);
    CHECK(log_rows(c, "test", 0) == 1 && log_rows(c, NULL, -1) == 2);   /* failed attempts count too (D65) */
    conf(450);   /* restart: sent_last_day, last_sent_at and last_error come back from the log */
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && st == 200);
    CHECK(jint(out, "sent_last_day") == 2 && strstr(out, "\"send_log_ok\":true,\"cap_reached\":false") && strstr(out, "\"last_sent_at\":\"") &&
          strstr(out, "\"last_error\":\"RCPT TO: 554"));
    /* the live bug: cap 1/day, one sent, restart -> still refused */
    drop_coll(c, LOGC);
    srv_mode(-1, -1);
    conf(1);
    CHECK(call(notify_test, c, NULL, &st, out, sizeof out) == 0 && st == 200 && strstr(out, "dest@test.org"));
    conf(1);
    CHECK(call(notify_test, c, NULL, &st, out, sizeof out) == 0 && st == 429 && strstr(out, "daily_cap") && srv_msgs() == 1);

    /* restart simulation: N rows seeded -> status shows N; rows older than 24 h do not count */
    drop_coll(c, LOGC);
    for (int i = 0; i < 5; i++) CHECK(add_log(c, now - 3600000LL * (i + 1), i != 0, i == 0 ? "MAIL FROM: 451 later" : NULL) == 0);
    CHECK(add_log(c, now - 25 * 3600000LL, 1, NULL) == 0);   /* yesterday: not counted */
    conf(450);
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && st == 200);
    CHECK(jint(out, "sent_last_day") == 5 && strstr(out, "\"send_log_ok\":true,\"cap_reached\":false") && strstr(out, "\"last_error\":\"MAIL FROM: 451 later\""));
    /* at the cap: a pending alert stays pending, no SMTP, no new row */
    conf(5);
    uint8_t rk[12], aid[12];
    CHECK(bson_oid_generate(rk) == 0 && add_alert(c, 0, rk, "Seeded cap", NULL, now - 1000, aid) == 0);
    srv_mode(-1, -1);
    CHECK(notify_tick() == 0 && srv_msgs() == 0 && !strcmp(get(c, aid).state, "pending") && log_rows(c, NULL, -1) == 6);
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && strstr(out, "\"sent_last_day\":5,\"send_log_ok\":true,\"cap_reached\":true,\"pending\":1,"));
    /* one more allowed -> it goes, and its row is a digest */
    conf(6);
    CHECK(notify_tick() == 1 && srv_msgs() == 1 && !strcmp(get(c, aid).state, "sent") && log_rows(c, "digest", 1) == 6 && log_rows(c, NULL, -1) == 7);

    /* fail safe: send log unreadable at start -> cap held as reached; pending stays pending; test refused */
    notify_set_log_collection("bad$coll");
    conf(450);
    CHECK(bson_oid_generate(rk) == 0 && add_alert(c, 0, rk, "Fail safe", NULL, now - 500, aid) == 0);
    srv_mode(-1, -1);
    CHECK(notify_tick() == 0 && srv_msgs() == 0 && !strcmp(get(c, aid).state, "pending"));
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && st == 200 && strstr(out, "\"send_log_ok\":false,\"cap_reached\":true"));
    CHECK(call(notify_test, c, NULL, &st, out, sizeof out) == 0 && st == 503 && strstr(out, "db_unavailable") && srv_msgs() == 0);
    /* readable again -> seeded at the next poll, mail flows */
    notify_set_log_collection(LOGC);
    CHECK(notify_tick() == 1 && srv_msgs() == 1 && !strcmp(get(c, aid).state, "sent") && log_rows(c, NULL, -1) == 8);
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && strstr(out, "\"sent_last_day\":7,\"send_log_ok\":true,\"cap_reached\":false,\"pending\":0,"));
    drop_coll(c, LOGC);   /* the D65 tests below start a fresh day */
}

static void test_mongo(void) {
    if (load_conf()) { puts("notify_test: mongo part SKIP (no conf)"); return; }
    mongo_cfg mc = { .host = mhost, .port = mport, .user = muser, .pass = mpass, .authdb = mauthdb, .db = mdb, .timeout_ms = 5000 };
    if (dbpool_init(&mc, 2) != 0) { puts("notify_test: mongo part SKIP (pool)"); return; }
    mongo_conn *c = dbpool_get(5000);
    if (!c) { puts("notify_test: mongo part SKIP (mongo unreachable)"); dbpool_fini(); return; }
    explicit_bzero(mpass, sizeof mpass);
    (void)snprintf(COLL, sizeof COLL, "notify_test_alerts_%ld", (long)getpid());
    notify_set_collection(COLL);
    (void)snprintf(LOGC, sizeof LOGC, "notify_test_log_%ld", (long)getpid());
    notify_set_log_collection(LOGC);
    drop(c);
    test_send_log(c);
    conf(450);
    srv_mode(-1, -1);
    int64_t t = wall_ms() - 60000;
    uint8_t ra[12], rb[12], wh[12], id[16][12];
    CHECK(bson_oid_generate(ra) == 0 && bson_oid_generate(rb) == 0 && bson_oid_generate(wh) == 0);

    /* D65: two rule types interleaved + one hit type -> one email per type, counts coalesced */
    CHECK(add_alert(c, 0, ra, "Rule A", NULL, t + 1, id[0]) == 0);
    CHECK(add_alert(c, 0, rb, "Rule B", NULL, t + 2, id[1]) == 0);
    CHECK(add_alert(c, 0, ra, "Rule A", NULL, t + 3, id[2]) == 0);
    CHECK(add_alert(c, 0, rb, "Rule B", NULL, t + 4, id[3]) == 0);
    CHECK(add_alert(c, 0, ra, "Rule A", NULL, t + 5, id[4]) == 0);
    CHECK(add_alert(c, 1, wh, NULL, NULL, t + 6, id[5]) == 0);
    int n = notify_tick();
    CHECK(n == 3 && srv_msgs() == 3);
    int ia = srv_find("Subject: [gaia SIEM] Rule A: 3 new alerts\r\n"), ib = srv_find("Subject: [gaia SIEM] Rule B: 2 new alerts\r\n");
    CHECK(ia >= 0 && ib >= 0 && srv_find("Subject: =?UTF-8?B?") >= 0);
    CHECK(srv_find("SECRET-PAYLOAD") < 0 && srv_find("s3cr3t") < 0 && srv_find("https://gaia") < 0);
    CHECK(ia >= 0 && ib >= 0 && srv_find("\r\nReview: " LINK_A "/\r\n") >= 0 && srv_find(LINK_A "//") < 0);   /* D67 */
    pthread_mutex_lock(&S_mu);
    CHECK(ia >= 0 && strstr(S.data[ia], "Rule A") && strstr(S.data[ia], "category: test") && !strstr(S.data[ia], "Rule B"));
    pthread_mutex_unlock(&S_mu);
    {   /* D66 deep links: the group link first, then each alert line followed by its own link line */
        char hx[25], want[160];
        pthread_mutex_lock(&S_mu);
        int ih = 3 - ia - ib;   /* the hit email: the third message */
        bson_oid_to_hex(ra, hx);
        (void)snprintf(want, sizeof want, "\r\n\r\nView all 3 alerts of this type: " LINK_A "/#alerts/rule/%s\r\n", hx);
        CHECK(ia >= 0 && strstr(S.data[ia], want) != NULL);
        for (int k = 0; k < 5; k += 2) {
            bson_oid_to_hex(id[k], hx);
            (void)snprintf(want, sizeof want, "id: %s\r\n" LINK_A "/#alert/%s\r\n", hx, hx);
            CHECK(ia >= 0 && strstr(S.data[ia], want) != NULL);
        }
        bson_oid_to_hex(id[1], hx);
        CHECK(ia >= 0 && !strstr(S.data[ia], hx));   /* Rule B's alert is not in Rule A's email */
        bson_oid_to_hex(wh, hx);
        (void)snprintf(want, sizeof want, "View all 1 alert of this type: " LINK_A "/#alerts/hit/%s\r\n", hx);
        CHECK(ih >= 0 && ih < 3 && strstr(S.data[ih], want) != NULL && !strstr(S.data[ih], "#alerts/rule/"));
        bson_oid_to_hex(id[5], hx);
        (void)snprintf(want, sizeof want, "\r\n" LINK_A "/#alert/%s\r\n", hx);
        CHECK(ih >= 0 && ih < 3 && strstr(S.data[ih], want) != NULL);
        pthread_mutex_unlock(&S_mu);
    }
    adoc a0 = get(c, id[0]), a2 = get(c, id[2]), a4 = get(c, id[4]), a5 = get(c, id[5]);
    CHECK(!strcmp(a0.state, "sent") && !strcmp(a2.state, "sent") && !strcmp(a5.state, "sent") && a0.at && a0.at == a4.at && a0.at == a2.at);
    CHECK(!strcmp(a0.status, "open"));   /* only email_* fields change */
    /* window still open for A: a new A waits; B is idle */
    srv_mode(-1, -1);
    CHECK(add_alert(c, 0, ra, "Rule A", NULL, t + 7, id[6]) == 0);
    CHECK(notify_tick() == 0 && srv_msgs() == 0 && !strcmp(get(c, id[6]).state, "pending"));
    usleep(PAST_US);
    CHECK(notify_tick() == 1 && srv_find("Subject: [gaia SIEM] Rule A: 1 new alert\r\n") == 0 && !strcmp(get(c, id[6]).state, "sent"));

    /* grouping by recipient */
    usleep(PAST_US);
    srv_mode(-1, -1);
    CHECK(add_alert(c, 0, rb, "Rule B", "x@test.org", t + 8, id[7]) == 0);
    CHECK(add_alert(c, 0, rb, "Rule B", "x@test.org", t + 9, id[8]) == 0);
    CHECK(add_alert(c, 0, rb, "Rule B", NULL, t + 10, id[9]) == 0);
    CHECK(notify_tick() == 2 && srv_msgs() == 2);
    pthread_mutex_lock(&S_mu);
    int x = strcmp(S.rcpt[0], "x@test.org") == 0 ? 0 : 1;
    CHECK(strcmp(S.rcpt[x], "x@test.org") == 0 && strstr(S.data[x], "Rule B: 2 new alerts") && strcmp(S.rcpt[1 - x], "dest@test.org") == 0 &&
          strstr(S.data[1 - x], "Rule B: 1 new alert\r\n"));
    pthread_mutex_unlock(&S_mu);

    /* retry -> failed after 3 attempts; the rest of the alert untouched */
    usleep(PAST_US);
    srv_mode(ST_RCPT, -1);
    CHECK(add_alert(c, 0, ra, "Rule A", NULL, t + 11, id[10]) == 0);
    CHECK(notify_tick() == 0);
    adoc f1 = get(c, id[10]);
    CHECK(!strcmp(f1.state, "pending") && f1.attempts == 1 && strstr(f1.err, "RCPT TO: 554"));
    usleep(PAST_US); (void)notify_tick();
    { adoc f2 = get(c, id[10]); CHECK(!strcmp(f2.state, "pending") && f2.attempts == 2); }
    usleep(PAST_US); (void)notify_tick();
    adoc f3 = get(c, id[10]);
    CHECK(!strcmp(f3.state, "failed") && f3.attempts == 3 && f3.at && !strcmp(f3.status, "open") && !strstr(f3.err, "s3cr3t"));
    /* invalid email_to -> failed at once */
    srv_mode(-1, -1);
    CHECK(add_alert(c, 0, rb, "Rule B", "not an address", t + 12, id[11]) == 0);
    usleep(PAST_US); (void)notify_tick();
    CHECK(!strcmp(get(c, id[11]).state, "failed") && srv_msgs() == 0);

    /* daily cap: 2/day, 3 types pending -> 2 emails, 1 stays pending; status shows it; test email refused */
    drop_coll(c, LOGC);   /* fresh day */
    conf(2);
    uint8_t r3[3][12];
    for (int i = 0; i < 3; i++) { CHECK(bson_oid_generate(r3[i]) == 0); CHECK(add_alert(c, 0, r3[i], "Cap rule", NULL, t + 20 + i, id[12 + i]) == 0); }
    CHECK(notify_tick() == 2 && srv_msgs() == 2);
    CHECK(!strcmp(get(c, id[14]).state, "pending"));
    int st; char out[1024];
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && st == 200);
    { static const char want[] = "{\"enabled\":true,\"configured\":true,\"default_to\":\"dest@test.org\",\"from\":\"bot@test.org\",\"throttle_ms\":" THROT_STR ","
                       "\"max_per_day\":2,\"sent_last_day\":2,\"send_log_ok\":true,\"cap_reached\":true,\"pending\":1,\"last_sent_at\":\""; CHECK(strncmp(out, want, sizeof want - 1) == 0); }
    CHECK(strstr(out, "Z\",\"last_error\":null}") != NULL);
    json_doc *jd = NULL;
    CHECK(json_parse(out, strlen(out), &jd) == 0 && json_typeof(json_root(jd)) == JSON_OBJ);
    json_free(jd);
    CHECK(call(notify_test, c, NULL, &st, out, sizeof out) == 0 && st == 429 && strstr(out, "daily_cap"));
    usleep(PAST_US);
    CHECK(notify_tick() == 0 && !strcmp(get(c, id[14]).state, "pending"));

    /* thread: start, an alert gets mailed within a few polls, stop */
    conf(450);
    srv_mode(-1, -1);
    CHECK(notify_start() == 0);
    int64_t w0 = wall_ms();
    while (srv_msgs() < 1 && wall_ms() - w0 < 5000) usleep(50000);
    notify_stop();
    CHECK(srv_msgs() == 1 && srv_find("Cap rule: 1 new alert") >= 0);
    CHECK(!strcmp(get(c, id[14]).state, "sent"));
    CHECK(call(notify_status, c, NULL, &st, out, sizeof out) == 0 && st == 200 && strstr(out, "\"pending\":0,") && strstr(out, "\"cap_reached\":false"));

    /* M15 Q-M15-4: "Process tree:" deep link after the alert link, only for category endpoint with an event_id */
    {
        uint8_t rp[12], e1[12], e2[12], e3[12], ai[4][12];
        CHECK(bson_oid_generate(rp) == 0 && bson_oid_generate(e1) == 0 && bson_oid_generate(e2) == 0 && bson_oid_generate(e3) == 0);
        int64_t t2 = wall_ms() - 30000;
        CHECK(add_alert_ev(c, rp, "Tree rule", "endpoint", e1, t2 + 1, ai[0]) == 0);
        CHECK(add_alert_ev(c, rp, "Tree rule", "test", e2, t2 + 2, ai[1]) == 0);          /* not endpoint: no link */
        CHECK(add_alert_ev(c, rp, "Tree rule", "endpoint", NULL, t2 + 3, ai[2]) == 0);    /* no event_id: no link */
        CHECK(add_alert_ev(c, rp, "Tree rule", "Endpoint", e3, t2 + 4, ai[3]) == 0);      /* exact match only */
        srv_mode(-1, -1);
        CHECK(notify_tick() == 1 && srv_msgs() == 1);
        int ix = srv_find("Subject: [gaia SIEM] Tree rule: 4 new alerts\r\n");
        CHECK(ix == 0);
        char hx[25], hy[25], want[400];
        pthread_mutex_lock(&S_mu);
        if (ix == 0) {
            const char *body = S.data[0];
            bson_oid_to_hex(ai[0], hx); bson_oid_to_hex(e1, hy);
            (void)snprintf(want, sizeof want, "id: %s\r\n" LINK_A "/#alert/%s\r\nProcess tree: " LINK_A "/#tree/%s\r\n", hx, hx, hy);
            CHECK(strstr(body, want) != NULL);
            const char *f = strstr(body, "Process tree: ");
            CHECK(f && !strstr(f + 1, "Process tree: "));                                 /* exactly one */
            bson_oid_to_hex(e2, hy); CHECK(!strstr(body, hy));
            bson_oid_to_hex(e3, hy); CHECK(!strstr(body, hy));
            CHECK(!strstr(body, "#tree//") && !strstr(body, LINK_A "//"));
            for (int k = 1; k < 4; k++) {   /* the others: alert link, then straight to the next line */
                bson_oid_to_hex(ai[k], hx);
                (void)snprintf(want, sizeof want, LINK_A "/#alert/%s\r\nProcess tree", hx);
                CHECK(strstr(body, want) == NULL);
            }
        }
        pthread_mutex_unlock(&S_mu);
        for (int k = 0; k < 4; k++) CHECK(!strcmp(get(c, ai[k]).state, "sent"));
    }

    drop(c);
    drop_coll(c, LOGC);
    dbpool_put(c, !mongo_is_open(c));
    dbpool_fini();
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    if (setup_tls()) { fprintf(stderr, "notify_test: test CA / fake server setup failed\n"); return 1; }
    (void)snprintf(g_secret, sizeof g_secret, "%s/smtp.secret", g_dir);
    notify_connect_ms = 2000; notify_io_ms = 2000;
    test_addr();
    test_smtp();
    test_secret_and_routes_nodb();
    test_mongo();
    pthread_mutex_lock(&S_mu); S.stop = 1; pthread_mutex_unlock(&S_mu);
    pthread_join(S_thr, NULL);
    close(S.lfd); SSL_CTX_free(S.ctx);
    char cmd[400]; (void)snprintf(cmd, sizeof cmd, "rm -rf %s", g_dir);
    (void)sh(cmd);
    printf("notify_test: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
