/* mongo_fault_test.c — hostile-server tests for mongo.c using a fake server on 127.0.0.1.
 * build/run: make -f tests/Makefile.mongo test */
#include "mongo.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

enum {
    C_TRUNC_HDR, C_LEN_LT16, C_LEN_LT_MIN, C_LEN_HUGE, C_BAD_RESPTO, C_BAD_OPCODE, C_FLAG_CKSUM,
    C_FLAG_MORE, C_FLAG_UNKNOWN, C_KIND1_FIRST, C_TRAIL_BAD_K1, C_TRAIL_JUNK, C_BODY_GT_FRAME,
    C_BODY_LT_FRAME, C_BODY_BAD_BSON, C_OK0, C_NO_OK, C_SILENT, C_CLOSE_MID, C_TRICKLE, C_GOOD,
    C_DUPKEY, C_HELLO_NOWIRE, C_HELLO_GARBAGE, C_HELLO_SILENT, C_NCASES
};

static int g_case, g_lfd, g_port;

static int rd_full(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while (n) { ssize_t r = recv(fd, b, n, 0); if (r <= 0) return -1; b += r; n -= (size_t)r; }
    return 0;
}
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static int wr_full(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n) { ssize_t w = send(fd, b, n, MSG_NOSIGNAL); if (w <= 0) return -1; b += w; n -= (size_t)w; }
    return 0;
}
/* read one request, return its requestID (0 on failure) */
static uint32_t read_req(int fd) {
    uint8_t h[16];
    if (rd_full(fd, h, 16)) return 0;
    uint32_t len; memcpy(&len, h, 4);
    uint32_t id; memcpy(&id, h + 4, 4);
    if (len < 16 || len > (1u << 24)) return 0;
    uint8_t *rest = malloc(len - 16 + 1);
    if (!rest) return 0;
    int rc = rd_full(fd, rest, len - 16);
    free(rest);
    return rc ? 0 : id;
}
/* frame = 16B header + payload; lenfield overrides the header length when nonzero */
static int send_frame(int fd, uint32_t lenfield, uint32_t respto, uint32_t op, const uint8_t *pl, size_t n) {
    uint8_t *f = malloc(16 + n);
    if (!f) return -1;
    put32(f, lenfield ? lenfield : (uint32_t)(16 + n)); put32(f + 4, 7); put32(f + 8, respto); put32(f + 12, op);
    if (n) memcpy(f + 16, pl, n);
    int rc = wr_full(fd, f, 16 + n);
    free(f);
    return rc;
}
/* OP_MSG payload: flags + kind0 + doc, then extra bytes */
static size_t msg_payload(uint8_t *out, uint32_t flags, uint8_t kind, const bson_t *doc,
                          const uint8_t *extra, size_t en) {
    put32(out, flags); out[4] = kind;
    memcpy(out + 5, bson_data(doc), bson_len(doc));
    size_t n = 5 + bson_len(doc);
    if (en) { memcpy(out + n, extra, en); n += en; }
    return n;
}
static void hello_doc(bson_t *d, int wire) {
    bson_init(d);
    bson_append_bool(d, "isWritablePrimary", 1);
    if (wire) bson_append_int32(d, "maxWireVersion", 17);
    bson_append_int32(d, "maxMessageSizeBytes", 48000000);
    bson_append_double(d, "ok", 1.0);
    bson_finish(d);
}
static void ok_doc(bson_t *d, int ok) { bson_init(d); if (ok >= 0) bson_append_double(d, "ok", ok); bson_finish(d); }

static void hostile(int fd, uint32_t id, int cs) {
    uint8_t pl[512]; size_t n; bson_t d;
    ok_doc(&d, 1);
    switch (cs) {
    case C_TRUNC_HDR: { uint8_t h[8] = {0}; wr_full(fd, h, 8); break; }
    case C_LEN_LT16: send_frame(fd, 10, id, 2013, NULL, 0); break;
    case C_LEN_LT_MIN: n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 19, id, 2013, pl, n); break;
    case C_LEN_HUGE: n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0x7fffffffu, id, 2013, pl, n); break;
    case C_BAD_RESPTO: n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0, id + 1, 2013, pl, n); break;
    case C_BAD_OPCODE: n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0, id, 2012, pl, n); break;
    case C_FLAG_CKSUM: n = msg_payload(pl, 1, 0, &d, (const uint8_t *)"\0\0\0\0", 4); send_frame(fd, 0, id, 2013, pl, n); break;
    case C_FLAG_MORE: n = msg_payload(pl, 2, 0, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); break;
    case C_FLAG_UNKNOWN: n = msg_payload(pl, 4, 0, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); break;
    case C_KIND1_FIRST: n = msg_payload(pl, 0, 1, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); break;
    case C_TRAIL_BAD_K1: { uint8_t x[] = {1, 0xff, 0xff, 0xff, 0x7f, 'a', 0}; n = msg_payload(pl, 0, 0, &d, x, sizeof x); send_frame(fd, 0, id, 2013, pl, n); break; }
    case C_TRAIL_JUNK: { uint8_t x[] = {9, 9, 9}; n = msg_payload(pl, 0, 0, &d, x, sizeof x); send_frame(fd, 0, id, 2013, pl, n); break; }
    case C_BODY_GT_FRAME: n = msg_payload(pl, 0, 0, &d, NULL, 0); put32(pl + 5, (uint32_t)bson_len(&d) + 50); send_frame(fd, 0, id, 2013, pl, n); break;
    case C_BODY_LT_FRAME: n = msg_payload(pl, 0, 0, &d, NULL, 0); put32(pl + 5, 4); send_frame(fd, 0, id, 2013, pl, n); break;
    case C_BODY_BAD_BSON: n = msg_payload(pl, 0, 0, &d, NULL, 0); pl[5 + 4] = 0x7e; send_frame(fd, 0, id, 2013, pl, n); break;  /* unknown type tag */
    case C_OK0: {
        bson_t e; bson_init(&e); bson_append_double(&e, "ok", 0); bson_append_cstr(&e, "errmsg", "nope"); bson_append_int32(&e, "code", 13); bson_finish(&e);
        n = msg_payload(pl, 0, 0, &e, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); bson_free(&e); break; }
    case C_DUPKEY: {
        bson_t e; bson_init(&e); bson_append_double(&e, "ok", 1); bson_append_int32(&e, "n", 0);
        bson_append_array_begin(&e, "writeErrors"); bson_append_doc_begin(&e, "0"); bson_append_int32(&e, "code", 11000); bson_append_cstr(&e, "errmsg", "dup"); bson_append_doc_end(&e); bson_append_array_end(&e);
        bson_finish(&e);
        n = msg_payload(pl, 0, 0, &e, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); bson_free(&e); break; }
    case C_NO_OK: { bson_free(&d); ok_doc(&d, -1); n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); break; }
    case C_SILENT: usleep(1500 * 1000); break;
    case C_CLOSE_MID: n = msg_payload(pl, 0, 0, &d, NULL, 0); { uint8_t *f = malloc(16 + n); put32(f, 16 + (uint32_t)n + 40); put32(f + 4, 7); put32(f + 8, id); put32(f + 12, 2013); memcpy(f + 16, pl, n); wr_full(fd, f, 16 + n - 3); free(f); } break;
    case C_TRICKLE: { n = msg_payload(pl, 0, 0, &d, NULL, 0); uint8_t *f = malloc(16 + n); put32(f, 16 + (uint32_t)n); put32(f + 4, 7); put32(f + 8, id); put32(f + 12, 2013); memcpy(f + 16, pl, n);
        for (size_t i = 0; i < 16 + n; i++) { if (wr_full(fd, f + i, 1)) break; usleep(60 * 1000); } free(f); break; }
    case C_GOOD: n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); break;
    default: break;
    }
    bson_free(&d);
}

static void *server(void *arg) {
    (void)arg;
    int cs = g_case;
    int fd = accept(g_lfd, NULL, NULL);
    if (fd < 0) return NULL;
    uint32_t id = read_req(fd);
    if (id) {
        if (cs >= C_HELLO_NOWIRE) {
            bson_t d; uint8_t pl[512]; size_t n;
            if (cs == C_HELLO_NOWIRE) { hello_doc(&d, 0); n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); bson_free(&d); }
            else if (cs == C_HELLO_GARBAGE) { memset(pl, 0xAB, 40); send_frame(fd, 0, id, 2013, pl, 40); }
            else usleep(1500 * 1000);
        } else {
            bson_t d; uint8_t pl[512]; size_t n;
            hello_doc(&d, 1); n = msg_payload(pl, 0, 0, &d, NULL, 0); send_frame(fd, 0, id, 2013, pl, n); bson_free(&d);
            id = read_req(fd);
            if (id) hostile(fd, id, cs);
            if (cs == C_GOOD) { id = read_req(fd); (void)id; }
        }
    }
    close(fd);
    return NULL;
}

static int64_t now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }

static void run_case(int cs, const char *name, int connect_expect, int want_rc, int want_open) {
    pthread_t th;
    g_case = cs;
    if (pthread_create(&th, NULL, server, NULL)) { CHECK(0); return; }
    mongo_cfg cfg = { .host = "127.0.0.1", .port = g_port, .db = "t", .timeout_ms = 400 };
    mongo_conn *c = NULL;
    int64_t t0 = now_ms();
    int rc = mongo_connect(&cfg, &c);
    int ok = 1;
    if (cs >= C_HELLO_NOWIRE) {
        ok = rc == connect_expect && c == NULL;
        if (!ok) fprintf(stderr, "  %s: connect rc=%d want %d\n", name, rc, connect_expect);
    } else {
        ok = rc == 0 && c;
        if (ok) {
            bson_t cmd; bson_init(&cmd); bson_append_int32(&cmd, "ping", 1); bson_finish(&cmd);
            buf_t rep = {0};
            if (cs == C_DUPKEY) { bson_t doc; bson_init(&doc); bson_append_int32(&doc, "a", 1); bson_finish(&doc); rc = mongo_insert_one(c, "x", &doc); bson_free(&doc); }
            else rc = mongo_command(c, &cmd, &rep);
            if (rc != want_rc || mongo_is_open(c) != want_open) { ok = 0; fprintf(stderr, "  %s: rc=%d (want %d) open=%d (want %d)\n", name, rc, want_rc, mongo_is_open(c), want_open); }
            if (!want_open) {
                int rc2 = mongo_command(c, &cmd, &rep);
                if (rc2 != -EPIPE) { ok = 0; fprintf(stderr, "  %s: follow-up rc=%d want -EPIPE\n", name, rc2); }
            }
            if (cs == C_OK0) { if (mongo_last_code(c) != 13 || strcmp(mongo_last_error(c), "nope")) ok = 0; }
            buf_free(&rep); bson_free(&cmd);
        } else fprintf(stderr, "  %s: connect failed rc=%d\n", name, rc);
    }
    int64_t el = now_ms() - t0;
    if (el > 1300) { ok = 0; fprintf(stderr, "  %s: took %lld ms (deadline not honored)\n", name, (long long)el); }
    if (!ok) { fprintf(stderr, "FAIL case %s\n", name); fails++; }
    mongo_close(c);
    pthread_join(th, NULL);
}

int main(void) {
    int one = 1;
    g_lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(g_lfd >= 0);
    setsockopt(g_lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (bind(g_lfd, (struct sockaddr *)&a, sizeof a) || listen(g_lfd, 4)) { perror("bind"); return 1; }
    socklen_t al = sizeof a; getsockname(g_lfd, (struct sockaddr *)&a, &al);
    g_port = ntohs(a.sin_port);

    run_case(C_GOOD, "good", 0, 0, 1);
    run_case(C_TRUNC_HDR, "truncated-header", 0, -ECONNRESET, 0);
    run_case(C_LEN_LT16, "len<16", 0, -EPROTO, 0);
    run_case(C_LEN_LT_MIN, "len<min-reply", 0, -EPROTO, 0);
    run_case(C_LEN_HUGE, "len>max", 0, -EPROTO, 0);
    run_case(C_BAD_RESPTO, "bad-responseTo", 0, -EPROTO, 0);
    run_case(C_BAD_OPCODE, "bad-opcode", 0, -EPROTO, 0);
    run_case(C_FLAG_CKSUM, "flag-checksum", 0, -EPROTO, 0);
    run_case(C_FLAG_MORE, "flag-moreToCome", 0, -EPROTO, 0);
    run_case(C_FLAG_UNKNOWN, "flag-unknown-bit", 0, -EPROTO, 0);
    run_case(C_KIND1_FIRST, "kind1-first", 0, -EPROTO, 0);
    run_case(C_TRAIL_BAD_K1, "trailing-kind1-bad-size", 0, -EPROTO, 0);
    run_case(C_TRAIL_JUNK, "trailing-junk-section", 0, -EPROTO, 0);
    run_case(C_BODY_GT_FRAME, "body-len>frame", 0, -EPROTO, 0);
    run_case(C_BODY_LT_FRAME, "body-len<frame", 0, -EPROTO, 0);
    run_case(C_BODY_BAD_BSON, "body-bad-bson", 0, -EPROTO, 0);
    run_case(C_OK0, "ok:0-errmsg", 0, -EPERM, 1);
    run_case(C_DUPKEY, "writeErrors-dupkey", 0, -EEXIST, 1);
    run_case(C_NO_OK, "no-ok-field", 0, -EPROTO, 1);
    run_case(C_SILENT, "silent-timeout", 0, -ETIMEDOUT, 0);
    run_case(C_CLOSE_MID, "peer-close-mid-frame", 0, -ECONNRESET, 0);
    run_case(C_TRICKLE, "slow-trickle", 0, -ETIMEDOUT, 0);
    run_case(C_HELLO_NOWIRE, "hello-no-wireversion", -EPROTONOSUPPORT, 0, 0);
    run_case(C_HELLO_GARBAGE, "hello-garbage", -EPROTO, 0, 0);
    run_case(C_HELLO_SILENT, "hello-silent", -ETIMEDOUT, 0, 0);
    close(g_lfd);
    if (fails) { fprintf(stderr, "mongo_fault_test: %d failure(s)\n", fails); return 1; }
    puts("mongo_fault_test: all passed");
    return 0;
}
