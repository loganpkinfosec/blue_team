/* ws_test.c — RFC 6455 handshake, frame parser and per-connection state machine (M7 D41-D44). OWNER: crew-2.
 * No database: a data message therefore gets the 503 body POST would return, and the connection stays open. */
#include "ws.h"
#include "../server/src/http.h"   /* http_resp_free */
#include <stdio.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static str_t S(const char *s) { return (str_t){ s, strlen(s) }; }

/* Appends one client frame: b0 = FIN|RSV|opcode byte; masked unless mask == 0. */
static void frame(buf_t *b, uint8_t b0, int masked, const void *p, size_t n) {
    static const uint8_t mk[4] = { 0x37, 0xfa, 0x21, 0x3d };
    uint8_t h[14];
    size_t hl = 2;
    h[0] = b0;
    if (n < 126) h[1] = (uint8_t)n;
    else if (n <= 0xFFFF) { h[1] = 126; h[2] = (uint8_t)(n >> 8); h[3] = (uint8_t)n; hl = 4; }
    else { h[1] = 127; for (int i = 0; i < 8; i++) h[2 + i] = (uint8_t)((uint64_t)n >> (56 - 8 * i)); hl = 10; }
    if (masked) { h[1] |= 0x80; memcpy(h + hl, mk, 4); hl += 4; }
    if (buf_append(b, h, hl) != 0) abort();
    const uint8_t *s = p;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = masked ? (uint8_t)(s[i] ^ mk[i & 3]) : s[i];
        if (buf_append(b, &c, 1) != 0) abort();
    }
}

/* Parses one frame from a fresh copy; returns the parser result. */
static long parse1(uint8_t b0, int masked, const void *p, size_t n, size_t max, ws_frame *f) {
    buf_t b = { 0 };
    frame(&b, b0, masked, p, n);
    size_t need = 0;
    ws_frame tmp;
    long r = ws_frame_parse(b.p, b.len, max, f ? f : &tmp, &need);
    if (f && r > 0) {   /* keep the payload alive past buf_free for the caller */
        static uint8_t keep[70000];
        memcpy(keep, f->p, f->len);
        f->p = keep;
    }
    buf_free(&b);
    return r;
}

static ws_conn W;
static buf_t RB, WB;
static size_t NEED;

static void reset(void) {
    ws_free(&W);
    memset(&W, 0, sizeof W);
    W.on = 1;
    memset(W.tok, 'A', TOKEN_STR_LEN);
    strcpy(W.peer, "127.0.0.1");
    RB.len = 0; WB.len = 0;
}
static int step(void) { return ws_step(&W, &RB, &WB, NULL, 1024, &NEED); }
/* Close code of a single server close frame at the start of WB, or -1. */
static int wb_close_code(void) { return WB.len == 4 && WB.p[0] == 0x88 && WB.p[1] == 2 ? (WB.p[2] << 8 | WB.p[3]) : -1; }

int main(void) {
    char acc[29];
    /* RFC 6455 §1.3 */
    CHECK(ws_handshake(S("dGhlIHNhbXBsZSBub25jZQ=="), S("13"), acc) == 0 && strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
    CHECK(ws_handshake(S("dGhlIHNhbXBsZSBub25jZQ=="), S("8"), acc) == 426);
    CHECK(ws_handshake(S("dGhlIHNhbXBsZSBub25jZQ=="), S(""), acc) == 426);
    CHECK(ws_handshake(S("dGhlIHNhbXBsZSBub25jZQ="), S("13"), acc) == 400);
    CHECK(ws_handshake(S("dGhlIHNhbXBsZSBub25jZQ!="), S("13"), acc) == 400);
    CHECK(ws_handshake(S(""), S("13"), acc) == 400);

    /* ws_open: bad version → 426 + header; unknown/invalid token → the POST 404; no db → 503; never a 101 */
    {
        http_req rq; memset(&rq, 0, sizeof rq);
        rq.method = HTTP_GET;
        ws_conn s; memset(&s, 0, sizeof s);
        buf_t out = { 0 };
        http_resp r = { 0 };
        rq.path = S("/hook/short");
        CHECK(ws_open(&s, &rq, S("dGhlIHNhbXBsZSBub25jZQ=="), S("7"), &r, &out) == 0 && r.status == 426 && r.nextra == 1);
        http_resp_free(&r); memset(&r, 0, sizeof r);
        CHECK(ws_open(&s, &rq, S("dGhlIHNhbXBsZSBub25jZQ=="), S("13"), &r, &out) == 0 && r.status == 404);
        http_resp_free(&r); memset(&r, 0, sizeof r);
        rq.path = S("/hook/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        CHECK(ws_open(&s, &rq, S("dGhlIHNhbXBsZSBub25jZQ=="), S("13"), &r, &out) == 0 && r.status == 503);
        CHECK(out.len == 0 && !s.on);
        http_resp_free(&r);
        buf_free(&out);
    }

    /* Frame parser */
    ws_frame f;
    CHECK(parse1(0x81, 1, "hello", 5, 1024, &f) == 11 && f.fin && f.op == 1 && f.len == 5 && memcmp(f.p, "hello", 5) == 0);
    CHECK(parse1(0x82, 1, "\0\1\2", 3, 1024, &f) == 9 && f.op == 2 && memcmp(f.p, "\0\1\2", 3) == 0);
    static uint8_t big[70000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7);
    CHECK(parse1(0x82, 1, big, 300, 1024, &f) == 308 && f.len == 300 && memcmp(f.p, big, 300) == 0);          /* 16-bit length */
    CHECK(parse1(0x82, 1, big, 70000, 100000, &f) == 70014 && f.len == 70000 && memcmp(f.p, big, 70000) == 0); /* 64-bit length */
    CHECK(parse1(0x81, 0, "hello", 5, 1024, NULL) == -1002);   /* unmasked */
    CHECK(parse1(0xC1, 1, "x", 1, 1024, NULL) == -1002);       /* RSV1 */
    CHECK(parse1(0xA1, 1, "x", 1, 1024, NULL) == -1002);       /* RSV2 */
    CHECK(parse1(0x91, 1, "x", 1, 1024, NULL) == -1002);       /* RSV3 */
    CHECK(parse1(0x83, 1, "x", 1, 1024, NULL) == -1002);       /* reserved data opcode */
    CHECK(parse1(0x8B, 1, "x", 1, 1024, NULL) == -1002);       /* reserved control opcode */
    CHECK(parse1(0x09, 1, "x", 1, 1024, NULL) == -1002);       /* fragmented ping */
    CHECK(parse1(0x89, 1, big, 126, 1024, NULL) == -1002);     /* control payload > 125 */
    CHECK(parse1(0x82, 1, big, 1025, 1024, NULL) == -1009);    /* oversize */
    {   /* 64-bit length with the top bit set, and an oversize length — both rejected before the payload arrives */
        uint8_t h[14] = { 0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4 };
        size_t need; ws_frame g;
        CHECK(ws_frame_parse(h, sizeof h, 1024, &g, &need) == -1002);
        h[2] = 0; h[3] = 0x7F;
        CHECK(ws_frame_parse(h, sizeof h, 1024, &g, &need) == -1009);
        CHECK(ws_frame_parse(h, 1, 1024, &g, &need) == 0 && need == 2);
        CHECK(ws_frame_parse(h, 5, 1024, &g, &need) == 0 && need == 14);
    }
    {   /* non-minimal length encodings → 1002; the smallest legal value of each form parses */
        uint8_t h[14 + 65536] = { 0x82, 0xFE, 0, 125 };
        size_t need; ws_frame g;
        CHECK(ws_frame_parse(h, 8 + 125, 1024, &g, &need) == -1002);
        h[3] = 126;
        CHECK(ws_frame_parse(h, 8 + 126, 1024, &g, &need) == 8 + 126);
        memset(h, 0, 14); h[0] = 0x82; h[1] = 0xFF; h[8] = 0xFF; h[9] = 0xFF;   /* 65535 in the 64-bit form */
        CHECK(ws_frame_parse(h, 14 + 65535, 100000, &g, &need) == -1002);
        h[7] = 1; h[8] = 0; h[9] = 0;                                         /* 65536 */
        CHECK(ws_frame_parse(h, 14 + 65536, 100000, &g, &need) == 14 + 65536);
    }
    {   /* partial payload asks for exactly the frame size and leaves the bytes masked */
        buf_t b = { 0 };
        frame(&b, 0x81, 1, "hello", 5);
        size_t need; ws_frame g;
        uint8_t save = b.p[6];
        CHECK(ws_frame_parse(b.p, b.len - 1, 1024, &g, &need) == 0 && need == 11 && b.p[6] == save);
        buf_free(&b);
    }

    /* Server frame encoding */
    {
        buf_t o = { 0 };
        CHECK(ws_write(&o, 1, "hi", 2) == 0 && o.len == 4 && o.p[0] == 0x81 && o.p[1] == 2 && memcmp(o.p + 2, "hi", 2) == 0);
        o.len = 0;
        CHECK(ws_write(&o, 2, big, 300) == 0 && o.len == 304 && o.p[1] == 126 && o.p[2] == 1 && o.p[3] == 44);
        o.len = 0;
        CHECK(ws_write(&o, 2, big, 70000) == 0 && o.len == 70010 && o.p[1] == 127 && o.p[7] == 1 && o.p[8] == 0x11 && o.p[9] == 0x70);
        buf_free(&o);
    }

    /* State machine */
    reset();
    CHECK(step() == WS_MORE && NEED == 2);
    frame(&RB, 0x89, 1, "pp", 2);                         /* ping → pong, same payload */
    CHECK(step() == WS_NEXT && RB.len == 0 && WB.len == 4 && WB.p[0] == 0x8A && WB.p[1] == 2 && memcmp(WB.p + 2, "pp", 2) == 0);
    reset();
    frame(&RB, 0x8A, 1, "", 0);                           /* unsolicited pong: ignored */
    CHECK(step() == WS_NEXT && WB.len == 0);
    reset();
    frame(&RB, 0x81, 1, "{\"a\":1}", 7);                  /* data message, no db → 503 reply frame, connection kept */
    CHECK(step() == WS_NEXT && WB.len > 2 && WB.p[0] == 0x81 && !W.closing);
    CHECK(WB.len > 2 && memmem(WB.p, WB.len, "db_unavailable", 14) != NULL);
    reset();
    frame(&RB, 0x81, 1, "\xc3\x28", 2);                   /* bad UTF-8 → 1007 */
    CHECK(step() == WS_DONE && wb_close_code() == 1007 && W.closing);
    CHECK(step() == WS_DONE);                             /* further input is dropped */
    reset();
    frame(&RB, 0x82, 1, "\xc3\x28", 2);                   /* binary is not UTF-8-checked */
    CHECK(step() == WS_NEXT && WB.p[0] == 0x81);
    reset();
    frame(&RB, 0x01, 1, "{\"a\":", 5);                    /* fragmented text with an interleaved ping */
    frame(&RB, 0x89, 1, "x", 1);
    frame(&RB, 0x00, 1, "1", 1);
    frame(&RB, 0x80, 1, "}", 1);
    CHECK(step() == WS_NEXT && WB.len == 0 && W.op == 1 && W.msg.len == 5);
    CHECK(step() == WS_NEXT && WB.len == 3 && WB.p[0] == 0x8A);
    CHECK(step() == WS_NEXT && W.msg.len == 6);
    CHECK(step() == WS_NEXT && W.msg.len == 0 && W.op == 0 && WB.len > 5 && WB.p[3] == 0x81 && RB.len == 0);
    reset();
    frame(&RB, 0x01, 1, "\xc3", 1);                       /* UTF-8 split across fragments is valid */
    frame(&RB, 0x80, 1, "\xa9", 1);
    CHECK(step() == WS_NEXT && step() == WS_NEXT && WB.p[0] == 0x81 && !W.closing);
    reset();
    frame(&RB, 0x80, 1, "x", 1);                          /* stray continuation → 1002 */
    CHECK(step() == WS_DONE && wb_close_code() == 1002);
    reset();
    frame(&RB, 0x01, 1, "a", 1);                          /* new data frame mid-message → 1002 */
    frame(&RB, 0x81, 1, "b", 1);
    CHECK(step() == WS_NEXT && step() == WS_DONE && wb_close_code() == 1002);
    reset();
    frame(&RB, 0x02, 1, big, 600);                        /* reassembled message > max → 1009 */
    frame(&RB, 0x80, 1, big, 600);
    CHECK(step() == WS_NEXT && step() == WS_DONE && wb_close_code() == 1009);
    reset();
    frame(&RB, 0x02, 1, big, 1000);                       /* M7-F: near-max fragment, then a ping still works, */
    CHECK(step() == WS_NEXT && WB.len == 0);
    frame(&RB, 0x89, 1, big, 100);
    CHECK(step() == WS_NEXT && WB.len == 102 && WB.p[0] == 0x8A);
    WB.len = 0;
    frame(&RB, 0x80, 1, big, 600);                        /* ...and an oversized continuation is 1009'd on its header alone */
    RB.len = 8;
    CHECK(step() == WS_DONE && wb_close_code() == 1009);
    reset();
    frame(&RB, 0x82, 1, big, 1025);                       /* single frame > max → 1009 */
    CHECK(step() == WS_DONE && wb_close_code() == 1009);
    reset();
    frame(&RB, 0x81, 0, "x", 1);                          /* unmasked → 1002 */
    CHECK(step() == WS_DONE && wb_close_code() == 1002);
    reset();
    frame(&RB, 0x88, 1, "\x03\xe8" "bye", 5);             /* close → echo the code, then done */
    CHECK(step() == WS_DONE && wb_close_code() == 1000 && W.closing);
    reset();
    frame(&RB, 0x88, 1, "", 0);                           /* empty close → empty echo */
    CHECK(step() == WS_DONE && WB.len == 2 && WB.p[0] == 0x88 && WB.p[1] == 0);
    reset();
    frame(&RB, 0x88, 1, "\x03", 1);                       /* 1-byte close payload is malformed */
    CHECK(step() == WS_DONE && wb_close_code() == 1002);
    {   /* RFC 6455 §7.4: valid codes are echoed, the rest (incl. 1004-1006, 1015) → 1002 */
        static const unsigned ok[] = { 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 3000, 4999 };
        static const unsigned bad[] = { 0, 999, 1004, 1005, 1006, 1012, 1015, 2000, 2999, 5000, 65535 };
        for (size_t i = 0; i < SIEM_ARRAY_LEN(ok); i++) {
            uint8_t c[2] = { (uint8_t)(ok[i] >> 8), (uint8_t)ok[i] };
            reset(); frame(&RB, 0x88, 1, c, 2);
            CHECK(step() == WS_DONE && wb_close_code() == (int)ok[i]);
        }
        for (size_t i = 0; i < SIEM_ARRAY_LEN(bad); i++) {
            uint8_t c[2] = { (uint8_t)(bad[i] >> 8), (uint8_t)bad[i] };
            reset(); frame(&RB, 0x88, 1, c, 2);
            CHECK(step() == WS_DONE && wb_close_code() == 1002);
        }
    }
    reset();
    frame(&RB, 0x88, 1, "\x03\xe8\xc3\x28", 4);           /* close reason not UTF-8 → 1007 */
    CHECK(step() == WS_DONE && wb_close_code() == 1007);
    reset();
    frame(&RB, 0x88, 1, "\x03\xe8\xc3\xa9", 4);           /* valid UTF-8 reason → echo */
    CHECK(step() == WS_DONE && wb_close_code() == 1000);
    reset();                                              /* D44 idle: ping, then 1001; any frame resets */
    CHECK(ws_idle(&W, &WB) == WS_NEXT && WB.len == 2 && WB.p[0] == 0x89 && W.pinged);
    frame(&RB, 0x8A, 1, "", 0);
    CHECK(step() == WS_NEXT && !W.pinged);
    WB.len = 0;
    CHECK(ws_idle(&W, &WB) == WS_NEXT && ws_idle(&W, &WB) == WS_DONE);
    CHECK(WB.len == 6 && WB.p[2] == 0x88 && (WB.p[4] << 8 | WB.p[5]) == 1001);
    reset();
    frame(&RB, 0x81, 1, "hello", 5);                      /* byte-at-a-time arrival */
    {
        size_t total = RB.len;
        uint8_t copy[16];
        memcpy(copy, RB.p, total);
        RB.len = 0;
        int r = WS_MORE;
        for (size_t i = 0; i < total; i++) {
            RB.p[RB.len++] = copy[i];
            r = step();
            if (i + 1 < total) CHECK(r == WS_MORE && NEED > RB.len);
        }
        CHECK(r == WS_NEXT && RB.len == 0 && WB.p[0] == 0x81);
    }
    ws_free(&W);
    buf_free(&RB);
    buf_free(&WB);

    printf("ws_test: %d/%d passed\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
