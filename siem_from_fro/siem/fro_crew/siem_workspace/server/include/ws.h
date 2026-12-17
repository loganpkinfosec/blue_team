/* ws.h — RFC 6455 WebSocket ingest on /hook/<token> (PLAN.md M7 D41-D44). OWNER: crew-2.
 * Server side only: no subprotocols, no extensions. Driven by net.c inside the worker's epoll loop. */
#ifndef SIEM_WS_H
#define SIEM_WS_H
#include "common.h"
#include "hook.h"
#include "token.h"

enum { WS_MORE = 0, WS_NEXT = 1, WS_DONE = 2, WS_PENDING = 3 };   /* ws_step/ws_idle results; <0 = errno, drop the connection. PENDING (ws_step): the message was queued by hook_ingest (D59), its ack comes from hook_batch_flush */

typedef struct ws_conn {
    int on, op, pinged, closing;   /* op: opcode of the fragmented message being reassembled, 0 = none */
    buf_t msg;                     /* reassembly buffer (fragmented messages only) */
    hook_wh pin;                   /* webhook as resolved at the handshake (D43: change → 1008) */
    char tok[TOKEN_STR_LEN];
    char peer[46];                 /* client IP as resolved at the handshake (X-Real-IP rules) */
} ws_conn;

typedef struct ws_frame { int fin, op; uint8_t *p; size_t len; } ws_frame;

/* D41 headers: 0 ok (accept = 28-char Sec-WebSocket-Accept + NUL), 400 bad key, 426 version != 13. */
int  ws_handshake(str_t key, str_t ver, char accept[29]);
/* GET /hook/<token> upgrade: 1 = 101 appended to out and s armed; 0 = resp holds the error (400/426/404/503/500). */
int  ws_open(ws_conn *s, const http_req *req, str_t key, str_t ver, http_resp *resp, buf_t *out);
/* One client frame: >0 = frame size (payload unmasked in place), 0 = *need total bytes needed, <0 = -close code. */
long ws_frame_parse(uint8_t *b, size_t n, size_t max, ws_frame *f, size_t *need);
/* Appends one unmasked server frame (FIN=1). 0 or -ENOMEM. */
int  ws_write(buf_t *out, int op, const void *p, size_t n);
/* Appends a close frame (code) and marks s closing: WS_DONE, or -ENOMEM. */
int  ws_close(ws_conn *s, buf_t *out, unsigned code);
/* Handles one frame from the head of rb (consumed): replies go to wb. WS_MORE (*need set), WS_NEXT, WS_DONE, <0. */
int  ws_step(ws_conn *s, buf_t *rb, buf_t *wb, struct mongo_conn *db, size_t max, size_t *need);
/* Idle timer fired (D44): first a ping (WS_NEXT), on the second firing close 1001 (WS_DONE). */
int  ws_idle(ws_conn *s, buf_t *wb);
void ws_free(ws_conn *s);
#endif
