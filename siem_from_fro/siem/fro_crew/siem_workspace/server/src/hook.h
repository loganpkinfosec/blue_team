/* hook.h — /hook/<token> ingest (collector) + D34 cross-process change signal. OWNER: crew-2. */
#ifndef SIEM_HOOK_H
#define SIEM_HOOK_H
#include "mongo.h"
#include "../include/http.h"
/* Collector: registers POST /hook/ (prefix). Call once before net_run. */
void hook_register(void);
/* D43: one webhook as resolved from its token (D9b cache). */
typedef struct hook_wh {   /* ws: D45 transport; email/to: D62 email_on_alert / email_to of its hit alerts */
    int found; uint8_t oid[12]; int alert; int ws; char cat[24]; size_t cat_n;
    int email; size_t to_n; char to[255];
} hook_wh;
#define HOOK_GONE 1   /* hook_ingest with pin: the webhook was deleted/changed since the pin (WS closes 1008) */
/* 1 = found (*w filled); 0 = resp holds the 404 (identical for malformed/unknown tokens and, D45, a webhook whose
 * transport is not `ws` (1 = websocket, 0 = post)) or a 503; <0 errno. */
int  hook_resolve(const http_req *req, http_resp *resp, str_t tok, int ws, hook_wh *w);
/* ONE ingest path for a POST body and a WS data message: resolve, parse, insert, scan, hit_count. resp gets the POST
 * reply (202 = persisted). pin = WS handshake result: returns HOOK_GONE when the webhook no longer matches it. */
int  hook_ingest(const http_req *req, http_resp *resp, str_t tok, const hook_wh *pin);
/* M16 D72 (nginxlog.c): the same path as POST /hook/<tok>, Content-Type application/json, peer_ip = src, req->db = db,
 * and no D45 transport check. Same returns as hook_ingest (HOOK_PENDING when batched; -EINVAL if src does not fit). */
int  hook_ingest_local(mongo_conn *db, http_resp *resp, str_t tok, const uint8_t *body, size_t body_len, const char *src);
/* D59 group commit. With max_docs > 1, hook_ingest queues the built event in the calling worker's batch and returns
 * HOOK_PENDING (also set in resp->status); the caller tags it with hook_batch_bind and later gets its response, in
 * arrival order, from hook_batch_flush → done(). max_docs = 1 keeps the inline insert (kill switch). */
#define HOOK_PENDING 2
typedef void (*hook_done_fn)(void *ctx, uint64_t ticket, http_resp *resp);
int  hook_batch_config(int max_docs, size_t max_bytes, int max_wait_us);   /* before the workers start; -EINVAL out of range */
void hook_batch_bind(uint64_t ticket);       /* tags the entry just queued (0 = response dropped) */
int  hook_batch_full(void);                  /* max_docs reached or bytes >= max_bytes (one doc may overshoot) */
int  hook_batch_due(int idle);               /* non-empty and (idle, or the oldest entry is max_wait_us old) */
void hook_batch_flush(mongo_conn *db, hook_done_fn done, void *ctx);
int  utf8_valid(const uint8_t *s, size_t n);
/* M13 D60 flood guard: at most max_per_sec hit alerts per webhook per second (0 = unlimited; default 100); the
 * rest are counted and logged every 30 s by 6-char webhook id (the events are still stored). Before the workers
 * start. 0 or -EINVAL (negative). */
int  hook_alert_config(int max_per_sec);
/* Per-worker: flush pending D13 hit counters (at most every 1 s; final=1 forces). */
void hook_worker_tick(void *db, int final);
/* D34: siemd side. $inc meta{_id:"gen"}.<field> (upsert). field = "webhooks" | "rules". 0 or negative errno. */
int  meta_gen_bump(mongo_conn *c, const char *field);
/* D34: collector side. Polls meta gen once per second (dbpool connection): webhooks change → token-cache
 * epoch, rules change → rules_rebuild. The first poll (which loads the rules) runs before this returns. */
int  hook_gen_start(void);
void hook_gen_stop(void);
/* Log-safe short id: the LAST 6 hex digits of an ObjectId (its counter bytes; the prefix is the timestamp and is the
 * same for ids made close together). out gets 6 lowercase hex chars + NUL. */
static inline void oid_short(const uint8_t oid[12], char out[7]) {
    static const char X[] = "0123456789abcdef";
    for (int i = 0; i < 3; i++) { out[2 * i] = X[oid[9 + i] >> 4]; out[2 * i + 1] = X[oid[9 + i] & 15]; }
    out[6] = '\0';
}
#endif
