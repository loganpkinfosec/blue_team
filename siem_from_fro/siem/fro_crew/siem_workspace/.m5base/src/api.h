/* api.h — HTTP API handlers + ingest. OWNER: crew-1. */
#ifndef SIEM_API_H
#define SIEM_API_H
#include "mongo.h"
/* base_url from config (copied; trailing '/' stripped). Call once before api_register(). */
int  api_init(const char *base_url);
/* Registers the API and ingest routes (login, logout, webhooks, events, hook). Call once at startup, before workers start. */
void api_register(void);
/* Idempotent index creation (webhooks.token unique, events lookups). Needs a live connection. */
int  api_ensure_indexes(mongo_conn *c);
/* Per-worker: flush pending hit counters (call from the worker loop; flushes at most every 1 s; final=1 forces). */
void api_worker_tick(void *db, int final);
#endif
