/* api.h — HTTP API handlers (ingest: hook.h). OWNER: crew-1. */
#ifndef SIEM_API_H
#define SIEM_API_H
#include "mongo.h"
/* base_url from config (copied; trailing '/' stripped). Call once before api_register(). */
int  api_init(const char *base_url);
/* D72: token of the default nginx-log webhook (siem_config.nginx_log_token; copied; NULL or "" = none). -EINVAL if it is
 * not a valid custom token. siemd only, after api_init and before workers start; api_ensure_indexes then creates it. */
int  api_set_nginx_log_token(const char *token);
/* Tests only: webhooks collection used by the webhook routes (kept by pointer; NULL = "webhooks"). */
void api_set_webhooks_collection(const char *coll);
/* Retries the default-webhook step while it has not succeeded: at the first tick after a failure, then after 5 s, doubling
 * to 60 s. Nearly free when there is nothing to do. siemd's worker 0 only, from its tick; c may be NULL or closed. */
void api_worker_tick(mongo_conn *c, int64_t mono_now_ms);
/* Tests only: the default-webhook step of api_ensure_indexes by itself. 0 or -errno (logged, error text scrubbed). */
int  api_ensure_nginx_webhook(mongo_conn *c);
/* Tests only: writes the " WARNING …" part of the "present" log line for an existing webhook document, or "". */
int  api_nginx_webhook_note(const uint8_t *doc, size_t len, char *out, size_t cap);
/* Registers the API routes (login, logout, webhooks, events, rules, alerts, search, queries). Call once at startup, before workers start. */
void api_register(void);
/* Idempotent index creation (webhooks.token unique, events lookups). Needs a live connection. Returns the first
 * failure, the default webhook's included. */
int  api_ensure_indexes(mongo_conn *c);
#endif
