/* notify.h — email on alert: mailer thread in siemd + routes (PLAN.md M13 D62). OWNER: crew-1. */
#ifndef SIEM_NOTIFY_H
#define SIEM_NOTIFY_H
#include <stddef.h>
#include "http.h"

/* Start the mailer thread (siemd only, after dbpool_init). 0 = started or disabled/unconfigured
 * (logged, siemd keeps running); <0 = thread start failure. */
int notify_start(void);
void notify_stop(void);

/* GET /api/notify/status, POST /api/notify/test (ROUTE_AUTH; wired in api.c). */
int notify_status(const http_req *req, http_resp *resp);
int notify_test(const http_req *req, http_resp *resp);

/* One strict ASCII address local@domain (≤254, local 1..64, dotted domain, labels [A-Za-z0-9-]). 1 = ok. */
int notify_addr_ok(const char *s, size_t n);

/* ---- internal (main.c, tests) ---- */
struct siem_config;
/* Copy the notify_* / smtp_* config and check the secret file (mode/owner; contents not kept). Call before
 * notify_start. 0 always; problems leave configured=false and are logged once. */
int notify_configure(const struct siem_config *c);
/* One mailer pass (the thread calls it every notify_poll_ms). Emails sent, or <0. */
int notify_tick(void);
/* Tests: alerts collection to poll (default "alerts"). */
void notify_set_collection(const char *coll);
/* Tests: send-log collection (default "notify_log"; M13-P, TTL 2 days, seeds the 24 h cap count). */
void notify_set_log_collection(const char *coll);
/* Tests: SMTP connect / io timeouts in ms (defaults 10000 / 30000). */
extern int notify_connect_ms, notify_io_ms;

#endif /* SIEM_NOTIFY_H */
