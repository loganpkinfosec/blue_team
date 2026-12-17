/* scan.h — real-time detection: bounded queue + scan threads that match new events against the rules snapshot
 * and write alerts. OWNER: crew-1. */
#ifndef SIEM_SCAN_H
#define SIEM_SCAN_H
#include "common.h"

/* nthreads 0 = nproc, capped at 64. Needs dbpool_init() first. 0 or negative errno. */
int  scan_start(int nthreads);
/* M13 D60: a hit alert to write with the event (the webhook has alert_on_hit), with its D62 email fields. */
typedef struct scan_hit { int email; size_t to_n; char to[255]; } scan_hit;
/* Never fails the caller: queues a copy of body, or scans inline when the queue is full (or on ENOMEM).
 * hit != NULL also writes one hit alert (in the same alerts batch). Cheap no-op with no rules and no hit. */
void scan_submit(const uint8_t eoid[12], const uint8_t woid[12], const char *cat, size_t cat_n, const scan_hit *hit,
                 const uint8_t *body, size_t n);
/* D36 evaluation on the calling thread, without writing alerts: firing rule indexes (snapshot order) and their
 * first-present-term offsets into rule[]/off[] (<= max), for an event from webhook woid (D49). Count, or <0 when there is no snapshot / no rules. */
int  scan_match(const uint8_t woid[12], const uint8_t *body, size_t n, int *rule, size_t *off, int max);
/* Drains the queue, joins the threads. Call after the HTTP workers stopped. */
void scan_stop(void);
#endif
