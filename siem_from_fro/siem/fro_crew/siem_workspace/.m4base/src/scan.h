/* scan.h — real-time detection: bounded queue + scan threads that match new events against the rules snapshot
 * and write alerts. OWNER: crew-1. */
#ifndef SIEM_SCAN_H
#define SIEM_SCAN_H
#include "common.h"

/* nthreads 0 = nproc, capped at 64. Needs dbpool_init() first. 0 or negative errno. */
int  scan_start(int nthreads);
/* Never fails the caller: queues a copy of body, or scans inline when the queue is full (or on ENOMEM).
 * Cheap no-op while there are no simple rules. */
void scan_submit(const uint8_t eoid[12], const uint8_t woid[12], const char *cat, size_t cat_n, int notify,
                 const uint8_t *body, size_t n);
/* Drains the queue, joins the threads. Call after the HTTP workers stopped. */
void scan_stop(void);
#endif
