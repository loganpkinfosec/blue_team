/* dbpool.h — shared Mongo connection pool (D18). CONTRACT OWNER: Fro. IMPLEMENTER: crew-2 (server/src/dbpool.c).
 * Used by: scan threads (alert writes), NoSQL search, NoSQL sweep, and the Unix-socket query service.
 * HTTP workers keep their own per-worker connection (unchanged). */
#ifndef SIEM_DBPOOL_H
#define SIEM_DBPOOL_H

#include "mongo.h"

int  dbpool_init(const mongo_cfg *cfg, int nconns);   /* connects lazily; never fails just because mongo is down */
mongo_conn *dbpool_get(int timeout_ms);                /* NULL on timeout or if no connection can be made */
void dbpool_put(mongo_conn *c, int broken);            /* broken=1 → closed and reconnected on a later get */
void dbpool_fini(void);

/* NoSQL sweep thread (D15b): every interval_s, for (int r = 0; r < adv_rule; r++) over events with
 * received_at in (checkpoint, now - 2 s]; writes alerts; persists checkpoint in collection sweep_state. */
int  sweep_start(int interval_s);
void sweep_stop(void);

/* Read-only query service on a Unix socket (D15c), dir 0700 + socket 0600, owner = euid.
 * Protocol: request = 4-byte little-endian length + JSON {"filter":{...},"limit":N(≤500),"sort":"newest"|"oldest"}
 * against collection events only, filter validated by nosql_filter_build; response = 4-byte length + JSON
 * {"events":[...]} or {"error":"..."}. Max request 64 KiB. One thread per connection is fine (local only). */
int  dbsock_start(const char *path);
void dbsock_stop(void);

#endif
