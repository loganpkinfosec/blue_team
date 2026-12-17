/* net.h — multi-threaded epoll/TLS server core. OWNER: crew-1. */
#ifndef SIEM_NET_H
#define SIEM_NET_H
#include "common.h"
#include "tls.h"

typedef struct net_opts {
    int port;
    const char *addr;            /* bind address literal; NULL/"" = all interfaces (M6) */
    int trust_proxy;             /* 1: honour X-Real-IP when the TCP peer is 127.0.0.1 (M6) */
    int workers;                 /* 0 = min(nproc, 16) */
    size_t max_body;
    int max_conns_per_ip;        /* 0 = default 64 */
    int ws_idle_secs;            /* M7 D44: >0 enables WebSocket ingest on GET /hook/ (collector); 0 = off */
    SSL_CTX *ctx;
    /* Optional per-worker context (e.g. the mongo_conn). Runs in the worker thread; NULL return is
     * allowed (req->db stays NULL; handlers must cope). */
    void *(*worker_init)(int idx, void *ud);
    /* Optional: called before each request dispatch; returns the db handle for req->db (lazy reconnect). */
    void *(*worker_db)(void *wctx, void *ud);
    /* Optional: called every loop iteration (<= every 250 ms) and once more (final=1) before worker_fini. */
    void (*worker_tick)(void *wctx, void *ud, int final);
    void (*worker_fini)(void *wctx, void *ud);
    void *ud;
} net_opts;

/* Blocks until net_stop() (signal) is requested. Returns 0 or negative errno (startup failure). */
int net_run(const net_opts *o);
void net_stop(void);             /* async-signal-safe */

extern const char *siem_log_name;   /* log prefix; main sets "siem-collector" in collector mode */
void siem_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#endif
