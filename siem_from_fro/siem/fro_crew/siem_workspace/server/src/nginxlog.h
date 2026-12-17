/* nginxlog.h — M16 D72: nginx access log listener (siem-collector). OWNER: crew-2.
 * nginx ships one JSON object per request as RFC 3164 syslog over a unix datagram socket; each accepted line is
 * ingested through hook_ingest_local() exactly as a POST /hook/<nginx_log_token> would be (src_ip "unix:nginx"). */
#ifndef SIEM_NGINXLOG_H
#define SIEM_NGINXLOG_H
#include "common.h"
#include "mongo.h"
#include <stdint.h>
#include <sys/types.h>

#define NGINXLOG_MAX_DGRAM 65536   /* whole datagram (header + JSON; escaped URLs can double a line); larger → too_long */
#define NGINXLOG_BATCH     256     /* datagrams handled per wakeup */
#define NGINXLOG_UIDS_MAX  8
#define NGINXLOG_SRC       "unix:nginx"

typedef struct nginxlog_opts {
    const char *socket_path;   /* AF_UNIX path (< sizeof sun_path) */
    const char *token;         /* TOKEN_STR_LEN chars: the webhook the lines are ingested into */
    const unsigned *uids;      /* SCM_CREDENTIALS uids accepted (1..NGINXLOG_UIDS_MAX) */
    int uids_n;
    int max_per_sec;           /* token bucket rate and burst, 1..100000 */
} nginxlog_opts;

/* Counters (totals since start). */
typedef struct nginxlog_stats {
    uint64_t accepted, cred, too_long, malformed, no_webhook, rate, db, error;
} nginxlog_stats;

/* Strips `<PRI>Mmm dd hh:mm:ss nginx: ` (PRI 1-3 digits, no leading zero, <= 191; day space- or 0-padded).
 * 1 and *body = the rest (starts with '{'); 0 = malformed or n > NGINXLOG_MAX_DGRAM. */
int nginxlog_parse(const char *dg, size_t n, str_t *body);

/* Socket setup per D72: parent dir made 0711 if missing (one level), else it must be a dir owned by our euid and
 * not group/other-writable; an existing path must be a socket owned by our euid that nobody is bound to (a connect()
 * probe: a live one gives -EADDRINUSE and is left alone), then it is unlinked; SO_PASSCRED, SO_PASSRIGHTS=0 where
 * the kernel has it, fchmod 0666 before bind, then the bound inode is opened O_PATH|O_NOFOLLOW, proven ours and
 * given mode 0666 via its /proc/self/fd link (no path-based chmod). Non-blocking, close-on-exec. *fd, *dev, *ino of the
 * bound socket (either may be NULL) and 0, or negative errno with err filled (no secrets). */
int nginxlog_open(const char *path, int *fd, dev_t *dev, ino_t *ino, char *err, size_t errsz);

/* Token bucket: rate per second, burst = rate. Integer µ-tokens; now_us monotonic. */
typedef struct nl_bucket { int64_t utok, last_us; int rate; } nl_bucket;
static inline void nl_bucket_init(nl_bucket *b, int rate, int64_t now_us) {
    b->rate = rate; b->utok = (int64_t)rate * 1000000; b->last_us = now_us;
}
static inline int nl_bucket_take(nl_bucket *b, int64_t now_us) {
    int64_t cap = (int64_t)b->rate * 1000000, dt = now_us - b->last_us;
    if (dt > 0) {
        if (dt > 1000000) dt = 1000000;   /* a full refill; keeps dt * rate far from overflow */
        b->utok += dt * b->rate;
        if (b->utok > cap) b->utok = cap;
        b->last_us = now_us;
    }
    if (b->utok < 1000000) return 0;
    b->utok -= 1000000;
    return 1;
}

/* Test hook: replaces the ingest call. Returns the HTTP status the hook path would have given (202, 404, 503, ...).
 * Set before nginxlog_start; NULL = hook_ingest_local. */
typedef int (*nginxlog_sink_fn)(void *ud, str_t tok, const uint8_t *body, size_t n);
void nginxlog_set_sink(nginxlog_sink_fn fn, void *ud);

/* Opens the socket and starts the listener thread with its own Mongo connection (mc NULL: none; every line then
 * counts as db unless a sink is set). 0 or negative errno (logged with the reason). */
int  nginxlog_start(const nginxlog_opts *o, const mongo_cfg *mc);
/* Flushes the pending batch and hit counters, stops the thread, closes and unlinks the socket we created. */
void nginxlog_stop(void);
void nginxlog_get_stats(nginxlog_stats *out);
#endif
