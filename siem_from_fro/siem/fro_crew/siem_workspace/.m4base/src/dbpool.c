/* dbpool.c — fixed-size pool of mongo_conn: mutex + condvar, lazy connect, broken → closed, reconnect on next get. */
#include "dbpool.h"
#include <pthread.h>
#include <time.h>

typedef struct { mongo_conn *c; int busy; } slot;

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int n, inited;
    slot *s;
    mongo_cfg cfg;
    char *host, *user, *pass, *authdb, *db;
} P = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, NULL, {0}, NULL, NULL, NULL, NULL, NULL };

static char *dup_or_null(const char *s, int *bad) {
    if (!s) return NULL;
    char *d = strdup(s);
    if (!d) *bad = 1;
    return d;
}

static void free_cfg(void) {
    free(P.host); free(P.user); free(P.authdb); free(P.db);
    if (P.pass) { secure_zero(P.pass, strlen(P.pass)); free(P.pass); }
    P.host = P.user = P.pass = P.authdb = P.db = NULL;
}

int dbpool_init(const mongo_cfg *cfg, int nconns) {
    if (!cfg || !cfg->host || nconns < 1 || nconns > 256) return -EINVAL;
    pthread_mutex_lock(&P.mu);
    if (P.inited) { pthread_mutex_unlock(&P.mu); return -EBUSY; }
    int bad = 0;
    P.host = dup_or_null(cfg->host, &bad); P.user = dup_or_null(cfg->user, &bad);
    P.pass = dup_or_null(cfg->pass, &bad); P.authdb = dup_or_null(cfg->authdb, &bad); P.db = dup_or_null(cfg->db, &bad);
    P.s = calloc((size_t)nconns, sizeof *P.s);
    if (bad || !P.s) { free(P.s); P.s = NULL; free_cfg(); pthread_mutex_unlock(&P.mu); return -ENOMEM; }
    P.cfg = *cfg;
    P.cfg.host = P.host; P.cfg.user = P.user; P.cfg.pass = P.pass; P.cfg.authdb = P.authdb; P.cfg.db = P.db;
    P.n = nconns; P.inited = 1;
    pthread_mutex_unlock(&P.mu);
    return 0;
}

mongo_conn *dbpool_get(int timeout_ms) {
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    if (timeout_ms < 0) timeout_ms = 0;
    dl.tv_sec += timeout_ms / 1000;
    dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&P.mu);
    slot *sl = NULL;
    while (P.inited && !sl) {
        for (int i = 0; i < P.n; i++) if (!P.s[i].busy) { sl = &P.s[i]; break; }
        if (!sl && pthread_cond_timedwait(&P.cv, &P.mu, &dl) == ETIMEDOUT) {
            for (int i = 0; i < P.n; i++) if (!P.s[i].busy) { sl = &P.s[i]; break; }   /* last look */
            break;
        }
    }
    if (!sl) { pthread_mutex_unlock(&P.mu); return NULL; }
    sl->busy = 1;
    mongo_conn *old = sl->c, *c = old;
    mongo_cfg cfg = P.cfg;   /* strings stay valid until fini, which callers do after all puts */
    pthread_mutex_unlock(&P.mu);

    int rc = 0;
    if (!old) rc = mongo_connect(&cfg, &c);
    else if (!mongo_is_open(old)) rc = mongo_reconnect(old);
    pthread_mutex_lock(&P.mu);
    if (rc) { sl->busy = 0; pthread_cond_signal(&P.cv); c = NULL; }   /* a closed old handle stays; next get reconnects */
    else sl->c = c;
    pthread_mutex_unlock(&P.mu);
    return c;
}

void dbpool_put(mongo_conn *c, int broken) {
    if (!c) return;
    pthread_mutex_lock(&P.mu);
    for (int i = 0; i < P.n; i++) {
        if (P.s[i].c != c) continue;
        if (broken) { mongo_close(c); P.s[i].c = NULL; }
        P.s[i].busy = 0;
        pthread_cond_signal(&P.cv);
        break;
    }
    pthread_mutex_unlock(&P.mu);
}

void dbpool_fini(void) {
    pthread_mutex_lock(&P.mu);
    for (int i = 0; i < P.n; i++) mongo_close(P.s[i].c);
    free(P.s); P.s = NULL; P.n = 0; P.inited = 0;
    free_cfg();
    pthread_mutex_unlock(&P.mu);
}
