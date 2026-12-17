/* main.c — siemd entry point. OWNER: crew-1. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "api.h"
#include "auth.h"
#include "config.h"
#include "dbpool.h"
#include "mongo.h"
#include "net.h"
#include "router.h"
#include "rules.h"
#include "scan.h"
#include "tls.h"
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

static siem_config g_cfg;

/* Per-worker DB state. A failed connect is non-fatal: handlers answer 503 db_unavailable and the
 * worker retries lazily on a later request with exponential backoff (1 s doubling to 30 s). */
typedef struct wdb {
    mongo_conn *c;
    int idx, backoff_ms, indexed;
    int64_t next_try_ms;
} wdb;

static int64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void wdb_try_connect(wdb *w) {
    mongo_cfg mc = { .host = g_cfg.mongo_host, .port = g_cfg.mongo_port, .user = g_cfg.mongo_user,
                     .pass = g_cfg.mongo_pass, .authdb = g_cfg.mongo_authdb, .db = g_cfg.mongo_db,
                     .timeout_ms = 5000 };
    mongo_conn *c = NULL;
    int rc = mongo_connect(&mc, &c);
    if (rc != 0) {
        w->backoff_ms = w->backoff_ms ? (w->backoff_ms < 15000 ? w->backoff_ms * 2 : 30000) : 1000;
        w->next_try_ms = mono_ms() + w->backoff_ms;
        siem_log("worker %d: mongo_connect failed (%s); retry in %d ms", w->idx, strerror(-rc), w->backoff_ms);
        return;
    }
    w->c = c;
    w->backoff_ms = 0;
    if (w->idx == 0 && !w->indexed) {
        rc = api_ensure_indexes(c);
        if (rc != 0) siem_log("worker 0: ensure indexes failed: %s (%s)", strerror(-rc), mongo_last_error(c));
        else { w->indexed = 1; siem_log("indexes ensured"); }
    }
    if (!rules_loaded() && (rc = rules_rebuild(c)) != 0) siem_log("worker %d: rules load failed: %s", w->idx, strerror(-rc));
}

static void *worker_init(int idx, void *ud) {
    (void)ud;
    if (g_cfg.mongo_user[0] == '\0') return NULL;
    wdb *w = calloc(1, sizeof *w);
    if (!w) { siem_log("worker %d: out of memory", idx); return NULL; }
    w->idx = idx;
    wdb_try_connect(w);
    return w;
}
/* Called before each request: returns the live connection, lazily (re)connecting when allowed. */
static void *worker_db(void *wctx, void *ud) {
    (void)ud;
    wdb *w = wctx;
    if (!w) return NULL;
    if (!w->c && mono_ms() >= w->next_try_ms) wdb_try_connect(w);
    return w->c;
}
static void worker_tick(void *wctx, void *ud, int final) {
    (void)ud;
    wdb *w = wctx;
    if (w) api_worker_tick(w->c, final);
}
static void worker_fini(void *wctx, void *ud) {
    (void)ud;
    wdb *w = wctx;
    if (!w) return;
    if (w->c) mongo_close(w->c);
    free(w);
}

static int h_healthz(const http_req *req, http_resp *resp) {
    (void)req;
    static const char ok[] = "{\"status\":\"ok\"}";
    return resp_json(resp, 200, ok, sizeof ok - 1);
}

static void on_signal(int sig) { (void)sig; net_stop(); }

static int install_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) return -1;
    sa.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa, NULL) != 0) return -1;
    return 0;
}

int main(int argc, char **argv) {
    /* D12/L5: no core dumps or ptrace-style memory access to secrets (admin key, mongo pass, TLS key). */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) { perror("siemd: prctl(PR_SET_DUMPABLE)"); return 1; }
    struct rlimit nocore = { 0, 0 };
    if (setrlimit(RLIMIT_CORE, &nocore) != 0) { perror("siemd: setrlimit(RLIMIT_CORE)"); return 1; }
    const char *conf = "deploy/siemd.conf";
    int check_only = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) conf = argv[++i];
        else if (strcmp(argv[i], "--check") == 0) check_only = 1;
        else { fprintf(stderr, "usage: %s [-c config] [--check]\n", argv[0]); return 2; }
    }
    int line = 0, rc = config_load(conf, &g_cfg, &line);
    if (rc != 0) {
        if (line) fprintf(stderr, "siemd: config %s line %d: %s\n", conf, line, strerror(-rc));
        else fprintf(stderr, "siemd: config %s: %s\n", conf, strerror(-rc));
        return 1;
    }
    if (check_only) { fprintf(stderr, "siemd: config ok\n"); config_wipe(&g_cfg); return 0; }
    if (install_signals() != 0) { perror("siemd: sigaction"); return 1; }

    if ((rc = auth_init(g_cfg.admin_key)) != 0) {
        fprintf(stderr, "siemd: auth_init: %s (admin_key >= 32 chars required)\n", strerror(-rc));
        return 1;
    }
    if ((rc = auth_set_base_url(g_cfg.base_url)) != 0 || (rc = api_init(g_cfg.base_url)) != 0) {
        fprintf(stderr, "siemd: invalid base_url: %s\n", strerror(-rc));
        return 1;
    }
    /* The admin key is only needed for auth_init; drop our copy of it. */
    secure_zero(g_cfg.admin_key, sizeof g_cfg.admin_key);

    if ((rc = router_set_web_root(g_cfg.web_root)) != 0)
        siem_log("WARNING: web_root '%s': %s (static files disabled)", g_cfg.web_root, strerror(-rc));
    if ((rc = router_add(HTTP_GET, "/healthz", 0, h_healthz)) != 0) { siem_log("router_add: %s", strerror(-rc)); return 1; }
    api_register();

    SSL_CTX *ctx = NULL;
    if ((rc = tls_ctx_new(g_cfg.cert, g_cfg.key, &ctx)) != 0) {
        fprintf(stderr, "siemd: TLS init failed (cert=%s key=%s): %s\n", g_cfg.cert, g_cfg.key, strerror(-rc));
        return 1;
    }
    long nw = g_cfg.workers;
    if (nw <= 0) { nw = sysconf(_SC_NPROCESSORS_ONLN); if (nw < 1) nw = 1; if (nw > 16) nw = 16; }  /* same default as net_run */
    mongo_cfg pmc = { .host = g_cfg.mongo_host, .port = g_cfg.mongo_port, .user = g_cfg.mongo_user,
                      .pass = g_cfg.mongo_pass, .authdb = g_cfg.mongo_authdb, .db = g_cfg.mongo_db, .timeout_ms = 5000 };
    if ((rc = dbpool_init(&pmc, (int)nw)) != 0) { fprintf(stderr, "siemd: dbpool_init: %s\n", strerror(-rc)); return 1; }
    if ((rc = scan_start(g_cfg.scan_threads)) != 0) { fprintf(stderr, "siemd: scan_start: %s\n", strerror(-rc)); return 1; }
    if ((rc = sweep_start(g_cfg.sweep_interval)) != 0) { fprintf(stderr, "siemd: sweep_start: %s\n", strerror(-rc)); return 1; }
    if ((rc = dbsock_start(g_cfg.db_sock)) != 0) { fprintf(stderr, "siemd: dbsock_start: %s\n", strerror(-rc)); return 1; }
    net_opts o = { .port = g_cfg.listen_port, .workers = (int)nw, .max_body = g_cfg.max_body, .ctx = ctx,
                   .max_conns_per_ip = g_cfg.max_conns_per_ip,
                   .worker_init = worker_init, .worker_db = worker_db, .worker_tick = worker_tick, .worker_fini = worker_fini };
    rc = net_run(&o);
    dbsock_stop();
    sweep_stop();
    scan_stop();
    rules_fini();
    dbpool_fini();
    tls_ctx_free(ctx);
    config_wipe(&g_cfg);
    if (rc != 0) { fprintf(stderr, "siemd: server error: %s\n", strerror(-rc)); return 1; }
    siem_log("shutdown complete");
    return 0;
}
