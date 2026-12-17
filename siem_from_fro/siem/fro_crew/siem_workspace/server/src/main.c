/* main.c — siemd entry point (view/manage). Built with -DSIEM_COLLECTOR it is siem-collector instead:
 * ingest (/hook/) + detection + NoSQL sweep only, no auth/UI/dbsock (M6 D35). OWNER: crew-1; M6 split: crew-2. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "alerts_api.h"
#include "api.h"
#include "auth.h"
#include "config.h"
#include "dbpool.h"
#include "hook.h"
#include "mongo.h"
#include "net.h"
#include "nginxlog.h"
#include "notify.h"
#include "router.h"
#include "rules.h"
#include "scan.h"
#include "proctree.h"
#include "schema.h"
#include "tls.h"
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

#ifdef SIEM_COLLECTOR
#define PROG "siem-collector"
#else
#define PROG "siemd"
#endif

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
#ifndef SIEM_COLLECTOR
    if (w->idx == 0 && !w->indexed) {
        rc = api_ensure_indexes(c);
        if (rc != 0) siem_log("worker 0: ensure indexes failed: %s (%s)", strerror(-rc), mongo_last_error(c));
        else { w->indexed = 1; siem_log("indexes ensured"); }
    }
#else
    if (!rules_loaded() && (rc = rules_rebuild(c)) != 0) siem_log("worker %d: rules load failed: %s", w->idx, strerror(-rc));
#endif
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
#ifdef SIEM_COLLECTOR
    if (w) hook_worker_tick(w->c, final);
#else
    /* D72: worker 0 retries the default nginx webhook ensure (api.c backs off 5 s doubling to 60 s). The tick runs
     * every loop pass (idle: every 250 ms); wdb_try_connect is gated by its own 1-30 s backoff. */
    if (!w || w->idx != 0 || final) return;
    if (!w->c && mono_ms() >= w->next_try_ms) wdb_try_connect(w);
    api_worker_tick(w->c, mono_ms());
#endif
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
    siem_log_name = PROG;
    /* D12/L5: no core dumps or ptrace-style memory access to secrets (admin key, mongo pass, TLS key). */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) { perror(PROG ": prctl(PR_SET_DUMPABLE)"); return 1; }
    struct rlimit nocore = { 0, 0 };
    if (setrlimit(RLIMIT_CORE, &nocore) != 0) { perror(PROG ": setrlimit(RLIMIT_CORE)"); return 1; }
    const char *conf = "deploy/siemd.conf";
    int check_only = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) conf = argv[++i];
        else if (strcmp(argv[i], "--check") == 0) check_only = 1;
        else { fprintf(stderr, "usage: %s [-c config] [--check]\n", argv[0]); return 2; }
    }
    int line = 0, rc = config_load(conf, &g_cfg, &line);
    if (rc != 0) {
        if (line) fprintf(stderr, PROG ": config %s line %d: %s\n", conf, line, strerror(-rc));
        else fprintf(stderr, PROG ": config %s: %s\n", conf, strerror(-rc));
        return 1;
    }
    if (check_only) {
        fprintf(stderr, PROG ": config ok\n");
#ifndef SIEM_COLLECTOR
        static char srep[16384];
        int nbad = schema_registry_check(g_cfg.schema_dir, srep, sizeof srep);   /* M15: schemas are siemd-only */
        fputs(srep, stderr);
        if (nbad != 0) {
            if (nbad < 0) fprintf(stderr, PROG ": schema_dir %s: unusable\n", g_cfg.schema_dir);
            else fprintf(stderr, PROG ": schemas: %d bad file(s)\n", nbad);
            config_wipe(&g_cfg);
            return 1;
        }
        fprintf(stderr, PROG ": schemas ok\n");
#endif
        config_wipe(&g_cfg);
        return 0;
    }
    if (install_signals() != 0) { perror(PROG ": sigaction"); return 1; }

#ifndef SIEM_COLLECTOR
    if ((rc = auth_init(g_cfg.admin_key)) != 0) {
        fprintf(stderr, PROG ": auth_init: %s (admin_key >= 32 chars required)\n", strerror(-rc));
        return 1;
    }
    if ((rc = auth_set_base_url(g_cfg.base_url)) != 0 || (rc = api_init(g_cfg.base_url)) != 0) {
        fprintf(stderr, PROG ": invalid base_url: %s\n", strerror(-rc));
        return 1;
    }
    if ((rc = api_set_nginx_log_token(g_cfg.nginx_log_token)) != 0) {   /* M16 D72: default nginx webhook, ensured by worker 0 */
        fprintf(stderr, PROG ": nginx_log_uri: %s\n", strerror(-rc));
        return 1;
    }
    if ((rc = alerts_set_retention_days(g_cfg.archive_retention_days)) != 0) {   /* D57 */
        fprintf(stderr, PROG ": archive_retention_days: %s\n", strerror(-rc));
        return 1;
    }
    {   /* M15 D68: fail closed when the schema dir or its index.json is unusable; bad single files are skipped. */
        char serr[320];
        if (schema_registry_init(g_cfg.schema_dir, serr, sizeof serr) != 0) {
            fprintf(stderr, PROG ": schemas: %s\n", serr);
            return 1;
        }
        if ((rc = proctree_set_limits(g_cfg.proctree_events_max, g_cfg.proctree_sib_max, g_cfg.proctree_act_max,
                                      g_cfg.proctree_window_s)) != 0) {   /* M15 D69 (crew-2 proctree.c) */
            fprintf(stderr, PROG ": proctree limits: %s\n", strerror(-rc));
            return 1;
        }
    }
    /* The admin key is only needed for auth_init; drop our copy of it. */
    secure_zero(g_cfg.admin_key, sizeof g_cfg.admin_key);
    secure_zero(g_cfg.nginx_log_token, sizeof g_cfg.nginx_log_token);   /* D72: api.c holds its own copy; siemd needs no other */
    secure_zero(g_cfg.nginx_log_uri, sizeof g_cfg.nginx_log_uri);

    if ((rc = router_set_web_root(g_cfg.web_root)) != 0)
        siem_log("WARNING: web_root '%s': %s (static files disabled)", g_cfg.web_root, strerror(-rc));
    if ((rc = router_add(HTTP_GET, "/healthz", 0, h_healthz)) != 0) { siem_log("router_add: %s", strerror(-rc)); return 1; }
    api_register();
#else
    secure_zero(g_cfg.admin_key, sizeof g_cfg.admin_key);  /* the collector never authenticates users */
    if ((rc = router_add(HTTP_GET, "/healthz", 0, h_healthz)) != 0) { siem_log("router_add: %s", strerror(-rc)); return 1; }
    hook_register();
    if ((rc = hook_batch_config(g_cfg.ingest_batch_max_docs, g_cfg.ingest_batch_max_bytes, g_cfg.ingest_batch_max_wait_us)) != 0) {
        fprintf(stderr, PROG ": hook_batch_config: %s\n", strerror(-rc));
        return 1;
    }
    if ((rc = hook_alert_config(g_cfg.alert_on_hit_max_per_sec)) != 0) {
        fprintf(stderr, PROG ": hook_alert_config: %s\n", strerror(-rc));
        return 1;
    }
#endif

    SSL_CTX *ctx = NULL;
    if ((rc = tls_ctx_new(g_cfg.cert, g_cfg.key, &ctx)) != 0) {
        fprintf(stderr, PROG ": TLS init failed (cert=%s key=%s): %s\n", g_cfg.cert, g_cfg.key, strerror(-rc));
        return 1;
    }
    long nw = g_cfg.workers;
    if (nw <= 0) { nw = sysconf(_SC_NPROCESSORS_ONLN); if (nw < 1) nw = 1; if (nw > 16) nw = 16; }  /* same default as net_run */
    mongo_cfg pmc = { .host = g_cfg.mongo_host, .port = g_cfg.mongo_port, .user = g_cfg.mongo_user,
                      .pass = g_cfg.mongo_pass, .authdb = g_cfg.mongo_authdb, .db = g_cfg.mongo_db, .timeout_ms = 5000 };
    if ((rc = dbpool_init(&pmc, (int)nw)) != 0) { fprintf(stderr, PROG ": dbpool_init: %s\n", strerror(-rc)); return 1; }
#ifdef SIEM_COLLECTOR
    if ((rc = scan_start(g_cfg.scan_threads)) != 0) { fprintf(stderr, PROG ": scan_start: %s\n", strerror(-rc)); return 1; }
    if ((rc = sweep_start(g_cfg.sweep_interval)) != 0) { fprintf(stderr, PROG ": sweep_start: %s\n", strerror(-rc)); return 1; }
    if ((rc = hook_gen_start()) != 0) { fprintf(stderr, PROG ": hook_gen_start: %s\n", strerror(-rc)); return 1; }
    if (g_cfg.nginx_log_token[0]) {   /* M16 D72: off unless nginx_log_uri is set; a bad socket path fails closed */
        _Static_assert(CFG_NGINX_UIDS_MAX <= NGINXLOG_UIDS_MAX, "nginx_log_uids fits the listener");
        nginxlog_opts no = { .socket_path = g_cfg.nginx_log_socket, .token = g_cfg.nginx_log_token, .uids = g_cfg.nginx_log_uids,
                             .uids_n = g_cfg.nginx_log_uids_n, .max_per_sec = g_cfg.nginx_log_max_per_sec };
        if ((rc = nginxlog_start(&no, g_cfg.mongo_user[0] ? &pmc : NULL)) != 0) { fprintf(stderr, PROG ": nginx log listener: %s (see log)\n", strerror(-rc)); return 1; }
        secure_zero(g_cfg.nginx_log_token, sizeof g_cfg.nginx_log_token);   /* the listener keeps its own copy */
        secure_zero(g_cfg.nginx_log_uri, sizeof g_cfg.nginx_log_uri);
    }
    int port = g_cfg.collector_port;
#else
    (void)rules_migrate_sources();   /* D49, before serving; logs counts or why it was skipped (retried next start) */
    if ((rc = dbsock_start(g_cfg.db_sock)) != 0) { fprintf(stderr, PROG ": dbsock_start: %s\n", strerror(-rc)); return 1; }
    /* M13 email on alert: problems are logged and siemd runs without email. */
    (void)notify_configure(&g_cfg);
    if ((rc = notify_start()) != 0) siem_log("notify: mailer not started: %s (running without email)", strerror(-rc));
    int port = g_cfg.listen_port;
#endif
    net_opts o = { .port = port, .addr = g_cfg.listen_addr, .trust_proxy = g_cfg.trust_proxy, .workers = (int)nw, .max_body = g_cfg.max_body, .ctx = ctx,
                   .max_conns_per_ip = g_cfg.max_conns_per_ip,
#ifdef SIEM_COLLECTOR
                   .ws_idle_secs = g_cfg.ws_idle_secs,
#endif
                   .worker_init = worker_init, .worker_db = worker_db, .worker_tick = worker_tick, .worker_fini = worker_fini };
    rc = net_run(&o);
#ifdef SIEM_COLLECTOR
    nginxlog_stop();
    hook_gen_stop();
    sweep_stop();
    scan_stop();
    rules_fini();
#else
    dbsock_stop();
    notify_stop();
    schema_registry_shutdown();
#endif
    dbpool_fini();
    tls_ctx_free(ctx);
    config_wipe(&g_cfg);
    if (rc != 0) { fprintf(stderr, PROG ": server error: %s\n", strerror(-rc)); return 1; }
    siem_log("shutdown complete");
    return 0;
}
