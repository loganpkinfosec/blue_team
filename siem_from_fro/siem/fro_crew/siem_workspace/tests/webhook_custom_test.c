/* webhook_custom_test.c — M16 D71/D72: custom webhook tokens and the default nginx-log webhook, through the real
 * routes against the live Mongo, on a throw-away collection (webhooks_m16t_<pid>, dropped at the end). Never PATCHes
 * or DELETEs (those bump the real meta generations). Tokens are generated here and never printed. OWNER: crew-1. */
#include "api.h"
#include "auth.h"
#include "bson.h"
#include "http.h"
#include "mongo.h"
#include "router.h"
#include "token.h"
#include <fcntl.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_run, g_fail;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static char mhost[128] = "127.0.0.1", muser[128], mpass[256], mauthdb[64] = "admin", mdb[64] = "siem";
static int mport = 27017;

/* Only the mongo_* keys; nothing is printed. */
static int load_conf(void) {
    const char *path = getenv("SIEM_CONF"); if (!path) path = "deploy/siemd.conf";
    FILE *f = fopen(path, "r"); if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        char *eq = strchr(line, '='); if (line[0] == '#' || !eq) continue;
        *eq = 0; const char *k = line, *v = eq + 1;
        if (!strcmp(k, "mongo_host")) snprintf(mhost, sizeof mhost, "%s", v);
        else if (!strcmp(k, "mongo_port")) mport = atoi(v);
        else if (!strcmp(k, "mongo_user")) snprintf(muser, sizeof muser, "%s", v);
        else if (!strcmp(k, "mongo_pass")) snprintf(mpass, sizeof mpass, "%s", v);
        else if (!strcmp(k, "mongo_authdb")) snprintf(mauthdb, sizeof mauthdb, "%s", v);
        else if (!strcmp(k, "mongo_db")) snprintf(mdb, sizeof mdb, "%s", v);
    }
    explicit_bzero(line, sizeof line);
    fclose(f);
    return muser[0] && mpass[0] ? 0 : -1;
}

static char COLL[64];
static char g_cookie[256];
static http_resp R;

static int call(mongo_conn *db, int method, const char *body) {
    http_req r;
    memset(&r, 0, sizeof r);
    r.method = method;
    r.path = (str_t){ "/api/webhooks", 13 };
    r.query = (str_t){ "", 0 };
    r.body = (const uint8_t *)body;
    r.body_len = strlen(body);
    r.cookie = (str_t){ g_cookie, strlen(g_cookie) };
    r.csrf = (str_t){ "1", 1 };
    r.db = db;
    http_resp_free(&R);
    memset(&R, 0, sizeof R);
    return router_dispatch(&r, &R) != 0 ? -1 : R.status;
}
static int body_is(const char *s) { return R.body.len == strlen(s) && !memcmp(R.body.p, s, R.body.len); }
static int body_has(const char *s) { return R.body.len && memmem(R.body.p, R.body.len, s, strlen(s)) != NULL; }

/* POST {name, category:"service" [, "token": <raw JSON>]} */
static int create(mongo_conn *db, const char *name, const char *tok_json) {
    char b[512];
    int n = tok_json ? snprintf(b, sizeof b, "{\"name\":\"%s\",\"category\":\"service\",\"token\":%s}", name, tok_json)
                     : snprintf(b, sizeof b, "{\"name\":\"%s\",\"category\":\"service\"}", name);
    return n < 0 || (size_t)n >= sizeof b ? -1 : call(db, HTTP_POST, b);
}
static int create_tok(mongo_conn *db, const char *name, const char *tok) {
    char q[128];
    (void)snprintf(q, sizeof q, "\"%s\"", tok);
    return create(db, name, q);
}

static void drop(mongo_conn *c) {
    bson_t d; bson_init(&d); bson_append_cstr(&d, "drop", COLL);
    buf_t r = { 0 };
    if (bson_finish(&d) == 0) (void)mongo_command(c, &d, &r);
    bson_free(&d); buf_free(&r);
}

static void make_index(mongo_conn *c) {
    bson_t k; bson_init(&k); bson_append_int32(&k, "token", 1);
    CHECK(bson_finish(&k) == 0 && mongo_create_index(c, COLL, &k, "token_unique", 1) == 0);
    bson_free(&k);
}

typedef struct { int n, shape_ok; } look;
static int str_is(const uint8_t *d, size_t n, const char *k, const char *want) {
    bson_iter it; str_t s;
    return bson_find(d, n, k, &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, want);
}
static int false_is(const uint8_t *d, size_t n, const char *k) {
    bson_iter it; int b = 1;
    return bson_find(d, n, k, &it) == 1 && bson_iter_bool(&it, &b) == 0 && !b;
}
static int look_cb(const uint8_t *d, size_t n, void *ud) {
    look *l = ud;
    bson_iter it; int64_t at = 0, hits = -1;
    l->n++;
    l->shape_ok = str_is(d, n, "name", "nginx access log") && str_is(d, n, "description", "siem-nginx access log via syslog") &&
                  str_is(d, n, "category", "service") && str_is(d, n, "transport", "post") && str_is(d, n, "token_source", "user") &&
                  false_is(d, n, "alert_on_hit") && false_is(d, n, "email_on_alert") && bson_find(d, n, "email_to", &it) != 1 &&
                  bson_find(d, n, "created_at", &it) == 1 && bson_iter_datetime(&it, &at) == 0 && at > 0 &&
                  bson_find(d, n, "hit_count", &it) == 1 && bson_iter_as_int64(&it, &hits) == 0 && hits == 0 &&
                  bson_find(d, n, "last_hit_at", &it) == 1;
    return 0;
}
static look by_token(mongo_conn *c, const char *tok) {   /* tok NULL = all */
    look l = { 0, 0 };
    bson_t f; bson_init(&f);
    if (tok) bson_append_cstr(&f, "token", tok);
    CHECK(bson_finish(&f) == 0 && mongo_find(c, COLL, &f, NULL, 0, look_cb, &l) == 0);
    bson_free(&f);
    return l;
}

/* stderr goes to an unlinked file, so the tests can look at what was logged. */
static FILE *g_log;
static int g_err = -1;
static int log_start(void) {
    g_log = tmpfile();
    g_err = dup(STDERR_FILENO);
    return g_log && g_err >= 0 && dup2(fileno(g_log), STDERR_FILENO) >= 0 ? 0 : -1;
}
static char g_lb[65536];
static const char *log_text(void) {
    (void)fflush(stderr);
    ssize_t n = pread(fileno(g_log), g_lb, sizeof g_lb - 1, 0);
    g_lb[n > 0 ? n : 0] = '\0';
    return g_lb;
}
static void log_reset(void) { (void)fflush(stderr); CHECK(ftruncate(fileno(g_log), 0) == 0 && lseek(STDERR_FILENO, 0, SEEK_SET) == 0); }
/* At most 6 chars of tok in the log. */
static int log_clean(const char *tok) {
    char p[8];
    memcpy(p, tok, 7); p[7] = '\0';
    return strstr(log_text(), p) == NULL;
}

static void test_no_db(void) {
    static const char W[] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", E[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopB",
                      OK[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopA";
    CHECK(create_tok(NULL, "a", "short") == 400 && body_is("{\"error\":\"bad_token\",\"reason\":\"format\"}"));
    CHECK(create_tok(NULL, "a", "https://h/hook/x") == 400 && body_is("{\"error\":\"bad_token\",\"reason\":\"format\"}"));
    CHECK(create(NULL, "a", "\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno\\u0000A\"") == 400 && !body_has("ABCDEF"));
    CHECK(create_tok(NULL, "a", E) == 400 && body_is("{\"error\":\"bad_token\",\"reason\":\"encoding\"}"));
    CHECK(create_tok(NULL, "a", W) == 400 && body_is("{\"error\":\"bad_token\",\"reason\":\"weak\"}"));
    static const char *const NS[] = { "null", "1", "true", "[]", "{}" };
    for (size_t i = 0; i < sizeof NS / sizeof NS[0]; i++)
        CHECK(create(NULL, "a", NS[i]) == 400 && body_has("\"bad_request\""));
    CHECK(create_tok(NULL, "a", OK) == 503 && create(NULL, "a", "\"\"") == 503 && create(NULL, "a", NULL) == 503);

    CHECK(api_set_nginx_log_token(W) == -EINVAL && api_set_nginx_log_token("x") == -EINVAL);
    CHECK(api_set_nginx_log_token(NULL) == 0 && api_set_nginx_log_token("") == 0);
}

static void test_create(mongo_conn *c) {
    char t1[TOKEN_STR_LEN + 1], want[160];
    CHECK(token_generate(t1, sizeof t1) == 0);
    log_reset();
    CHECK(create_tok(c, "custom", t1) == 201);
    (void)snprintf(want, sizeof want, "\"token\":\"%s\",\"transport\":\"post\",\"url\":\"https://gaia:8080/hook/%s\"}", t1, t1);
    CHECK(body_has(want) && !body_has("token_source"));       /* response shape unchanged */
    CHECK(create_tok(c, "again", t1) == 409 && body_is("{\"error\":\"token_taken\"}"));
    CHECK(mongo_last_error(c)[0] == '\0');                     /* the text quoting the token is gone */
    CHECK(by_token(c, t1).n == 1);
    CHECK(log_clean(t1));
    CHECK(create(c, "generated", NULL) == 201 && create(c, "empty", "\"\"") == 201);
    CHECK(!body_has("\"token\":\"\""));

    bson_t d; bson_init(&d);                                   /* a webhook from before M16: no token_source */
    uint8_t id[12];
    CHECK(bson_oid_generate(id) == 0);
    bson_append_oid(&d, "_id", id);
    bson_append_cstr(&d, "token", "old"); bson_append_cstr(&d, "name", "legacy"); bson_append_cstr(&d, "category", "service");
    CHECK(bson_finish(&d) == 0 && mongo_insert_one(c, COLL, &d) == 0);
    bson_free(&d);

    CHECK(call(c, HTTP_GET, "") == 200);
    static const struct { const char *name, *src; } L[] = {
        { "custom", "user" }, { "generated", "generated" }, { "empty", "generated" }, { "legacy", "generated" } };
    CHECK(buf_append_byte(&R.body, 0) == 0);
    for (size_t i = 0; i < sizeof L / sizeof L[0]; i++) {
        char nm[64], src[64];
        (void)snprintf(nm, sizeof nm, "\"name\":\"%s\"", L[i].name);
        (void)snprintf(src, sizeof src, "\"token_source\":\"%s\"", L[i].src);
        const char *o = strstr((const char *)R.body.p, nm), *s = o ? strstr(o, "\"token_source\":") : NULL, *e = o ? strchr(o, '}') : NULL;
        CHECK(s && e && s < e && !strncmp(s, src, strlen(src)));
    }
}

static void test_ensure(mongo_conn *c, const mongo_cfg *mc) {
    char t[TOKEN_STR_LEN + 1], line[128];
    CHECK(token_generate(t, sizeof t) == 0);
    int before = by_token(c, NULL).n;
    log_reset();
    CHECK(api_set_nginx_log_token("") == 0);
    api_ensure_nginx_webhook(c);                               /* not configured: nothing happens */
    CHECK(by_token(c, NULL).n == before && log_text()[0] == '\0');

    CHECK(api_set_nginx_log_token(t) == 0);
    api_ensure_nginx_webhook(c);
    look l = by_token(c, t);
    CHECK(l.n == 1 && l.shape_ok);
    (void)snprintf(line, sizeof line, "nginx log webhook: created (%.6s…)", t);
    CHECK(strstr(log_text(), line) != NULL && log_clean(t));
    log_reset();
    api_ensure_nginx_webhook(c);                               /* done for this run */
    CHECK(log_text()[0] == '\0');

    /* next start: present, and an edited one is left alone */
    bson_t f, u; bson_init(&f); bson_init(&u);
    bson_append_cstr(&f, "token", t);
    bson_append_doc_begin(&u, "$set"); bson_append_cstr(&u, "description", "edited"); bson_append_doc_end(&u);
    CHECK(bson_finish(&f) == 0 && bson_finish(&u) == 0 && mongo_update_one(c, COLL, &f, &u) == 0);
    bson_free(&f); bson_free(&u);
    CHECK(api_set_nginx_log_token(t) == 0);
    api_ensure_nginx_webhook(c);
    l = by_token(c, t);
    CHECK(l.n == 1 && !l.shape_ok);
    (void)snprintf(line, sizeof line, "nginx log webhook: present (%.6s…)", t);
    CHECK(strstr(log_text(), line) != NULL && log_clean(t));

    /* dead connection: warns, and stays armed for the next connect */
    CHECK(token_generate(t, sizeof t) == 0 && api_set_nginx_log_token(t) == 0);
    log_reset();
    mongo_conn *x = NULL;
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);          /* the lowest free fd: the next socket gets it */
    if (fd >= 0) close(fd);
    CHECK(mongo_connect(mc, &x) == 0);
    CHECK(fd >= 0 && shutdown(fd, SHUT_RDWR) == 0);            /* fails if it is not that socket */
    api_ensure_nginx_webhook(x);
    mongo_close(x);
    CHECK(strstr(log_text(), "warning: nginx log webhook") != NULL && log_clean(t));
    CHECK(by_token(c, t).n == 0);
    api_ensure_nginx_webhook(c);
    CHECK(by_token(c, t).n == 1);
}

/* Empties COLL; on: makes it with a validator that refuses the default webhook (the test user may not run collMod). */
static void refuse_default(mongo_conn *c, int on) {
    drop(c);
    if (!on) { make_index(c); return; }
    bson_t d; bson_init(&d);
    buf_t r = { 0 };
    bson_append_cstr(&d, "create", COLL);
    bson_append_doc_begin(&d, "validator");
    bson_append_doc_begin(&d, "name"); bson_append_cstr(&d, "$ne", "nginx access log"); bson_append_doc_end(&d);
    bson_append_doc_end(&d);
    CHECK(bson_finish(&d) == 0 && mongo_command(c, &d, &r) == 0);
    bson_free(&d); buf_free(&r);
}
static int raw_insert(mongo_conn *c, const char *tok, const char *name, int alert) {
    bson_t d; bson_init(&d);
    bson_append_cstr(&d, "token", tok); bson_append_cstr(&d, "name", name); bson_append_bool(&d, "alert_on_hit", alert);
    int rc = bson_finish(&d);
    if (rc == 0) rc = mongo_insert_one(c, COLL, &d);
    bson_free(&d);
    return rc;
}
static int log_count(const char *s) {
    int n = 0;
    for (const char *p = log_text(); (p = strstr(p, s)) != NULL; p += strlen(s)) n++;
    return n;
}

/* M16-R 1: a failed ensure is retried by the tick: at once, then 5, 10, 20, 40, 60, 60 … s. */
static void test_retry(mongo_conn *c) {
    char t[TOKEN_STR_LEN + 1];
    CHECK(token_generate(t, sizeof t) == 0 && api_set_nginx_log_token(t) == 0);
    refuse_default(c, 1);
    log_reset();
    CHECK(api_ensure_nginx_webhook(c) == -EIO && by_token(c, t).n == 0);
    static const char W[] = "webhook insert:";                 /* one line per attempt that reaches the server */
    CHECK(log_count(W) == 1 && log_count("not ensured") == 1);
    api_worker_tick(NULL, 1);                                  /* no connection: not an attempt */
    int64_t now = 1000000;
    api_worker_tick(c, now);
    CHECK(log_count(W) == 2);
    static const int GAP[] = { 5000, 10000, 20000, 40000, 60000, 60000 };
    for (int i = 0; i < 6; i++) {
        api_worker_tick(c, now + GAP[i] - 1);
        CHECK(log_count(W) == 2 + i);
        now += GAP[i];
        api_worker_tick(c, now);
        CHECK(log_count(W) == 3 + i);
    }
    refuse_default(c, 0);
    api_worker_tick(c, now + 59999);
    CHECK(by_token(c, t).n == 0);
    api_worker_tick(c, now + 60000);
    look l = by_token(c, t);
    CHECK(l.n == 1 && l.shape_ok && log_count("nginx log webhook: created") == 1 && log_clean(t));
    log_reset();
    api_worker_tick(c, now + 600000);                          /* done */
    CHECK(log_text()[0] == '\0');
}

/* M16-R 2. The email_on_alert document is never stored. */
static void note_is(const char *name, int alert, int email, const char *want) {
    bson_t d; bson_init(&d);
    char out[160] = "x";
    if (name) bson_append_cstr(&d, "name", name);
    bson_append_bool(&d, "alert_on_hit", alert); bson_append_bool(&d, "email_on_alert", email);
    CHECK(bson_finish(&d) == 0 && api_nginx_webhook_note(d.b.p, d.b.len, out, sizeof out) == 0 && !strcmp(out, want));
    if (want[0]) CHECK(api_nginx_webhook_note(d.b.p, d.b.len, out, 8) == -ENOSPC);
    bson_free(&d);
}
static void test_note(void) {
    note_is("nginx access log", 0, 0, "");
    note_is("nginx access log", 1, 1, " WARNING alert_on_hit=on email_on_alert=on: every nginx request hits it");
    note_is("nginx access log", 0, 1, " WARNING email_on_alert=on: every nginx request hits it");
    note_is("other", 0, 0, " WARNING name is not \"nginx access log\": every nginx request hits it");
    note_is(NULL, 1, 0, " WARNING alert_on_hit=on name is not \"nginx access log\": every nginx request hits it");
}
static void test_reused(mongo_conn *c) {
    char t[TOKEN_STR_LEN + 1], line[200];
    CHECK(token_generate(t, sizeof t) == 0 && raw_insert(c, t, "mine", 1) == 0 && api_set_nginx_log_token(t) == 0);
    log_reset();
    CHECK(api_ensure_nginx_webhook(c) == 0);
    (void)snprintf(line, sizeof line, "nginx log webhook: present (%.6s…) WARNING alert_on_hit=on name is not "
                   "\"nginx access log\": every nginx request hits it\n", t);
    CHECK(strstr(log_text(), line) != NULL && log_count("WARNING") == 1 && log_clean(t));
    bson_t f; bson_init(&f);                                   /* still exactly what was stored */
    bson_append_cstr(&f, "token", t); bson_append_cstr(&f, "name", "mine"); bson_append_bool(&f, "alert_on_hit", 1);
    look l = { 0, 0 };
    CHECK(bson_finish(&f) == 0 && mongo_find(c, COLL, &f, NULL, 0, look_cb, &l) == 0 && l.n == 1);
    bson_free(&f);
}

/* M16-R 3: stale duplicate-key text (it quotes the token) on a connection that then dies. */
static void test_scrub(mongo_conn *c, const mongo_cfg *mc) {
    char t[TOKEN_STR_LEN + 1];
    for (int i = 0; i < 2; i++) {                              /* 0: ensure fails, 1: create fails */
        CHECK(token_generate(t, sizeof t) == 0 && raw_insert(c, t, "x", 0) == 0);
        mongo_conn *x = NULL;
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);      /* the lowest free fd: the next socket gets it */
        if (fd >= 0) close(fd);
        CHECK(mongo_connect(mc, &x) == 0);
        if (!x) return;
        if (i) CHECK(create_tok(x, "warm", t) == 409);         /* the index is confirmed, so the next create goes to the insert */
        CHECK(raw_insert(x, t, "x", 0) == -EEXIST && strstr(mongo_last_error(x), t) != NULL);   /* the leak is real */
        CHECK(fd >= 0 && shutdown(fd, SHUT_RDWR) == 0);
        log_reset();
        if (i) CHECK(create_tok(x, "y", t) == 503 && body_has("db_unavailable"));
        else CHECK(api_set_nginx_log_token(t) == 0 && api_ensure_nginx_webhook(x) < 0);
        CHECK(log_text()[0] != '\0' && log_clean(t));
        CHECK(strstr(mongo_last_error(x), t) == NULL);         /* so main.c may log it */
        mongo_close(x);
    }
    CHECK(api_set_nginx_log_token("") == 0);
}

/* M16-R 4: two webhooks share a token, so token_unique cannot be built. */
static void test_no_index(mongo_conn *c) {
    char t[TOKEN_STR_LEN + 1], t2[TOKEN_STR_LEN + 1];
    static const char E[] = "{\"error\":\"token_index_unavailable\"}";
    CHECK(token_generate(t, sizeof t) == 0 && token_generate(t2, sizeof t2) == 0);
    drop(c);
    api_set_webhooks_collection(COLL);                         /* not confirmed, as at start */
    CHECK(raw_insert(c, t, "a", 0) == 0 && raw_insert(c, t, "b", 0) == 0);
    log_reset();
    CHECK(create_tok(c, "c", t2) == 503 && body_is(E));
    CHECK(create_tok(c, "c", t) == 503 && body_is(E));
    CHECK(by_token(c, NULL).n == 2);
    CHECK(strstr(log_text(), "token_unique") != NULL && log_clean(t) && log_clean(t2) && mongo_last_error(c)[0] == '\0');
    CHECK(create_tok(c, "c", "short") == 400);
    CHECK(create(c, "generated", NULL) == 201 && create(c, "empty", "\"\"") == 201);   /* unchanged */
    drop(c);
    CHECK(create_tok(c, "c", t2) == 201 && create_tok(c, "c", t2) == 409);             /* buildable again: no restart needed */
}

int main(void) {
    CHECK(api_init("https://gaia:8080/") == 0);
    CHECK(auth_set_base_url("https://gaia:8080") == 0 && auth_init("0123456789abcdef0123456789abcdef-admin") == 0);
    buf_t sc = { 0 };
    CHECK(auth_login_at((str_t){ "0123456789abcdef0123456789abcdef-admin", 38 }, &sc, (int64_t)time(NULL), 0) == 0);
    const uint8_t *semi = sc.len ? memchr(sc.p, ';', sc.len) : NULL;
    size_t cn = semi ? (size_t)(semi - sc.p) : 0;
    CHECK(cn > 0 && cn < sizeof g_cookie);
    if (cn < sizeof g_cookie) memcpy(g_cookie, sc.p ? sc.p : (const uint8_t *)"", cn);
    buf_free(&sc);
    (void)snprintf(COLL, sizeof COLL, "webhooks_m16t_%ld", (long)getpid());
    api_set_webhooks_collection(COLL);
    api_register();
    test_no_db();
    test_note();

    if (load_conf()) puts("webhook_custom_test: mongo part SKIP (no conf)");
    else {
        mongo_cfg mc = { .host = mhost, .port = mport, .user = muser, .pass = mpass, .authdb = mauthdb, .db = mdb, .timeout_ms = 5000 };
        mongo_conn *c = NULL;
        if (mongo_connect(&mc, &c) != 0) puts("webhook_custom_test: mongo part SKIP (mongo unreachable)");
        else {
            make_index(c);
            if (log_start() == 0) {
                test_create(c);
                test_ensure(c, &mc);
                test_retry(c);
                test_reused(c);
                test_scrub(c, &mc);
                test_no_index(c);
                (void)dup2(g_err, STDERR_FILENO);
            } else CHECK(!"stderr capture");
            drop(c);
            look l = by_token(c, NULL);
            CHECK(l.n == 0);
            mongo_close(c);
        }
        explicit_bzero(mpass, sizeof mpass);
    }
    http_resp_free(&R);
    printf("webhook_custom_test: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
