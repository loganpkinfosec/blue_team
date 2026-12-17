/* sweep_test.c — one nosql rule (D49 sources: one webhook) + an event from it and one from another webhook → one alert with mode:"nosql", against live mongo (conf as
 * dbpool_test.c; SKIP if unavailable). Saves and restores the sweep checkpoint so a running siemd is not disturbed. */
#include "dbpool.h"
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static char host[64] = "127.0.0.1", user[64], pass[128], authdb[32] = "siem", dbn[32] = "siem";
static int port = 27017;

static int load_conf(void) {
    const char *path = getenv("SIEM_CONF"); if (!path) path = "deploy/siemd.conf";
    FILE *f = fopen(path, "r"); if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        char *eq = strchr(line, '='); if (line[0] == '#' || !eq) continue;
        *eq = 0; const char *k = line, *v = eq + 1;
        if (!strcmp(k, "mongo_host")) snprintf(host, sizeof host, "%s", v);
        else if (!strcmp(k, "mongo_port")) port = atoi(v);
        else if (!strcmp(k, "mongo_user")) snprintf(user, sizeof user, "%s", v);
        else if (!strcmp(k, "mongo_pass")) snprintf(pass, sizeof pass, "%s", v);
        else if (!strcmp(k, "mongo_authdb")) snprintf(authdb, sizeof authdb, "%s", v);
        else if (!strcmp(k, "mongo_db")) snprintf(dbn, sizeof dbn, "%s", v);
    }
    fclose(f);
    return user[0] && pass[0] ? 0 : -1;
}

static int64_t now_ms(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }

static int cp_cb(const uint8_t *d, size_t l, void *ud) {
    bson_iter it;
    if (bson_find(d, l, "checkpoint", &it) == 1) (void)bson_iter_datetime(&it, ud);
    return 1;
}
static int count_cb(const uint8_t *d, size_t l, void *ud) {
    bson_iter it; str_t m;
    if (bson_find(d, l, "mode", &it) == 1 && bson_iter_utf8(&it, &m) == 0 && m.n == 5 && !memcmp(m.p, "nosql", 5)) (*(int *)ud)++;
    return 0;
}

static bson_t *oid_filter(bson_t *f, const char *key, const uint8_t *oid) {
    bson_init(f); bson_append_oid(f, key, oid); bson_finish(f); return f;
}

int main(void) {
    if (load_conf()) { puts("sweep_test: SKIP (no conf)"); return 0; }
    mongo_cfg cfg = { host, port, user, pass, authdb, dbn, 2000 };
    if (dbpool_init(&cfg, 2) != 0) { puts("sweep_test: SKIP (pool)"); return 0; }
    mongo_conn *c = dbpool_get(2000);
    if (!c) { puts("sweep_test: SKIP (mongo unreachable)"); dbpool_fini(); return 0; }

    uint8_t roid[12], eoid[12], woid[12], eoid2[12], woid2[12];
    bson_oid_generate(roid); bson_oid_generate(eoid); bson_oid_generate(woid); bson_oid_generate(eoid2); bson_oid_generate(woid2);
    char cat[32]; snprintf(cat, sizeof cat, "sweeptest%d", (int)getpid());   /* unique: matches only our event */
    char pat[96]; snprintf(pat, sizeof pat, "{\"category\":\"%s\"}", cat);

    int64_t old_cp = -1, t0 = now_ms();
    bson_t f, d;
    bson_init(&f); bson_append_cstr(&f, "_id", "nosql"); bson_finish(&f);
    CHECK(mongo_find_ex(c, "sweep_state", &f, NULL, NULL, 1, 5000, cp_cb, &old_cp) == 0);
    bson_free(&f);

    bson_init(&d); bson_append_oid(&d, "_id", roid); bson_append_cstr(&d, "name", "sweep_test");
    bson_append_cstr(&d, "mode", "nosql"); bson_append_cstr(&d, "pattern", pat); bson_append_bool(&d, "enabled", 1);
    bson_append_array_begin(&d, "sources"); bson_append_oid(&d, "0", woid); bson_append_array_end(&d);   /* D49 */
    bson_finish(&d); CHECK(mongo_insert_one(c, "rules", &d) == 0); bson_free(&d);
    bson_init(&d); bson_append_oid(&d, "_id", eoid); bson_append_oid(&d, "webhook_id", woid); bson_append_cstr(&d, "category", cat);
    bson_append_datetime(&d, "received_at", t0); bson_finish(&d); CHECK(mongo_insert_one(c, "events", &d) == 0); bson_free(&d);
    /* D49: same category and time from a webhook the rule does not list: must not alert (n stays 1) */
    bson_init(&d); bson_append_oid(&d, "_id", eoid2); bson_append_oid(&d, "webhook_id", woid2); bson_append_cstr(&d, "category", cat);
    bson_append_datetime(&d, "received_at", t0); bson_finish(&d); CHECK(mongo_insert_one(c, "events", &d) == 0); bson_free(&d);

    /* window start just before our event, so the first tick covers it */
    bson_t u; bson_init(&f); bson_append_cstr(&f, "_id", "nosql"); bson_finish(&f);
    bson_init(&u); bson_append_doc_begin(&u, "$set"); bson_append_datetime(&u, "checkpoint", t0 - 1000); bson_append_doc_end(&u); bson_finish(&u);
    int rc = mongo_update_one(c, "sweep_state", &f, &u);
    if (rc == -ENOENT) {
        bson_init(&d); bson_append_cstr(&d, "_id", "nosql"); bson_append_datetime(&d, "checkpoint", t0 - 1000); bson_finish(&d);
        rc = mongo_insert_one(c, "sweep_state", &d); bson_free(&d);
    }
    CHECK(rc == 0);
    bson_free(&u);
    dbpool_put(c, 0);

    CHECK(sweep_start(1) == 0);
    int n = 0;
    c = dbpool_get(2000);
    for (int i = 0; c && i < 30 && n == 0; i++) {   /* up to ~15 s: tick every 1 s, window lags 2 s */
        usleep(500000);
        bson_t q; oid_filter(&q, "rule_id", roid);
        n = 0; CHECK(mongo_find(c, "alerts", &q, NULL, 0, count_cb, &n) == 0);
        bson_free(&q);
    }
    CHECK(n == 1);
    sweep_stop();

    if (c) {   /* cleanup: only what this test created */
        bson_t q;
        while (mongo_delete_one(c, "alerts", oid_filter(&q, "rule_id", roid)) == 0) bson_free(&q);
        bson_free(&q);
        CHECK(mongo_delete_one(c, "rules", oid_filter(&q, "_id", roid)) == 0); bson_free(&q);
        CHECK(mongo_delete_one(c, "events", oid_filter(&q, "_id", eoid)) == 0); bson_free(&q);
        CHECK(mongo_delete_one(c, "events", oid_filter(&q, "_id", eoid2)) == 0); bson_free(&q);
        if (old_cp >= 0) {
            bson_init(&f); bson_append_cstr(&f, "_id", "nosql"); bson_finish(&f);
            bson_init(&u); bson_append_doc_begin(&u, "$set"); bson_append_datetime(&u, "checkpoint", old_cp); bson_append_doc_end(&u); bson_finish(&u);
            (void)mongo_update_one(c, "sweep_state", &f, &u);
            bson_free(&f); bson_free(&u);
        }
        dbpool_put(c, 0);
    }
    dbpool_fini();
    if (fails) { printf("sweep_test: %d FAILED\n", fails); return 1; }
    puts("sweep_test: all passed");
    return 0;
}
