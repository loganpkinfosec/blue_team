/* dbpool_test.c — pool behaviour + mongo_find_ex against live mongo (credentials as mongo_test.c; SKIP if down). */
#include "dbpool.h"
#include <stdio.h>
#include <pthread.h>
#include <time.h>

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

static long ms_since(const struct timespec *t0) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) * 1000 + (t.tv_nsec - t0->tv_nsec) / 1000000;
}

static int one_cb(const uint8_t *d, size_t l, void *ud) {
    bson_iter it; int *flags = ud;
    if (bson_find(d, l, "a", &it) == 1) *flags |= 1;
    if (bson_find(d, l, "b", &it) == 1) *flags |= 2;
    return 0;
}

static void *worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 50; i++) {
        mongo_conn *c = dbpool_get(5000);
        if (!c) { fails++; return NULL; }
        int fl = 0, rc = mongo_find(c, "dbpool_test_tmp", NULL, NULL, 1, one_cb, &fl);
        if (rc) fails++;
        dbpool_put(c, rc != 0);
    }
    return NULL;
}

int main(void) {
    if (load_conf()) { puts("dbpool_test: SKIP (no conf)"); return 0; }
    mongo_cfg cfg = { host, port, user, pass, authdb, dbn, 2000 };

    /* mongo down: init succeeds, get returns NULL */
    mongo_cfg bad = cfg; bad.port = 1;
    CHECK(dbpool_init(&bad, 2) == 0);
    CHECK(dbpool_get(200) == NULL);
    dbpool_fini();

    CHECK(dbpool_init(&cfg, 2) == 0);
    CHECK(dbpool_init(&cfg, 2) == -EBUSY);
    mongo_conn *a = dbpool_get(2000);
    if (!a) { puts("dbpool_test: SKIP (mongo unreachable)"); dbpool_fini(); return 0; }
    mongo_conn *b = dbpool_get(2000);
    CHECK(b && b != a);
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(dbpool_get(150) == NULL);   /* exhausted: times out */
    long el = ms_since(&t0); CHECK(el >= 140 && el < 1000);
    dbpool_put(b, 0);
    mongo_conn *b2 = dbpool_get(100); CHECK(b2 == b);   /* reused, not reconnected */

    /* find_ex: projection and maxTimeMS */
    bson_t d; bson_init(&d); bson_append_int32(&d, "a", 1); bson_append_int32(&d, "b", 2); bson_finish(&d);
    CHECK(mongo_insert_one(a, "dbpool_test_tmp", &d) == 0); bson_free(&d);
    bson_t pj; bson_init(&pj); bson_append_int32(&pj, "a", 1); bson_append_int32(&pj, "_id", 0); bson_finish(&pj);
    int fl = 0;
    CHECK(mongo_find_ex(a, "dbpool_test_tmp", NULL, NULL, &pj, 1, 5000, one_cb, &fl) == 0 && fl == 1);
    fl = 0; CHECK(mongo_find_ex(a, "dbpool_test_tmp", NULL, NULL, NULL, 1, 0, one_cb, &fl) == 0 && fl == 3);
    CHECK(mongo_find_ex(a, "dbpool_test_tmp", NULL, NULL, NULL, 1, -1, one_cb, &fl) == -EINVAL);
    bson_free(&pj);

    /* broken: closed, next get reconnects */
    dbpool_put(a, 1);
    mongo_conn *a2 = dbpool_get(2000); CHECK(a2 != NULL);
    fl = 0; CHECK(a2 && mongo_find(a2, "dbpool_test_tmp", NULL, NULL, 1, one_cb, &fl) == 0 && fl == 3);
    dbpool_put(b2, 0); dbpool_put(a2, 0);

    pthread_t t[8];
    for (int i = 0; i < 8; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < 8; i++) pthread_join(t[i], NULL);

    /* cleanup throwaway collection */
    mongo_conn *c = dbpool_get(2000);
    if (c) {
        bson_t cmd; bson_init(&cmd); bson_append_cstr(&cmd, "drop", "dbpool_test_tmp"); bson_finish(&cmd);
        buf_t rep = {0}; mongo_command(c, &cmd, &rep); buf_free(&rep); bson_free(&cmd);
        dbpool_put(c, 0);
    }
    dbpool_fini();
    if (fails) { fprintf(stderr, "dbpool_test: %d FAILED\n", fails); return 1; }
    puts("dbpool_test: ok");
    return 0;
}
