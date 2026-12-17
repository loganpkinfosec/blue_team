/* mongo_test.c — integration test against the docker mongo (scripts/mongo_up.sh).
 * Reads credentials from deploy/siemd.conf (or the path in $SIEM_CONF). Exit 0 and prints SKIP
 * if mongo is unreachable. Uses a throw-away collection and drops it afterwards. */
#include "mongo.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)
#define CHECKRC(call, want) do { int _r = (call); if (_r != (want)) { fprintf(stderr, "FAIL %s:%d: %s => %d (want %d)\n", __FILE__, __LINE__, #call, _r, (int)(want)); fails++; } } while (0)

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

struct cnt { int n; int stop_at; int64_t sum; };
static int count_cb(const uint8_t *d, size_t l, void *ud) {
    struct cnt *c = ud; bson_iter it;
    if (bson_validate(d, l)) return 1;
    if (bson_find(d, l, "seq", &it) == 1) { int64_t v; if (!bson_iter_as_int64(&it, &v)) c->sum += v; }
    c->n++;
    return c->stop_at && c->n >= c->stop_at;
}
struct first { int n; int64_t seqs[8]; };
static int first_cb(const uint8_t *d, size_t l, void *ud) {
    struct first *f = ud; bson_iter it; int64_t v = -1;
    if (bson_find(d, l, "seq", &it) == 1) bson_iter_as_int64(&it, &v);
    if (f->n < 8) f->seqs[f->n] = v;
    f->n++; return 0;
}

int main(void) {
    if (load_conf()) { puts("mongo_test: SKIP (no credentials: run scripts/setup_secrets.sh)"); return 0; }
    mongo_cfg cfg = { host, port, user, pass, authdb, dbn, 3000 };
    mongo_conn *c = NULL;
    int rc = mongo_connect(&cfg, &c);
    if (rc == -ECONNREFUSED || rc == -ETIMEDOUT || rc == -EHOSTUNREACH) {
        printf("mongo_test: SKIP (mongo not reachable at %s:%d: %d; run scripts/mongo_up.sh)\n", host, port, rc); return 0;
    }
    if (rc) { fprintf(stderr, "connect/auth failed: %d\n", rc); return 1; }

    /* auth negatives */
    mongo_cfg bad = cfg; bad.pass = "definitely-not-the-password-123";
    mongo_conn *b = NULL; CHECKRC(mongo_connect(&bad, &b), -EACCES); CHECK(b == NULL);
    bad = cfg; bad.user = "nobody_here"; CHECKRC(mongo_connect(&bad, &b), -EACCES);
    bad = cfg; bad.port = 1; CHECK(mongo_connect(&bad, &b) < 0);

    char coll[48]; snprintf(coll, sizeof coll, "m1test_%d", (int)getpid());
    bson_t k; bson_init(&k); bson_append_int32(&k, "token", 1); CHECK(bson_finish(&k) == 0);
    CHECKRC(mongo_create_index(c, coll, &k, "token_unique", 1), 0);
    CHECKRC(mongo_create_index(c, coll, &k, "token_unique", 1), 0);   /* idempotent */
    bson_free(&k);

    /* insert + duplicate key */
    bson_t d; bson_init(&d);
    uint8_t oid[12]; CHECK(bson_oid_generate(oid) == 0);
    bson_append_oid(&d, "_id", oid);
    bson_append_utf8(&d, "token", "tok-A", 5);
    bson_append_int64(&d, "seq", 1);
    bson_append_datetime(&d, "t", 1700000000000LL);
    bson_append_doc_begin(&d, "body"); bson_append_cstr(&d, "msg", "h\xc3\xa9llo"); bson_append_doc_end(&d);
    CHECK(bson_finish(&d) == 0);
    CHECKRC(mongo_insert_one(c, coll, &d), 0);
    CHECKRC(mongo_insert_one(c, coll, &d), -EEXIST);
    CHECK(mongo_last_code(c) == 11000 && mongo_last_error(c)[0]);
    CHECK(mongo_is_open(c));                       /* server errors must not poison the connection */

    /* find by filter, json */
    bson_t f; bson_init(&f); bson_append_cstr(&f, "token", "tok-A"); CHECK(bson_finish(&f) == 0);
    struct cnt cn = {0};
    CHECKRC(mongo_find(c, coll, &f, NULL, 0, count_cb, &cn), 0);
    CHECK(cn.n == 1 && cn.sum == 1);
    bson_free(&f);

    /* bulk: 400 docs of ~4 KiB => several getMore batches */
    char big[4096]; memset(big, 'x', sizeof big);
    for (int i = 2; i <= 401; i++) {
        bson_t e; bson_init(&e);
        char tk[24]; snprintf(tk, sizeof tk, "tok-%d", i);
        bson_append_cstr(&e, "token", tk);
        bson_append_int32(&e, "seq", i);
        bson_append_utf8(&e, "pad", big, sizeof big);
        CHECK(bson_finish(&e) == 0);
        CHECKRC(mongo_insert_one(c, coll, &e), 0);
        bson_free(&e);
    }
    cn = (struct cnt){0};
    CHECKRC(mongo_find(c, coll, NULL, NULL, 0, count_cb, &cn), 0);
    CHECK(cn.n == 401);
    cn = (struct cnt){0};
    CHECKRC(mongo_find(c, coll, NULL, NULL, 250, count_cb, &cn), 0);
    CHECK(cn.n == 250);
    cn = (struct cnt){0}; cn.stop_at = 150;            /* early stop mid-cursor => killCursors */
    CHECKRC(mongo_find(c, coll, NULL, NULL, 0, count_cb, &cn), 0);
    CHECK(cn.n == 150 && mongo_is_open(c));
    bson_t s; bson_init(&s); bson_append_int32(&s, "seq", -1); CHECK(bson_finish(&s) == 0);
    struct first fi = {0};
    CHECKRC(mongo_find(c, coll, NULL, &s, 3, first_cb, &fi), 0);
    CHECK(fi.n == 3 && fi.seqs[0] == 401 && fi.seqs[1] == 400 && fi.seqs[2] == 399);
    bson_free(&s);

    /* update + delete */
    bson_t uf; bson_init(&uf); bson_append_cstr(&uf, "token", "tok-A"); CHECK(bson_finish(&uf) == 0);
    bson_t up; bson_init(&up);
    bson_append_doc_begin(&up, "$inc"); bson_append_int64(&up, "hits", 5); bson_append_doc_end(&up);
    CHECK(bson_finish(&up) == 0);
    CHECKRC(mongo_update_one(c, coll, &uf, &up), 0);
    CHECKRC(mongo_update_one(c, coll, &uf, &up), 0);
    bson_t nf; bson_init(&nf); bson_append_cstr(&nf, "token", "nope"); CHECK(bson_finish(&nf) == 0);
    CHECKRC(mongo_update_one(c, coll, &nf, &up), -ENOENT);
    cn = (struct cnt){0}; CHECKRC(mongo_find(c, coll, &uf, NULL, 1, count_cb, &cn), 0); CHECK(cn.n == 1);
    CHECKRC(mongo_delete_one(c, coll, &uf), 0);
    CHECKRC(mongo_delete_one(c, coll, &uf), -ENOENT);
    bson_free(&uf); bson_free(&up); bson_free(&nf);

    /* 1 MiB document round trip */
    {
        size_t n = 1u << 20; char *p = malloc(n); CHECK(p != NULL);
        if (p) {
            memset(p, 'y', n);
            bson_t e; bson_init(&e); bson_append_cstr(&e, "token", "tok-big"); bson_append_int32(&e, "seq", 9999);
            bson_append_utf8(&e, "raw", p, n); CHECK(bson_finish(&e) == 0);
            CHECKRC(mongo_insert_one(c, coll, &e), 0);
            bson_free(&e); free(p);
        }
    }

    /* raw command + json output + reconnect + validation of args */
    bson_t pc; bson_init(&pc); bson_append_int32(&pc, "ping", 1); CHECK(bson_finish(&pc) == 0);
    buf_t rep = {0};
    CHECKRC(mongo_command(c, &pc, &rep), 0);
    buf_t js = {0}; CHECK(bson_to_json(&js, rep.p, rep.len) == 0); CHECK(buf_append_byte(&js, 0) == 0);
    CHECK(js.p && strstr((char *)js.p, "\"ok\":1") != NULL);
    buf_free(&js);
    bson_free(&pc);
    bson_t bc; bson_init(&bc); bson_append_int32(&bc, "noSuchCommand", 1); CHECK(bson_finish(&bc) == 0);
    CHECKRC(mongo_command(c, &bc, &rep), -EIO); CHECK(mongo_last_code(c) == 59 && mongo_is_open(c));
    bson_free(&bc); buf_free(&rep);
    CHECKRC(mongo_reconnect(c), 0);
    cn = (struct cnt){0}; CHECKRC(mongo_find(c, coll, NULL, NULL, 0, count_cb, &cn), 0); CHECK(cn.n == 401);  /* 400 + big - A */
    CHECKRC(mongo_find(c, "bad$coll", NULL, NULL, 0, count_cb, &cn), -EINVAL);
    bson_t unf; bson_init(&unf);
    CHECKRC(mongo_insert_one(c, coll, &unf), -EINVAL);   /* unfinished doc rejected */
    bson_free(&unf);

    /* mongo_insert_many: n=1, n=1000, and a duplicate _id in the middle (ordered:false keeps the rest) */
    {
        char mc[64]; snprintf(mc, sizeof mc, "%s_many", coll);
        static bson_t md[1000]; const bson_t *mp[1000];
        for (int i = 0; i < 1000; i++) {
            bson_init(&md[i]); bson_append_int32(&md[i], "_id", i); bson_append_int32(&md[i], "seq", i);
            CHECK(bson_finish(&md[i]) == 0); mp[i] = &md[i];
        }
        CHECKRC(mongo_insert_many(c, mc, mp, 1), 0);
        CHECKRC(mongo_insert_many(c, mc, mp + 1, 999), 0);
        cn = (struct cnt){0}; CHECKRC(mongo_find(c, mc, NULL, NULL, 0, count_cb, &cn), 0); CHECK(cn.n == 1000);
        bson_t dup; bson_init(&dup); bson_append_int32(&dup, "_id", 500); CHECK(bson_finish(&dup) == 0);
        bson_t nw1, nw2; bson_init(&nw1); bson_append_int32(&nw1, "_id", 2000); CHECK(bson_finish(&nw1) == 0);
        bson_init(&nw2); bson_append_int32(&nw2, "_id", 2001); CHECK(bson_finish(&nw2) == 0);
        const bson_t *dp[3] = { &nw1, &dup, &nw2 };
        CHECKRC(mongo_insert_many(c, mc, dp, 3), -EEXIST);
        CHECK(mongo_is_open(c));
        cn = (struct cnt){0}; CHECKRC(mongo_find(c, mc, NULL, NULL, 0, count_cb, &cn), 0); CHECK(cn.n == 1002);
        CHECKRC(mongo_insert_many(c, mc, NULL, 0), 0);
        bson_free(&dup); bson_free(&nw1); bson_free(&nw2);
        for (int i = 0; i < 1000; i++) bson_free(&md[i]);
        bson_t dm; bson_init(&dm); bson_append_cstr(&dm, "drop", mc); CHECK(bson_finish(&dm) == 0);
        buf_t rm = {0}; CHECKRC(mongo_command(c, &dm, &rm), 0); buf_free(&rm); bson_free(&dm);
    }

    /* cleanup: drop the collection */
    bson_t dr; bson_init(&dr); bson_append_cstr(&dr, "drop", coll); CHECK(bson_finish(&dr) == 0);
    buf_t r2 = {0}; CHECKRC(mongo_command(c, &dr, &r2), 0); buf_free(&r2); bson_free(&dr);
    bson_free(&d);
    mongo_close(c);
    if (fails) { fprintf(stderr, "mongo_test: %d FAILED\n", fails); return 1; }
    puts("mongo_test: all passed");
    return 0;
}
