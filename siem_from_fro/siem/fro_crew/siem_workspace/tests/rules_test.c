/* rules_test.c — snapshot publish/acquire/release refcount and swap; D36 term validation and present/absent evaluation
 * (scan_match); legacy simple/hex + basic loading from live mongo (SKIP if unavailable). OWNER: crew-1. */
#include "config.h"
#include "rules.h"
#include "scan.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

typedef struct { const char *pat; int rule, absent; } T;

/* Webhook ids (sorted); W[2] is never listed by any rule. */
static const uint8_t W[3][12] = { { [11] = 1 }, { [11] = 2 }, { [11] = 3 } };

/* One snapshot from a term list; srcm[r] = bitmask over W[0..1] of rule r's sources (NULL = both). */
static int publish_terms(const T *t, int nt, int nr, const unsigned *srcm) {
    ac_rule r[64];
    char err[96];
    ac_automaton *a = NULL;
    rule_meta *m = calloc((size_t)nr, sizeof *m);
    rule_term *tt = calloc((size_t)nt, sizeof *tt);
    uint8_t (*src)[12] = calloc((size_t)nr * 2, sizeof *src);
    if (!m || !tt || !src || nt > 64) return -1;
    uint32_t ns = 0;
    for (int k = 0; k < nr; k++) {
        unsigned mk = srcm ? srcm[k] : 3u;
        m[k].src_off = ns;
        for (int w = 0; w < 2; w++) if (mk & (1u << w)) memcpy(src[ns++], W[w], 12);
        m[k].nsrc = (uint16_t)(ns - m[k].src_off);
    }
    for (int i = 0; i < nt; i++) {
        if (rules_compile(0, t[i].pat, strlen(t[i].pat), &r[i], err, sizeof err) != 0) return -1;
        tt[i] = (rule_term){ t[i].rule, (uint8_t)t[i].absent };
    }
    for (int k = 0; k < nr; k++) { m[k].mode = RULE_BASIC; snprintf(m[k].name, sizeof m[k].name, "r%d", k); }
    int rc = ac_build(r, nt, &a);
    for (int i = 0; i < nt; i++) ac_rule_free(&r[i]);
    return rc ? rc : rules_publish(a, m, nr, tt, nt, src);
}

static int publish_one(const char *pat, const char *name) {
    T t = { pat, 0, 0 };
    if (publish_terms(&t, 1, 1, NULL) != 0) return -1;
    rules_snap *s = rules_acquire();
    snprintf(s->meta[0].name, sizeof s->meta[0].name, "%s", name);
    rules_release(s);
    return 0;
}

/* 1 if rule fires on body from webhook woid (its offset into *off), else 0. */
static int fires(const uint8_t *woid, const char *body, int rule, size_t *off) {
    int r[64];
    size_t o[64];
    int n = scan_match(woid, (const uint8_t *)body, strlen(body), r, o, 64);
    for (int i = 0; i < n; i++) if (r[i] == rule) { if (off) *off = o[i]; return 1; }
    return 0;
}

static int hit(int i, size_t s, void *ud) { (void)i; (void)s; (*(int *)ud)++; return 0; }

static int check_terms(const char *const *p, int np, const char *const *a, int na, char *err, size_t errn) {
    str_t ps[20], as[20];
    for (int i = 0; i < np; i++) ps[i] = str_from_cstr(p[i]);
    for (int i = 0; i < na; i++) as[i] = str_from_cstr(a[i]);
    return rules_terms_check(ps, np, as, na, err, errn);
}

static void validation(void) {
    char err[160];
    const char *ok[] = { "abc", "{ 41 42 }", "a?c", "\\?x" }, *many[17], *bad[] = { "" }, *wild[] = { "???" };
    const char *hex[] = { "{ 4G }" }, *open[] = { "{ 41" };
    for (int i = 0; i < 17; i++) many[i] = "abc";
    CHECK(check_terms(ok, 4, ok, 4, err, sizeof err) == 0);
    CHECK(check_terms(ok, 1, NULL, 0, err, sizeof err) == 0);
    CHECK(check_terms(NULL, 0, ok, 1, err, sizeof err) == -EINVAL && strstr(err, "present"));   /* absent-only */
    CHECK(check_terms(many, 17, NULL, 0, err, sizeof err) == -EINVAL);
    CHECK(check_terms(ok, 1, many, 17, err, sizeof err) == -EINVAL);
    CHECK(check_terms(many, 16, many, 16, err, sizeof err) == 0);                                  /* 32 terms total ok */
    CHECK(check_terms(ok, 2, bad, 1, err, sizeof err) == -EINVAL && strstr(err, "absent[0]"));     /* empty term */
    CHECK(check_terms(wild, 1, NULL, 0, err, sizeof err) == -EINVAL && strstr(err, "present[0]") && strstr(err, "literal"));
    CHECK(check_terms(ok, 1, hex, 1, err, sizeof err) == -EINVAL && strstr(err, "absent[0]"));
    CHECK(check_terms(open, 1, NULL, 0, err, sizeof err) == -EINVAL);
    static char big[RULE_TERM_MAX_B + 2];
    memset(big, 'a', RULE_TERM_MAX_B + 1);
    const char *bigp[] = { big };
    CHECK(check_terms(bigp, 1, NULL, 0, err, sizeof err) == -EINVAL);                             /* 1025 B */
    big[RULE_TERM_MAX_B] = 0;
    CHECK(check_terms(bigp, 1, NULL, 0, err, sizeof err) == 0);                                   /* 1024 B */
    str_t nul = { "a\0b", 3 };
    CHECK(rules_terms_check(&nul, 1, NULL, 0, err, sizeof err) == -EINVAL);
}

static void evaluation(void) {
    const T t[] = {
        { "abc", 0, 0 },                                         /* r0: legacy-shaped, present only */
        { "foo", 1, 0 }, { "bar", 1, 0 }, { "evil", 1, 1 },      /* r1: foo OR bar, NOT evil */
        { "x?z", 2, 0 }, { "{ 41 42 }", 2, 1 },                  /* r2: wildcard present, hex absent */
        { "cat", 3, 0 },                                         /* r3: webhook W[1] only */
        { "ab", 4, 0 }, { "abcd", 4, 1 },                        /* r4: absent overlaps (extends) present */
    };
    unsigned srcm[5] = { 3, 3, 3, 2, 3 };
    size_t off = 99;
    CHECK(publish_terms(t, (int)SIEM_ARRAY_LEN(t), 5, srcm) == 0);
    CHECK(fires(W[0], "zzabczz", 0, &off) && off == 2);
    CHECK(fires(W[0], "--foo--", 1, &off) && off == 2);
    CHECK(fires(W[0], "bar..foo", 1, &off) && off == 0);              /* multiple present: first offset */
    CHECK(fires(W[0], "foo..bar", 1, &off) && off == 0);
    CHECK(!fires(W[0], "evil foo", 1, NULL));                          /* absent before present */
    CHECK(!fires(W[0], "foo evil", 1, NULL));                          /* absent after present */
    CHECK(!fires(W[0], "evil", 1, NULL));                              /* absent only */
    CHECK(fires(W[0], "foo", 1, NULL));                                /* per-event state resets */
    CHECK(fires(W[0], "xyz", 2, &off) && off == 0);
    CHECK(fires(W[0], "x?z", 2, NULL));
    CHECK(!fires(W[0], "xyzAB", 2, NULL));
    CHECK(!fires(W[0], "cat", 3, NULL) && fires(W[1], "cat", 3, NULL));   /* D49 source scope */
    CHECK(fires(W[0], "ab", 4, NULL) && !fires(W[0], "abcd", 4, NULL));
    CHECK(fires(W[0], "abc foo xyz", 0, NULL) && fires(W[0], "abc foo xyz", 1, NULL) &&
          fires(W[0], "abc foo xyz", 2, NULL) && fires(W[0], "abc foo xyz", 4, NULL));   /* several rules, one event */
    CHECK(!fires(W[0], "nothing here", 0, NULL) && !fires(W[0], "", 1, NULL));
    for (int r = 0; r < 5; r++) CHECK(!fires(W[2], "abc foo xyz cat ab", r, NULL));   /* unlisted webhook: nothing */
    rules_fini();
}

typedef struct { int en, n; uint8_t first[12]; } drop_st;
static int drop_cb(const uint8_t *d, size_t l, void *ud) {
    drop_st *s = ud;
    bson_iter it;
    const uint8_t *a;
    size_t an;
    if (bson_find(d, l, "enabled", &it) == 1) (void)bson_iter_bool(&it, &s->en);
    if (bson_find(d, l, "sources", &it) == 1 && bson_iter_doc(&it, &a, &an) == 0) {
        uint8_t o[RULE_SOURCES_MAX][12];
        int k = rules_sources_from_bson(a, an, o);
        s->n = k > 0 ? k : 0;
        if (k > 0) memcpy(s->first, o[0], 12);
    }
    return 0;
}

typedef struct { int n, cats; drop_st d; } mig_st;
static int mig_st_cb(const uint8_t *d, size_t l, void *ud) {
    mig_st *s = ud;
    bson_iter it;
    s->n++;
    s->cats += bson_find(d, l, "categories", &it) == 1;
    return drop_cb(d, l, &s->d);
}
static mig_st mig_get(mongo_conn *c, const char *coll, const uint8_t *id) {   /* id NULL = whole collection */
    mig_st s = { 0, 0, { -1, -1, { 0 } } };
    bson_t f;
    bson_init(&f);
    if (id) bson_append_oid(&f, "_id", id);
    CHECK(bson_finish(&f) == 0 && mongo_find(c, coll, &f, NULL, 0, mig_st_cb, &s) == 0);
    bson_free(&f);
    return s;
}
static void mig_rule(mongo_conn *c, const char *coll, const uint8_t id[12], const char *cat, const uint8_t *src) {
    bson_t b;
    bson_init(&b);
    bson_append_oid(&b, "_id", id);
    bson_append_cstr(&b, "name", "migtest");
    bson_append_array_begin(&b, "categories"); if (cat) bson_append_cstr(&b, "0", cat); bson_append_array_end(&b);
    if (src) rules_sources_append(&b, "sources", (const uint8_t (*)[12])src, 1);
    bson_append_bool(&b, "enabled", 1);
    CHECK(bson_finish(&b) == 0 && mongo_insert_one(c, coll, &b) == 0);
    bson_free(&b);
}

/* D49 migration on private collections: originals backed up unchanged before the rewrite; rerun idempotent; a failed
 * backup rewrites nothing. */
static void migrate_live(mongo_conn *c, const char *tag) {
    char rc_[64], hc[64], bc[64];
    snprintf(rc_, sizeof rc_, "%s_rules", tag);
    snprintf(hc, sizeof hc, "%s_hooks", tag);
    snprintf(bc, sizeof bc, "%s_backup", tag);
    uint8_t h1[12], h2[12], r1[12], r2[12], r3[12], r4[12];
    CHECK(bson_oid_generate(h1) == 0 && bson_oid_generate(h2) == 0 && bson_oid_generate(r1) == 0 &&
          bson_oid_generate(r2) == 0 && bson_oid_generate(r3) == 0 && bson_oid_generate(r4) == 0);
    const char *hcat[2] = { "network", "endpoint" };
    for (int i = 0; i < 2; i++) {
        bson_t b;
        bson_init(&b); bson_append_oid(&b, "_id", i ? h2 : h1); bson_append_cstr(&b, "category", hcat[i]);
        CHECK(bson_finish(&b) == 0 && mongo_insert_one(c, hc, &b) == 0);
        bson_free(&b);
    }
    mig_rule(c, rc_, r1, "network", NULL);   /* → [h1] */
    mig_rule(c, rc_, r2, NULL, NULL);        /* no categories → every webhook */
    mig_rule(c, rc_, r3, "network", h2);     /* already migrated: left alone, not backed up */
    CHECK(rules_migrate_sources_in(c, rc_, hc, bc) == 0);
    mig_st s = mig_get(c, rc_, r1);
    CHECK(s.n == 1 && s.cats == 0 && s.d.n == 1 && !memcmp(s.d.first, h1, 12));
    s = mig_get(c, rc_, r2);
    CHECK(s.n == 1 && s.cats == 0 && s.d.n == 2);
    s = mig_get(c, rc_, r3);
    CHECK(s.n == 1 && s.cats == 1 && s.d.n == 1 && !memcmp(s.d.first, h2, 12));
    s = mig_get(c, bc, r1);
    CHECK(s.n == 1 && s.cats == 1 && s.d.n == -1 && s.d.en == 1);   /* the original, unchanged */
    CHECK(mig_get(c, bc, NULL).n == 2 && mig_get(c, bc, r3).n == 0);
    CHECK(rules_migrate_sources_in(c, rc_, hc, bc) == 0 && mig_get(c, bc, NULL).n == 2);   /* idempotent */
    mig_rule(c, rc_, r4, "endpoint", NULL);
    CHECK(rules_migrate_sources_in(c, rc_, hc, "system.nope") != 0);   /* backup refused by the server */
    s = mig_get(c, rc_, r4);
    CHECK(s.n == 1 && s.cats == 1 && s.d.n == -1);                     /* so not rewritten */
    CHECK(rules_migrate_sources_in(c, rc_, hc, bc) == 0 && mig_get(c, bc, NULL).n == 3);
    s = mig_get(c, rc_, r4);
    CHECK(s.cats == 0 && s.d.n == 1 && !memcmp(s.d.first, h2, 12));
    const char *drop[3] = { rc_, hc, bc };
    for (int i = 0; i < 3; i++) {
        bson_t cmd;
        buf_t reply = { 0 };
        bson_init(&cmd); bson_append_cstr(&cmd, "drop", drop[i]);
        CHECK(bson_finish(&cmd) == 0 && mongo_command(c, &cmd, &reply) == 0);
        bson_free(&cmd);
        buf_free(&reply);
    }
}

/* Legacy simple/hex docs load as present=[pattern]; basic docs load; a bad basic doc is skipped. Live mongo. */
static void loading(void) {
    siem_config cfg;
    int line = 0;
    const char *path = getenv("SIEM_CONF");
    config_defaults(&cfg);
    if (config_load(path ? path : "deploy/siemd.conf", &cfg, &line) != 0) { puts("rules_test: load SKIP (no conf)"); return; }
    mongo_cfg mc = { cfg.mongo_host, cfg.mongo_port, cfg.mongo_user, cfg.mongo_pass, cfg.mongo_authdb, cfg.mongo_db, 2000 };
    mongo_conn *c = NULL;
    int rc = mongo_connect(&mc, &c);
    config_wipe(&cfg);
    if (rc != 0) { puts("rules_test: load SKIP (mongo unreachable)"); return; }
    char tag[48];
    snprintf(tag, sizeof tag, "rulestest%d", (int)getpid());   /* unique: matches only our bodies */
    char p_simple[64], p_hex[64], p_basic[64], p_not[64];
    snprintf(p_simple, sizeof p_simple, "%s-s", tag);
    snprintf(p_hex, sizeof p_hex, "%s", "");
    for (size_t i = 0; tag[i]; i++) snprintf(p_hex + 3 * i, sizeof p_hex - 3 * i, "%02x ", (unsigned char)tag[i]);   /* tag as hex */
    snprintf(p_basic, sizeof p_basic, "%s-b", tag);
    snprintf(p_not, sizeof p_not, "%s-n", tag);
    struct { const char *mode, *pat; int basic, bad; uint8_t oid[12]; } d[] = {
        { "simple", p_simple, 0, 0, { 0 } }, { "hex", p_hex, 0, 0, { 0 } }, { "basic", p_basic, 1, 0, { 0 } }, { "basic", "???", 1, 1, { 0 } } };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(d); i++) {
        bson_t b;
        CHECK(bson_oid_generate(d[i].oid) == 0);
        bson_init(&b);
        bson_append_oid(&b, "_id", d[i].oid);
        bson_append_cstr(&b, "name", tag);
        bson_append_cstr(&b, "mode", d[i].mode);
        if (!d[i].basic) bson_append_cstr(&b, "pattern", d[i].pat);
        else {
            bson_append_array_begin(&b, "present"); bson_append_cstr(&b, "0", d[i].pat); bson_append_array_end(&b);
            bson_append_array_begin(&b, "absent"); bson_append_cstr(&b, "0", p_not); bson_append_array_end(&b);
        }
        bson_append_array_begin(&b, "sources"); bson_append_oid(&b, "0", W[0]); bson_append_array_end(&b);
        bson_append_bool(&b, "enabled", 1);
        CHECK(bson_finish(&b) == 0 && mongo_insert_one(c, "rules", &b) == 0);
        bson_free(&b);
    }
    CHECK(rules_rebuild(c) == 0);
    rules_snap *s = rules_acquire();
    int idx[4] = { -1, -1, -1, -1 };
    for (int r = 0; s && r < s->n; r++)
        for (int i = 0; i < 4; i++) if (!memcmp(s->meta[r].oid, d[i].oid, 12)) idx[i] = r;
    CHECK(idx[0] >= 0 && idx[1] >= 0 && idx[2] >= 0 && idx[3] < 0);
    CHECK(idx[0] >= 0 && s->meta[idx[0]].mode == RULE_SIMPLE && idx[1] >= 0 && s->meta[idx[1]].mode == RULE_HEX &&
          idx[2] >= 0 && s->meta[idx[2]].mode == RULE_BASIC);
    rules_release(s);
    char body[160];
    snprintf(body, sizeof body, "..%s-s..", tag);
    CHECK(idx[0] >= 0 && fires(W[0], body, idx[0], NULL) && idx[1] >= 0 && fires(W[0], body, idx[1], NULL));
    snprintf(body, sizeof body, "%s-b", tag);
    CHECK(idx[2] >= 0 && fires(W[0], body, idx[2], NULL));
    snprintf(body, sizeof body, "%s-b %s-n", tag, tag);
    CHECK(idx[2] >= 0 && !fires(W[0], body, idx[2], NULL));
    for (size_t i = 0; i < SIEM_ARRAY_LEN(d); i++) {
        bson_t f;
        bson_init(&f); bson_append_oid(&f, "_id", d[i].oid);
        CHECK(bson_finish(&f) == 0 && mongo_delete_one(c, "rules", &f) == 0);
        bson_free(&f);
    }
    /* D49 rules_drop_source: A [X,Y] keeps Y and stays enabled; B [X] → [] and enabled:false. Only our docs hold X. */
    {
        uint8_t X[12], Y[12], ra[12], rb[12];
        CHECK(bson_oid_generate(X) == 0 && bson_oid_generate(Y) == 0 && bson_oid_generate(ra) == 0 && bson_oid_generate(rb) == 0);
        uint8_t sa[2][12], *lo = memcmp(X, Y, 12) < 0 ? X : Y, *hi = lo == X ? Y : X;
        memcpy(sa[0], lo, 12); memcpy(sa[1], hi, 12);
        for (int i = 0; i < 2; i++) {
            bson_t b;
            bson_init(&b); bson_append_oid(&b, "_id", i ? rb : ra); bson_append_cstr(&b, "name", tag);
            bson_append_cstr(&b, "mode", "simple"); bson_append_cstr(&b, "pattern", p_simple);
            if (i) rules_sources_append(&b, "sources", (const uint8_t (*)[12])&X, 1);
            else rules_sources_append(&b, "sources", (const uint8_t (*)[12])sa, 2);
            bson_append_bool(&b, "enabled", 1);
            CHECK(bson_finish(&b) == 0 && mongo_insert_one(c, "rules", &b) == 0);
            bson_free(&b);
        }
        CHECK(rules_drop_source(c, X) == 0);
        for (int i = 0; i < 2; i++) {
            bson_t f;
            drop_st st = { -1, -1, { 0 } };
            bson_init(&f); bson_append_oid(&f, "_id", i ? rb : ra);
            CHECK(bson_finish(&f) == 0 && mongo_find(c, "rules", &f, NULL, 1, drop_cb, &st) == 0);
            if (!i) CHECK(st.en == 1 && st.n == 1 && !memcmp(st.first, Y, 12));
            else CHECK(st.en == 0 && st.n == 0);
            CHECK(mongo_delete_one(c, "rules", &f) == 0);
            bson_free(&f);
        }
    }
    migrate_live(c, tag);
    mongo_close(c);
    rules_fini();
}

/* D49: sources from JSON (POST /api/rules validation) and stored BSON, set lookup, migration choice. No mongo. */
static uint8_t g_src[RULE_SOURCES_MAX][12];
static int src_json(const char *js) {
    json_doc *d = NULL;
    if (json_parse(js, strlen(js), &d) != 0) return -999;
    int r = rules_sources_from_json(json_root(d), g_src);
    json_free(d);
    return r;
}
static void d49(void) {
    static char big[RULE_SOURCES_MAX * 28 + 64];
    CHECK(src_json("[\"000000000000000000000002\",\"000000000000000000000001\",\"000000000000000000000002\"]") == 2);
    CHECK(!memcmp(g_src[0], W[0], 12) && !memcmp(g_src[1], W[1], 12));   /* sorted, deduped */
    CHECK(rules_src_has((const uint8_t (*)[12])g_src, 2, W[1]) && !rules_src_has((const uint8_t (*)[12])g_src, 2, W[2]));
    CHECK(!rules_src_has((const uint8_t (*)[12])g_src, 0, W[0]));
    CHECK(src_json("[]") == -EINVAL);                                    /* empty */
    CHECK(src_json("\"000000000000000000000001\"") == -EINVAL);          /* not an array */
    CHECK(src_json("[\"00000000000000000000001\"]") == -EINVAL);         /* 23 hex */
    CHECK(src_json("[\"00000000000000000000000g\"]") == -EINVAL);        /* bad hex */
    CHECK(src_json("[1]") == -EINVAL && src_json("[null]") == -EINVAL);
    for (int cnt = RULE_SOURCES_MAX; cnt <= RULE_SOURCES_MAX + 1; cnt++) {   /* 256 ok, 257 rejected */
        size_t o = 0;
        big[o++] = '[';
        for (int i = 0; i < cnt; i++) o += (size_t)snprintf(big + o, sizeof big - o, "%s\"%024x\"", i ? "," : "", i);
        snprintf(big + o, sizeof big - o, "]");
        CHECK(src_json(big) == (cnt == RULE_SOURCES_MAX ? RULE_SOURCES_MAX : -EINVAL));
    }
    bson_t b;   /* stored form: an array document of ObjectIds */
    bson_init(&b); bson_append_oid(&b, "0", W[1]); bson_append_oid(&b, "1", W[0]);
    CHECK(bson_finish(&b) == 0 && rules_sources_from_bson(bson_data(&b), bson_len(&b), g_src) == 2 && !memcmp(g_src[0], W[0], 12));
    bson_free(&b);
    bson_init(&b); bson_append_cstr(&b, "0", "000000000000000000000001");
    CHECK(bson_finish(&b) == 0 && rules_sources_from_bson(bson_data(&b), bson_len(&b), g_src) < 1);   /* strings are not ids */
    bson_free(&b);
    bson_init(&b);
    CHECK(bson_finish(&b) == 0 && rules_sources_from_bson(bson_data(&b), bson_len(&b), g_src) < 1);   /* [] */
    bson_free(&b);
    CHECK(rules_sources_from_bson(NULL, 0, g_src) == -EINVAL);                                        /* missing */
    /* migration choice: hooks network, endpoint, network, unknown-category(0) */
    unsigned web = rules_cat_bit("network", 7), ep = rules_cat_bit("endpoint", 8), hb[4] = { web, ep, web, 0 };
    int out[4];
    CHECK(web && ep && web != ep);
    CHECK(rules_migrate_select(0, hb, 4, out) == 4 && out[0] == 0 && out[3] == 3);    /* no categories = every webhook */
    CHECK(rules_migrate_select(web, hb, 4, out) == 2 && out[0] == 0 && out[1] == 2);
    CHECK(rules_migrate_select(web | ep, hb, 4, out) == 3);
    CHECK(rules_migrate_select(ep, hb, 1, out) == 0);                                  /* → [] → disabled */
    CHECK(rules_migrate_select(web, hb, 0, out) == 0);                                 /* no webhooks */
}

int main(void) {
    CHECK(rules_acquire() == NULL && !rules_loaded());
    CHECK(rules_cat_bit("web", 3) != 0 || rules_cat_bit("nope", 4) == 0);
    CHECK(publish_one("abc", "one") == 0);
    uint64_t g1 = rules_gen();
    rules_snap *old = rules_acquire();
    CHECK(old && old->n == 1 && rules_count() == 1 && rules_loaded());
    CHECK(publish_one("{ 41 ?? }", "two") == 0);          /* swap while `old` is still held */
    CHECK(rules_gen() != g1);
    rules_snap *cur = rules_acquire();
    CHECK(cur && cur != old && !strcmp(cur->meta[0].name, "two") && !strcmp(old->meta[0].name, "one"));
    ac_scratch *sc = NULL;
    int n = 0;
    CHECK(ac_scratch_new(old->ac, &sc) == 0);
    CHECK(ac_scan(old->ac, sc, (const uint8_t *)"xxabcxx", 7, hit, &n) == 1 && n == 1);   /* old snapshot still usable */
    ac_scratch_free(sc);
    rules_release(old);                                    /* frees the old one */
    rules_release(cur);
    rules_fini();
    /* D23 hex mode: brace-less (and braced) hex compiles as hex; text is rejected; simple mode stays text */
    { ac_rule r; char err[96]; ac_automaton *a = NULL; int hits = 0;
      CHECK(rules_compile(1, "41 41 ?? 11 42", 14, &r, err, sizeof err) == 0 && r.len == 5);
      CHECK(ac_build(&r, 1, &a) == 0);
      ac_rule_free(&r);
      CHECK(ac_scratch_new(a, &sc) == 0);
      CHECK(ac_scan(a, sc, (const uint8_t *)"zAA\x00\x11" "Bz", 7, hit, &hits) == 1 && hits == 1);
      CHECK(ac_scan(a, sc, (const uint8_t *)"zAA\x00\x12" "Bz", 7, hit, &hits) == 0);
      ac_scratch_free(sc); ac_free(a);
      CHECK(rules_compile(1, "{ 41 ?? }", 9, &r, err, sizeof err) == 0 && r.len == 2); ac_rule_free(&r);
      CHECK(rules_compile(1, "abc", 3, &r, err, sizeof err) != 0);
      CHECK(rules_compile(1, "41 }", 4, &r, err, sizeof err) != 0);
      CHECK(rules_compile(0, "41 41", 5, &r, err, sizeof err) == 0 && r.len == 5); ac_rule_free(&r);
      CHECK(rules_compile(1, " \t{41 42}", 9, &r, err, sizeof err) == 0 && r.len == 2); ac_rule_free(&r);   /* M4-D: ws before { */
      CHECK(rules_compile(1, "?? ??", 5, &r, err, sizeof err) == -EINVAL && strstr(err, "literal"));
      CHECK(rules_compile(1, "{?? ??}", 7, &r, err, sizeof err) == -EINVAL);
      CHECK(rules_compile(0, "???", 3, &r, err, sizeof err) == -EINVAL && strstr(err, "literal"));
      CHECK(rules_compile(0, "a??", 3, &r, err, sizeof err) == 0 && r.len == 3); ac_rule_free(&r); }
    CHECK(rules_acquire() == NULL);
    CHECK(scan_match(W[0], (const uint8_t *)"abc", 3, &n, &(size_t){ 0 }, 1) < 0);   /* no snapshot */
    validation();
    evaluation();
    d49();
    loading();
    scan_stop();   /* drops this thread's scan context (and its snapshot ref) */
    CHECK(rules_acquire() == NULL);
    fprintf(stderr, "rules_test: %d/%d ok\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
