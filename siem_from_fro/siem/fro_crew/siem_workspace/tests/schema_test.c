/* schema_test.c — M15 D68 schema registry (server/src/schema.c, contract include/schema.h). OWNER: crew-1.
 * Runs from the repo root (make -C server test). Uses web/schemas and tests/fixtures/linux_kp read-only, and its own
 * temp dirs under /tmp for everything it writes. Covers: every cond operator, path rules, every validation
 * rejection, detection of every fixture line, reload on mtime (and a rejected reload), concurrent acquire/reload. */
#include "schema.h"
#include "bson.h"
#include "json.h"
#include "jsonbson.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static char g_tmp[64];

static void wfile(const char *dir, const char *name, const char *s) {
    char p[256];
    (void)snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(2); }
    if (fputs(s, f) < 0 || fclose(f) != 0) { perror(p); exit(2); }
}
static void rmrf_files(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    char p[512];
    while ((e = readdir(d)))
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) { (void)snprintf(p, sizeof p, "%s/%s", dir, e->d_name); (void)unlink(p); }
    closedir(d);
    (void)rmdir(dir);
}

/* JSON object text → finished BSON (caller bson_free). 0 on success. */
static int to_bson(const char *s, size_t n, bson_t *d) {
    json_doc *j = NULL;
    if (json_parse(s, n, &j)) return -1;
    const json_val *r = json_root(j);
    if (json_typeof(r) != JSON_OBJ) { json_free(j); return -1; }
    bson_init(d);
    size_t sk = 0;
    int rc = 0;
    for (size_t i = 0; i < json_obj_len(r) && !rc; i++) {
        const json_val *m = json_obj_at(r, i);
        rc = json_to_bson_append(d, m->key, m, &sk);
    }
    if (!rc) rc = bson_finish(d);
    json_free(j);
    if (rc) bson_free(d);
    return rc;
}

/* ---------- a schema with a given detect cond, loaded as the only schema in g_tmp ---------- */
#define HEAD "\"format_version\":1,\"id\":\"t\",\"version\":1,\"os\":\"linux\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"event\""
static int load_cond(const char *cond) {
    char s[8192];
    (void)snprintf(s, sizeof s, "{" HEAD ",\"detect\":%s}", cond);
    wfile(g_tmp, "t.json", s);
    wfile(g_tmp, "index.json", "{\"schemas\":[\"t.json\"]}");
    char err[256];
    if (schema_registry_init(g_tmp, err, sizeof err) != 0) { fprintf(stderr, "init: %s\n", err); return -1; }
    const schema_t *t = schema_acquire_id("t");
    int ok = t != NULL;
    schema_release(t);
    return ok ? 0 : -1;
}

static const char *DOC =
    "{\"event\":\"x\",\"s\":\"abc\",\"n\":5,\"f\":1.5,\"big\":9007199254740992,\"t\":true,\"z\":null,\"e\":\"\","
    "\"a\":[10,\"x\",{\"k\":\"v\"}],\"o\":{\"p\":{\"q\":\"deep\"},\"0\":\"zero\"},\"u\":\"\xc3\xa9t\xc3\xa9\"}";

static bson_t g_doc, g_i32;

static int ev(const char *cond, const uint8_t *b, size_t n) {
    if (load_cond(cond) != 0) { fprintf(stderr, "cond did not load: %s\n", cond); return -1; }
    const schema_t *t = schema_acquire_id("t");
    int r = schema_cond_eval(t, SCHEMA_COND_DETECT, b, n) ? 1 : 0;
    /* detect must agree with the direct eval */
    const schema_t *d = schema_acquire_detect(b, n);
    if ((d != NULL) != (r == 1)) { fprintf(stderr, "detect/eval disagree: %s\n", cond); r = -1; }
    schema_release(d);
    schema_release(t);
    return r;
}
#define EV(c, want) do { int _r = ev(c, bson_data(&g_doc), bson_len(&g_doc)); checks++; \
    if (_r != (want)) { fprintf(stderr, "FAIL %s:%d: %s -> %d, want %d\n", __FILE__, __LINE__, c, _r, want); fails++; } } while (0)

static void test_conds(void) {
    /* exists */
    EV("{\"path\":\"s\",\"exists\":true}", 1);
    EV("{\"path\":\"nope\",\"exists\":true}", 0);
    EV("{\"path\":\"z\",\"exists\":true}", 1);          /* null exists */
    EV("{\"path\":\"nope\",\"exists\":false}", 1);
    EV("{\"path\":\"z\",\"exists\":false}", 0);
    EV("{\"path\":\"a\",\"exists\":true}", 1);
    EV("{\"path\":\"o.p\",\"exists\":true}", 1);
    /* eq: strings byte-exact */
    EV("{\"path\":\"s\",\"eq\":\"abc\"}", 1);
    EV("{\"path\":\"s\",\"eq\":\"ab\"}", 0);
    EV("{\"path\":\"s\",\"eq\":\"abcd\"}", 0);
    EV("{\"path\":\"s\",\"eq\":\"ABC\"}", 0);
    EV("{\"path\":\"e\",\"eq\":\"\"}", 1);
    EV("{\"path\":\"u\",\"eq\":\"\xc3\xa9t\xc3\xa9\"}", 1);
    EV("{\"path\":\"u\",\"eq\":\"\\u00e9t\\u00e9\"}", 1);   /* escapes decode to the same bytes */
    /* eq: numbers as doubles, no cross-type */
    EV("{\"path\":\"n\",\"eq\":5}", 1);
    EV("{\"path\":\"n\",\"eq\":5.0}", 1);
    EV("{\"path\":\"n\",\"eq\":5.5}", 0);
    EV("{\"path\":\"n\",\"eq\":\"5\"}", 0);
    EV("{\"path\":\"f\",\"eq\":1.5}", 1);
    EV("{\"path\":\"big\",\"eq\":9007199254740992}", 1);
    EV("{\"path\":\"big\",\"eq\":9007199254740993}", 1);   /* same nearest double, as in JS */
    EV("{\"path\":\"t\",\"eq\":true}", 1);
    EV("{\"path\":\"t\",\"eq\":false}", 0);
    EV("{\"path\":\"t\",\"eq\":1}", 0);
    EV("{\"path\":\"z\",\"eq\":null}", 1);
    EV("{\"path\":\"nope\",\"eq\":null}", 0);
    EV("{\"path\":\"s\",\"eq\":null}", 0);
    EV("{\"path\":\"a\",\"eq\":10}", 0);                 /* arrays never equal a scalar */
    EV("{\"path\":\"o\",\"eq\":\"zero\"}", 0);
    /* paths */
    EV("{\"path\":\"a.0\",\"eq\":10}", 1);
    EV("{\"path\":\"a.1\",\"eq\":\"x\"}", 1);
    EV("{\"path\":\"a.2.k\",\"eq\":\"v\"}", 1);
    EV("{\"path\":\"a.3\",\"exists\":true}", 0);         /* out of range */
    EV("{\"path\":\"a.length\",\"exists\":true}", 0);    /* non-index on array */
    EV("{\"path\":\"a.k\",\"exists\":true}", 0);
    EV("{\"path\":\"o.p.q\",\"eq\":\"deep\"}", 1);
    EV("{\"path\":\"o.0\",\"eq\":\"zero\"}", 1);         /* digits on an object = literal key */
    EV("{\"path\":\"s.0\",\"exists\":true}", 0);         /* through a string */
    EV("{\"path\":\"z.x\",\"exists\":true}", 0);         /* through null */
    EV("{\"path\":\"constructor\",\"exists\":true}", 0);
    EV("{\"path\":\"__proto__\",\"exists\":true}", 0);
    EV("{\"path\":\"o.p.q.r\",\"exists\":false}", 1);
    /* in */
    EV("{\"path\":\"s\",\"in\":[\"x\",\"abc\"]}", 1);
    EV("{\"path\":\"s\",\"in\":[\"x\",\"y\"]}", 0);
    EV("{\"path\":\"n\",\"in\":[\"5\",6]}", 0);
    EV("{\"path\":\"n\",\"in\":[true,5]}", 1);
    EV("{\"path\":\"z\",\"in\":[1,null]}", 1);
    EV("{\"path\":\"nope\",\"in\":[null]}", 0);
    /* type */
    EV("{\"path\":\"s\",\"type\":\"string\"}", 1);
    EV("{\"path\":\"e\",\"type\":\"string\"}", 1);
    EV("{\"path\":\"n\",\"type\":\"number\"}", 1);
    EV("{\"path\":\"f\",\"type\":\"number\"}", 1);
    EV("{\"path\":\"a\",\"type\":\"array\"}", 1);
    EV("{\"path\":\"o\",\"type\":\"object\"}", 1);
    EV("{\"path\":\"t\",\"type\":\"bool\"}", 1);
    EV("{\"path\":\"z\",\"type\":\"null\"}", 1);
    EV("{\"path\":\"s\",\"type\":\"number\"}", 0);
    EV("{\"path\":\"a\",\"type\":\"object\"}", 0);
    EV("{\"path\":\"o\",\"type\":\"array\"}", 0);
    EV("{\"path\":\"nope\",\"type\":\"null\"}", 0);
    /* all / any / not */
    EV("{\"all\":[{\"path\":\"s\",\"eq\":\"abc\"},{\"path\":\"n\",\"eq\":5}]}", 1);
    EV("{\"all\":[{\"path\":\"s\",\"eq\":\"abc\"},{\"path\":\"n\",\"eq\":6}]}", 0);
    EV("{\"any\":[{\"path\":\"s\",\"eq\":\"x\"},{\"path\":\"n\",\"eq\":6}]}", 0);
    EV("{\"any\":[{\"path\":\"s\",\"eq\":\"x\"},{\"path\":\"n\",\"eq\":5}]}", 1);
    EV("{\"all\":[{\"path\":\"s\",\"exists\":true}]}", 1);
    EV("{\"not\":{\"path\":\"s\",\"eq\":\"abc\"}}", 0);
    EV("{\"not\":{\"path\":\"nope\",\"eq\":1}}", 1);
    EV("{\"not\":{\"not\":{\"path\":\"t\",\"eq\":true}}}", 1);
    EV("{\"any\":[{\"not\":{\"path\":\"a\",\"type\":\"array\"}},{\"all\":[{\"path\":\"a.2.k\",\"in\":[\"v\"]},{\"path\":\"o.0\",\"type\":\"string\"}]}]}", 1);

    /* depth 16 loads and evaluates; depth 17 is rejected (tested in test_reject) */
    char deep[2048] = "", tail[256] = "";
    for (int i = 0; i < 15; i++) { strcat(deep, "{\"not\":"); strcat(tail, "}"); }
    strcat(deep, "{\"path\":\"s\",\"eq\":\"abc\"}"); strcat(deep, tail);
    EV(deep, 0);     /* 15 nots over a true leaf */

    /* int32 and int64 stored numbers */
    {
        int r;
        r = ev("{\"path\":\"i\",\"eq\":7}", bson_data(&g_i32), bson_len(&g_i32)); CHECK(r == 1);
        r = ev("{\"path\":\"i\",\"eq\":7.0}", bson_data(&g_i32), bson_len(&g_i32)); CHECK(r == 1);
        r = ev("{\"path\":\"i\",\"type\":\"number\"}", bson_data(&g_i32), bson_len(&g_i32)); CHECK(r == 1);
        r = ev("{\"path\":\"l\",\"eq\":-3}", bson_data(&g_i32), bson_len(&g_i32)); CHECK(r == 1);
        r = ev("{\"path\":\"l\",\"in\":[\"-3\",-3.0]}", bson_data(&g_i32), bson_len(&g_i32)); CHECK(r == 1);
    }
    /* malformed bodies: every cond false, even a negation */
    {
        uint8_t bad[sizeof(uint8_t) * 4096];
        size_t n = bson_len(&g_doc);
        memcpy(bad, bson_data(&g_doc), n);
        bad[n - 1] = 1;    /* missing terminator */
        CHECK(ev("{\"path\":\"nope\",\"exists\":false}", bad, n) == 0);
        CHECK(ev("{\"not\":{\"path\":\"s\",\"eq\":\"x\"}}", bad, n) == 0);
        memcpy(bad, bson_data(&g_doc), n);
        bad[0] ^= 1;       /* length header off by one */
        CHECK(ev("{\"not\":{\"path\":\"s\",\"eq\":\"x\"}}", bad, n) == 0);
        memcpy(bad, bson_data(&g_doc), n);
        CHECK(ev("{\"path\":\"nope\",\"exists\":false}", bad, n) == 1);
        CHECK(ev("{\"path\":\"nope\",\"exists\":false}", NULL, 0) == 0);
        CHECK(ev("{\"path\":\"nope\",\"exists\":false}", bad, 3) == 0);
        /* corrupt the inner "o" document's length: the top frame still looks fine */
        const uint8_t *p = bson_data(&g_doc);
        size_t off = 0;
        for (size_t i = 4; i + 2 < n; i++) if (p[i] == BSON_T_DOC && p[i + 1] == 'o' && p[i + 2] == 0) { off = i + 3; break; }
        CHECK(off > 0);
        if (off) {
            bad[off] = 0xff;
            CHECK(ev("{\"path\":\"o.p.q\",\"exists\":false}", bad, n) == 0);
        }
    }
    /* out-of-range which / absent conds */
    {
        CHECK(load_cond("{\"path\":\"s\",\"exists\":true}") == 0);
        const schema_t *t = schema_acquire_id("t");
        CHECK(t && schema_cond_eval(t, SCHEMA_COND_DETECT, bson_data(&g_doc), bson_len(&g_doc)));
        CHECK(!schema_cond_eval(t, SCHEMA_COND_EXEC, bson_data(&g_doc), bson_len(&g_doc)));      /* no process */
        CHECK(!schema_cond_eval(t, SCHEMA_COND_COMPLETE, bson_data(&g_doc), bson_len(&g_doc)));
        CHECK(!schema_cond_eval(t, SCHEMA_COND_ACTIVITY0, bson_data(&g_doc), bson_len(&g_doc)));
        CHECK(!schema_cond_eval(t, -1, bson_data(&g_doc), bson_len(&g_doc)));
        CHECK(!schema_cond_eval(NULL, 0, bson_data(&g_doc), bson_len(&g_doc)));
        CHECK(!schema_has_process(t) && schema_process_model(t) == SCHEMA_MODEL_NONE);
        CHECK(schema_path(t, SCHEMA_P_HOST) == NULL && schema_path(t, SCHEMA_P__COUNT) == NULL && schema_path(t, -1) == NULL);
        CHECK(schema_path(t, SCHEMA_P_EVENT_TYPE) && strcmp(schema_path(t, SCHEMA_P_EVENT_TYPE), "event") == 0);
        CHECK(schema_activity_count(t) == 0 && schema_activity_kind(t, 0) == NULL && schema_activity_key(t, 0) == NULL);
        schema_release(t);
        schema_release(NULL);
    }
}

/* ---------- validation rejections: each bad file next to a good one; check() must report exactly 1 ---------- */
static void expect_bad(const char *json, const char *why, int line) {
    wfile(g_tmp, "ok.json", "{" HEAD ",\"id\":\"ok\"}" + 0);   /* placeholder; replaced below */
    char ok[512];
    (void)snprintf(ok, sizeof ok, "{\"format_version\":1,\"id\":\"ok\",\"version\":1,\"os\":\"linux\",\"label\":\"L\","
                                  "\"enabled\":true,\"event_type\":\"event\",\"detect\":{\"path\":\"ok\",\"exists\":true}}");
    wfile(g_tmp, "ok.json", ok);
    wfile(g_tmp, "bad.json", json);
    wfile(g_tmp, "index.json", "{\"schemas\":[\"ok.json\",\"bad.json\"]}");
    static char rep[8192];
    int n = schema_registry_check(g_tmp, rep, sizeof rep);
    checks++;
    if (n != 1 || !strstr(rep, why) || !strstr(rep, "schema ok.json: ok")) {
        fprintf(stderr, "FAIL %s:%d: check -> %d, want 1 with '%s'; report:\n%s", __FILE__, line, n, why, rep);
        fails++;
    }
}
#define BAD(json, why) expect_bad(json, why, __LINE__)
/* A file that must load: check reports 0 bad files. */
static void expect_good(const char *json, int line) {
    wfile(g_tmp, "bad.json", json);
    wfile(g_tmp, "index.json", "{\"schemas\":[\"bad.json\"]}");
    static char rep[8192];
    int n = schema_registry_check(g_tmp, rep, sizeof rep);
    checks++;
    if (n != 0) { fprintf(stderr, "FAIL %s:%d: check -> %d, want 0; report:\n%s", __FILE__, line, n, rep); fails++; }
}
#define GOOD(json) expect_good(json, __LINE__)
/* a schema with HEAD and extra members (must start with ',') */
static const char *mk(const char *extra) {
    static char s[300000];
    (void)snprintf(s, sizeof s, "{" HEAD ",\"detect\":{\"path\":\"e\",\"exists\":true}%s}", extra);
    return s;
}
static const char *mkd(const char *detect) {
    static char s[300000];
    (void)snprintf(s, sizeof s, "{" HEAD ",\"detect\":%s}", detect);
    return s;
}
#define PROC_OK "\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\"},\"node\":{\"key\":\"uuid\"}"

static void test_reject(void) {
    char big[64];
    /* top level */
    BAD("{\"format_version\":2,\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "format_version");
    BAD("{\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "format_version: required");
    BAD("{\"format_version\":\"1\",\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "format_version");
    BAD(mk(",\"color\":\"red\""), "unknown key 'color'");
    BAD("{\"format_version\":1,\"id\":\"Linux\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.id");
    BAD("{\"format_version\":1,\"id\":\"\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.id");
    BAD("{\"format_version\":1,\"id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.id");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":0,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.version");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":1.5,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.version");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":1,\"os\":\"Lin ux\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.os");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":7,\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "schema.label");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":\"yes\",\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}", "enabled");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\"}", "detect: cond must be an object");
    BAD("{\"format_version\":1,\"id\":\"t\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"detect\":{\"path\":\"e\",\"exists\":true}}", "event_type: required");
    BAD(mk(",\"host\":7"), "schema.host: must be a string path");
    BAD(mk(",\"description\":\"\""), "schema.description");
    BAD("[1,2]", "schema: must be an object");
    BAD("{\"format_version\":1,", "not valid JSON");
    BAD("{\"format_version\":1,\"format_version\":1}", "not valid JSON");     /* duplicate key */
    /* conds */
    BAD(mkd("[]"), "cond must be an object");
    BAD(mkd("{}"), "cond needs all, any, not or a string path");
    BAD(mkd("{\"path\":\"a\"}"), "exactly one of");
    BAD(mkd("{\"path\":\"a\",\"eqq\":1}"), "unknown key 'eqq'");
    BAD(mkd("{\"path\":\"a\",\"eq\":1,\"in\":[1]}"), "exactly one of");
    BAD(mkd("{\"path\":7,\"eq\":1}"), "string path");
    BAD(mkd("{\"all\":[],\"any\":[]}"), "must be the only key");
    BAD(mkd("{\"all\":[]}"), "array of 1..256 conds");
    BAD(mkd("{\"any\":{\"path\":\"a\",\"eq\":1}}"), "array of 1..256 conds");
    BAD(mkd("{\"not\":[{\"path\":\"a\",\"eq\":1}]}"), "cond must be an object");
    BAD(mkd("{\"not\":{\"path\":\"a\",\"eq\":1},\"path\":\"a\"}"), "'not' must be the only key");
    BAD(mkd("{\"path\":\"a\",\"in\":[]}"), "array of 1..256 values");
    BAD(mkd("{\"path\":\"a\",\"in\":\"x\"}"), "array of 1..256 values");
    BAD(mkd("{\"path\":\"a\",\"eq\":[1]}"), "value must be a string, number, bool or null");
    BAD(mkd("{\"path\":\"a\",\"eq\":{}}"), "value must be a string, number, bool or null");
    BAD(mkd("{\"path\":\"a\",\"in\":[1,[2]]}"), "in[1]: value must be");
    BAD(mkd("{\"path\":\"a\",\"eq\":\"x\\u0000y\"}"), "has NUL");
    BAD(mkd("{\"path\":\"a\",\"type\":\"int\"}"), "type: must be");
    BAD(mkd("{\"path\":\"a\",\"type\":1}"), "type: must be");
    BAD(mkd("{\"path\":\"a\",\"exists\":\"yes\"}"), "exists: must be a bool");
    {   /* 257 in-list values; 257 any children; depth 17 */
        static char s[16384];
        strcpy(s, "{\"path\":\"a\",\"in\":[");
        for (int i = 0; i < 257; i++) { (void)snprintf(big, sizeof big, "%s%d", i ? "," : "", i); strcat(s, big); }
        strcat(s, "]}");
        BAD(mkd(s), "array of 1..256 values");
        s[strlen(s) - 6] = 0;                  /* drop ",256]}" → 256 values: loads */
        strcat(s, "]}");
        CHECK(load_cond(s) == 0);
        strcpy(s, "{\"any\":[");
        for (int i = 0; i < 257; i++) strcat(s, i ? ",{\"path\":\"a\",\"eq\":1}" : "{\"path\":\"a\",\"eq\":1}");
        strcat(s, "]}");
        BAD(mkd(s), "array of 1..256 conds");
        char deep[2048] = "", tail[256] = "";
        for (int i = 0; i < 16; i++) { strcat(deep, "{\"not\":"); strcat(tail, "}"); }
        strcat(deep, "{\"path\":\"s\",\"eq\":\"abc\"}"); strcat(deep, tail);
        BAD(mkd(deep), "nested deeper than 16");
        deep[0] = 0; tail[0] = 0;
        for (int i = 0; i < 15; i++) { strcat(deep, "{\"all\":["); strcat(tail, "]}"); }
        strcat(deep, "{\"path\":\"s\",\"eq\":\"abc\"}"); strcat(deep, tail);
        CHECK(load_cond(deep) == 0);            /* depth 16 */
        /* > 4096 cond nodes: 17 activity entries can't do it (max 16), so 16 x any[256] */
        static char act[300000];
        strcpy(act, ",\"activity\":[");
        for (int k = 0; k < 16; k++) {
            (void)snprintf(big, sizeof big, "%s{\"kind\":\"k%d\",\"key\":\"u\",\"match\":{\"any\":[", k ? "," : "", k);
            strcat(act, big);
            for (int i = 0; i < 256; i++) strcat(act, i ? ",{\"path\":\"a\",\"eq\":1}" : "{\"path\":\"a\",\"eq\":1}");
            strcat(act, "]}}");
        }
        strcat(act, "]");
        BAD(mk(act), "more than 4096 cond nodes");
    }
    /* paths */
    BAD(mkd("{\"path\":\"\",\"exists\":true}"), "path must be 1..256 bytes");
    BAD(mkd("{\"path\":\"a..b\",\"exists\":true}"), "empty path segment");
    BAD(mkd("{\"path\":\".a\",\"exists\":true}"), "empty path segment");
    BAD(mkd("{\"path\":\"a.\",\"exists\":true}"), "empty path segment");
    BAD(mkd("{\"path\":\"$where\",\"exists\":true}"), "starts with '$'");
    BAD(mkd("{\"path\":\"a.$b\",\"exists\":true}"), "starts with '$'");
    BAD(mkd("{\"path\":\"a.01\",\"exists\":true}"), "bad array index");
    BAD(mkd("{\"path\":\"a.1234567890\",\"exists\":true}"), "bad array index");
    BAD(mkd("{\"path\":\"a\\u0001b\",\"exists\":true}"), "control byte");
    BAD(mkd("{\"path\":\"a\\u0000b\",\"exists\":true}"), "path must be 1..256 bytes");
    BAD(mkd("{\"path\":\"a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q\",\"exists\":true}"), "more than 16 segments");
    CHECK(load_cond("{\"path\":\"a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p\",\"exists\":true}") == 0);
    {
        char p[400], s[600];
        memset(p, 'a', 257); p[257] = 0;
        (void)snprintf(s, sizeof s, "{\"path\":\"%s\",\"exists\":true}", p);
        BAD(mkd(s), "path must be 1..256 bytes");
        p[256] = 0;
        (void)snprintf(s, sizeof s, "{\"path\":\"%s\",\"exists\":true}", p);
        CHECK(load_cond(s) == 0);
    }
    /* process */
    BAD(mk(",\"process\":{\"model\":\"tree\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"node\":{\"key\":\"u\"}}"), "process.model");
    BAD(mk(",\"process\":{\"exec_match\":{\"path\":\"e\",\"eq\":1},\"node\":{\"key\":\"u\"}}"), "process.model: required");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"node\":{\"key\":\"u\"},\"chain\":{\"path\":\"t\"}}"), "process.exec_match: cond must be an object");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"node\":{\"key\":\"u\"}}"), "process.chain: required");
    BAD(mk(",\"process\":{\"model\":\"parent_link\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"node\":{\"key\":\"u\"}}"), "process.parent_link: required");
    BAD(mk(",\"process\":{\"model\":\"parent_link\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"node\":{\"key\":\"u\"},\"parent_link\":{\"key\":\"u\"}}"), "parent_key: required");
    BAD(mk(",\"process\":{" PROC_OK ",\"extra\":1}"), "process: unknown key 'extra'");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\"},\"node\":{\"pid\":\"pid\"}}"), "process.node.key: required");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\"},\"node\":{\"key\":\"u\",\"color\":\"c\"}}"), "process.node: unknown key 'color'");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\",\"order\":\"up\"},\"node\":{\"key\":\"u\"}}"), "process.chain.order");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{},\"node\":{\"key\":\"u\"}}"), "process.chain.path: required");
    BAD(mk(",\"process\":{" PROC_OK ",\"parts\":{\"index\":\"part\"}}"), "process.parts.group: required");
    BAD(mk(",\"process\":{" PROC_OK ",\"parts\":{\"group\":\"seq\",\"complete\":7}}"), "process.parts.complete: cond must be an object");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"time_unit\":\"min\"}}"), "process.exec.time_unit");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"argv\":{\"path\":\"argv\",\"join\":\"x\"}}}"), "process.exec.argv.join");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"argv\":{\"index\":\"i\"}}}"), "process.exec.argv.path: required");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_detail\":[\"a\",\"a\"]}}"), "duplicate path");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_detail\":\"a\"}}"), "result_detail: must be an array");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"when\":\"a\"}}"), "process.exec: unknown key 'when'");
    /* format v1 additions (M15-G): chain.root_reached, exec.exec_argv, activity[i].time_unit */
    GOOD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\",\"root_reached\":\"root_reached\"},\"node\":{\"key\":\"uuid\"},\"exec\":{\"argv\":{\"path\":\"argv\",\"index\":\"argv_i\",\"join\":\"continue_last\"},\"exec_argv\":{\"path\":\"exec_argv\",\"index\":\"exec_argv_i\",\"join\":\"continue_last\"}}},\"activity\":[{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\",\"time\":\"t\",\"time_unit\":\"us\"}]"));
    GOOD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"exec_argv\":null}}"));
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\",\"root_reached\":7},\"node\":{\"key\":\"u\"}}"), "process.chain.root_reached");
    BAD(mk(",\"process\":{\"model\":\"chain\",\"exec_match\":{\"path\":\"e\",\"eq\":1},\"chain\":{\"path\":\"tree\",\"root_reached\":\"a..b\"},\"node\":{\"key\":\"u\"}}"), "process.chain.root_reached");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"exec_argv\":{\"index\":\"i\"}}}"), "process.exec.exec_argv.path: required");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"exec_argv\":{\"path\":\"a\",\"join\":\"x\"}}}"), "process.exec.exec_argv.join: not an allowed value");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"exec_argv\":{\"path\":\"a\",\"sep\":\" \"}}}"), "process.exec.exec_argv: unknown key 'sep'");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"exec_argv\":\"a\"}}"), "process.exec.exec_argv: must be an object");
    /* exec.result_image (M16-S): an optional path, e.g. the started line's "exe" */
    GOOD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result\":\"started\",\"result_image\":\"exe\"}}"));
    GOOD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":\"result.image\"}}"));
    GOOD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":null}}"));
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":7}}"), "process.exec.result_image");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":[\"exe\"]}}"), "process.exec.result_image");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":{\"path\":\"exe\"}}}"), "process.exec.result_image");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":\"\"}}"), "process.exec.result_image: path must be 1..256 bytes");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":\"a..b\"}}"), "process.exec.result_image");
    BAD(mk(",\"process\":{" PROC_OK ",\"exec\":{\"result_images\":\"exe\"}}"), "process.exec: unknown key 'result_images'");
    BAD(mk(",\"process\":{" PROC_OK ",\"result_image\":\"exe\"}"), "process: unknown key 'result_image'");
    {
        char lp[258], js[600];   /* 256 bytes is the limit: accepted; 257: refused */
        memset(lp, 'a', 257); lp[257] = 0;
        (void)snprintf(js, sizeof js, ",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":\"%s\"}}", lp);
        BAD(mk(js), "process.exec.result_image: path must be 1..256 bytes");
        lp[256] = 0;
        (void)snprintf(js, sizeof js, ",\"process\":{" PROC_OK ",\"exec\":{\"result_image\":\"%s\"}}", lp);
        GOOD(mk(js));
    }
    BAD(mk(",\"activity\":[{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\",\"time_unit\":\"min\"}]"), "activity[0].time_unit: not an allowed value");
    BAD(mk(",\"activity\":[{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\",\"time_unit\":1}]"), "activity[0].time_unit: not an allowed value");
    BAD(mk(",\"process\":7"), "process: must be an object");
    /* activity */
    BAD(mk(",\"activity\":[{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\"},{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":2},\"key\":\"u\"}]"), "duplicate kind 'net'");
    BAD(mk(",\"activity\":[{\"kind\":\"net\",\"key\":\"u\"}]"), "activity[0].match: cond must be an object");
    BAD(mk(",\"activity\":[{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":1}}]"), "activity[0].key: required");
    BAD(mk(",\"activity\":[{\"kind\":\"Net!\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\"}]"), "activity[0].kind");
    BAD(mk(",\"activity\":[{\"kind\":\"net\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\",\"sum\":[]}]"), "unknown key 'sum'");
    BAD(mk(",\"activity\":{}"), "activity: must be an array");
    {
        static char s[8192];
        strcpy(s, ",\"activity\":[");
        for (int i = 0; i < 17; i++) {
            (void)snprintf(big, sizeof big, "%s{\"kind\":\"k%d\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\"}", i ? "," : "", i);
            strcat(s, big);
        }
        strcat(s, "]");
        BAD(mk(s), "activity: must be an array of at most 16");
        strcpy(s, ",\"activity\":[{\"kind\":\"k\",\"match\":{\"path\":\"e\",\"eq\":1},\"key\":\"u\",\"summary\":[");
        for (int i = 0; i < 33; i++) { (void)snprintf(big, sizeof big, "%s\"f%d\"", i ? "," : "", i); strcat(s, big); }
        strcat(s, "]}]");
        BAD(mk(s), "summary: must be an array of at most 32");
        strcpy(s, ",\"index_paths\":[");
        for (int i = 0; i < 17; i++) { (void)snprintf(big, sizeof big, "%s\"f%d\"", i ? "," : "", i); strcat(s, big); }
        strcat(s, "]");
        BAD(mk(s), "index_paths: must be an array of at most 16");
    }
    /* icons */
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\",\"basename_in\":[\"bash\"]},\"icon\":\"skull\"}]"), "icons[0].icon");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\",\"basename_in\":[\"a\"],\"prefix_in\":[\"b\"]},\"icon\":\"shell\"}]"), "exactly one of basename_in, prefix_in");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\"},\"icon\":\"shell\"}]"), "exactly one of basename_in, prefix_in");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"bogus\",\"basename_in\":[\"a\"]},\"icon\":\"shell\"}]"), "icons[0].when.field");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\",\"regex\":\".*\"},\"icon\":\"shell\"}]"), "unknown key 'regex'");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\",\"basename_in\":[]},\"icon\":\"shell\"}]"), "basename_in: must be an array of 1..256 strings");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\",\"prefix_in\":[\"\"]},\"icon\":\"shell\"}]"), "prefix_in[0]: must be a string");
    BAD(mk(",\"icons\":[{\"when\":{\"field\":\"name\",\"prefix_in\":[\"a\"]},\"icon\":\"shell\",\"color\":\"red\"}]"), "unknown key 'color'");
    /* index_paths */
    BAD(mk(",\"index_paths\":[\"a\",\"a\"]"), "duplicate path");
    BAD(mk(",\"index_paths\":[\"$a\"]"), "starts with '$'");
    BAD(mk(",\"index_paths\":[1]"), "must be a string path");
    /* duplicate id: the second file is skipped */
    {
        char s[512];
        (void)snprintf(s, sizeof s, "{\"format_version\":1,\"id\":\"ok\",\"version\":2,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}");
        BAD(s, "duplicate id 'ok'");
    }
    /* file over 256 KiB */
    {
        static char s[300000];
        (void)snprintf(s, sizeof s, "{" HEAD ",\"detect\":{\"path\":\"e\",\"exists\":true},\"description\":\"x\"}");
        size_t n = strlen(s);
        memmove(s + 262144 - n + 1, s, n + 1);
        memset(s, ' ', 262144 - n + 1);     /* leading whitespace: 256 KiB + 1 */
        BAD(s, "larger than 256 KiB");
        memmove(s, s + 1, strlen(s));         /* exactly 256 KiB: fine */
        wfile(g_tmp, "bad.json", s);
        CHECK(schema_registry_check(g_tmp, NULL, 0) == 0);
    }
    /* a symlink and a directory are refused; a missing file is reported */
    {
        char p[256];
        wfile(g_tmp, "ok.json", "{\"format_version\":1,\"id\":\"ok\",\"version\":1,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,\"event_type\":\"e\",\"detect\":{\"path\":\"e\",\"exists\":true}}");
        (void)snprintf(p, sizeof p, "%s/bad.json", g_tmp);
        (void)unlink(p);
        CHECK(symlink("ok.json", p) == 0);
        static char rep[4096];
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == 1 && strstr(rep, "bad.json"));
        (void)unlink(p);
        CHECK(mkdir(p, 0700) == 0);
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == 1);
        (void)rmdir(p);
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == 1 && strstr(rep, "No such file"));
    }
    /* index.json problems: bad names are skipped (counted); a bad index.json is -1 */
    {
        static char rep[4096];
        wfile(g_tmp, "index.json", "{\"schemas\":[\"ok.json\",\"../ok.json\",\"index.json\",\"ok.json\",\".x.json\",\"ok.txt\",7]}");
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == 6);
        CHECK(strstr(rep, "listed twice") != NULL);
        wfile(g_tmp, "index.json", "{\"schemas\":[]}");
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == 0);
        char err[256];
        CHECK(schema_registry_init(g_tmp, err, sizeof err) == 0);    /* zero schemas is fine */
        CHECK(schema_acquire_id("ok") == NULL);
        CHECK(schema_acquire_detect(bson_data(&g_doc), bson_len(&g_doc)) == NULL);
        wfile(g_tmp, "index.json", "{\"schemas\":[\"ok.json\"],\"x\":1}");
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == -1);
        CHECK(schema_registry_init(g_tmp, err, sizeof err) == -1 && strstr(err, "index.json"));
        wfile(g_tmp, "index.json", "[\"ok.json\"]");
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == -1);
        wfile(g_tmp, "index.json", "{\"schemas\":\"ok.json\"}");
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == -1);
        wfile(g_tmp, "index.json", "{\"schemas\":[");
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == -1);
        static char s[4096];
        strcpy(s, "{\"schemas\":[");
        for (int i = 0; i < 33; i++) { (void)snprintf(big, sizeof big, "%s\"f%02d.json\"", i ? "," : "", i); strcat(s, big); }
        strcat(s, "]}");
        wfile(g_tmp, "index.json", s);
        CHECK(schema_registry_check(g_tmp, rep, sizeof rep) == -1);
        CHECK(schema_registry_check("/nonexistent/schemas", rep, sizeof rep) == -1);
        CHECK(schema_registry_init("/nonexistent/schemas", err, sizeof err) == -1);
        CHECK(schema_registry_init("", err, sizeof err) == -1);
        CHECK(schema_registry_check(NULL, rep, sizeof rep) == -1);
        /* the failed inits above did not drop the loaded (empty) set; restore a real one */
        wfile(g_tmp, "index.json", "{\"schemas\":[\"ok.json\"]}");
        CHECK(schema_registry_init(g_tmp, err, sizeof err) == 0);
        const schema_t *o = schema_acquire_id("ok");
        CHECK(o != NULL);
        schema_release(o);
        /* report buffer: tiny buffers truncate, never overflow */
        char tiny[8];
        memset(tiny, 'Z', sizeof tiny);
        CHECK(schema_registry_check(g_tmp, tiny, 4) == 0 && strlen(tiny) <= 3 && tiny[5] == 'Z');
    }
}

/* ---------- the real schemas + every fixture line ---------- */
static void test_fixtures(void) {
    static char rep[8192];
    int n = schema_registry_check("web/schemas", rep, sizeof rep);
    CHECK(n == 0);
    if (n) fprintf(stderr, "%s", rep);
    CHECK(strstr(rep, "linux-kp.json: ok (linux-kp v1, os linux, enabled, process tree)") != NULL);
    CHECK(strstr(rep, "windows.json: ok") && strstr(rep, "android.json: ok") && strstr(rep, "ios.json: ok"));
    char err[256];
    CHECK(schema_registry_init("web/schemas", err, sizeof err) == 0);

    const schema_t *kp = schema_acquire_id("linux-kp");
    CHECK(kp != NULL);
    if (!kp) return;
    CHECK(strcmp(schema_id(kp), "linux-kp") == 0 && schema_version(kp) == 1 && strcmp(schema_os(kp), "linux") == 0);
    CHECK(schema_has_process(kp) && schema_process_model(kp) == SCHEMA_MODEL_CHAIN);
    static const char *want[SCHEMA_P__COUNT] = { "event", "host", "seq", "part", "tree", "depth", "uuid", "uuid", NULL, "ts_ns" };
    for (int i = 0; i < SCHEMA_P__COUNT; i++)
        CHECK(want[i] ? (schema_path(kp, i) && strcmp(schema_path(kp, i), want[i]) == 0) : schema_path(kp, i) == NULL);
    CHECK(schema_activity_count(kp) == 4);
    static const char *kinds[] = { "mmap", "network", "file", "io_uring" };
    for (size_t i = 0; i < 4; i++)
        CHECK(strcmp(schema_activity_kind(kp, i), kinds[i]) == 0 && strcmp(schema_activity_key(kp, i), "uuid") == 0);
    CHECK(schema_acquire_id("windows-sysmon") == NULL && schema_acquire_id("android") == NULL && schema_acquire_id("ios") == NULL);
    CHECK(schema_acquire_id("nope") == NULL && schema_acquire_id(NULL) == NULL);

    char **ip = NULL;
    size_t nip = schema_index_paths(&ip);
    CHECK(nip == 4 && ip && strcmp(ip[0], "tree.uuid") == 0 && strcmp(ip[1], "uuid") == 0 && strcmp(ip[2], "seq") == 0
          && strcmp(ip[3], "host") == 0);
    schema_index_paths_free(ip, nip);
    CHECK(schema_index_paths(NULL) == 0);

    /* every fixture line detects as linux-kp; exec/complete/activity conds are right per line */
    DIR *d = opendir("tests/fixtures/linux_kp");
    CHECK(d != NULL);
    int lines = 0, execs = 0, completes = 0, acts[4] = { 0 }, hostless = 0;
    struct dirent *e;
    while (d && (e = readdir(d))) {
        size_t nl = strlen(e->d_name);
        if (nl < 7 || strcmp(e->d_name + nl - 6, ".jsonl") != 0) continue;
        char p[512];
        (void)snprintf(p, sizeof p, "tests/fixtures/linux_kp/%s", e->d_name);
        FILE *f = fopen(p, "r");
        CHECK(f != NULL);
        char *line = NULL;
        size_t cap = 0;
        ssize_t len;
        while (f && (len = getline(&line, &cap, f)) > 0) {
            if (line[len - 1] == '\n') line[--len] = 0;
            lines++;
            CHECK(len <= 1000);
            bson_t b;
            if (to_bson(line, (size_t)len, &b) != 0) { fprintf(stderr, "FAIL: %s: bad JSON line %d\n", p, lines); fails++; continue; }
            const schema_t *s = schema_acquire_detect(bson_data(&b), bson_len(&b));
            checks++;
            if (!s || strcmp(schema_id(s), "linux-kp") != 0) { fprintf(stderr, "FAIL: %s line not detected: %.100s\n", p, line); fails++; }
            int is_exec = strncmp(line, "{\"event\":\"execve\"", 17) == 0;
            CHECK(schema_cond_eval(kp, SCHEMA_COND_EXEC, bson_data(&b), bson_len(&b)) == is_exec);
            int done = is_exec && (strstr(line, ",\"started\":") != NULL);
            CHECK(schema_cond_eval(kp, SCHEMA_COND_COMPLETE, bson_data(&b), bson_len(&b)) == done);
            execs += is_exec; completes += done;
            int na = 0;
            for (int k = 0; k < 4; k++)
                if (schema_cond_eval(kp, SCHEMA_COND_ACTIVITY0 + k, bson_data(&b), bson_len(&b))) { acts[k]++; na++; }
            CHECK(na == (is_exec ? 0 : 1));
            if (!strstr(line, "\"host\":")) hostless++;
            schema_release(s);
            bson_free(&b);
        }
        free(line);
        if (f) fclose(f);
    }
    if (d) closedir(d);
    CHECK(lines == 64 && execs == 54 && completes == 9);
    CHECK(acts[0] == 2 && acts[1] == 3 && acts[2] == 4 && acts[3] == 1);
    CHECK(hostless == 10);
    if (lines != 64 || execs != 54 || completes != 9)
        fprintf(stderr, "fixtures: %d lines, %d execve, %d complete, act %d/%d/%d/%d\n", lines, execs, completes, acts[0], acts[1], acts[2], acts[3]);

    /* non-kp JSON is unknown */
    static const char *other[] = {
        "{\"event\":\"login\",\"user\":\"x\"}",
        "{\"msg\":\"hello\",\"seq\":1,\"part\":0}",
        "{\"event\":\"execve\"}",
        "{\"event\":\"execve\",\"seq\":\"1\",\"part\":0}",
        "{\"event\":\"execve\",\"seq\":1}",
        "{\"event\":\"read\",\"ts_ns\":\"1\",\"uuid\":\"x\"}",
        "{\"event\":\"send\",\"ts_ns\":1}",
        "{\"event\":\"mmap\",\"uuid\":\"x\"}",
        "{\"event\":\"EXECVE\",\"seq\":1,\"part\":0}",
        "{\"event\":[\"execve\"],\"seq\":1,\"part\":0}",
        "{\"EventID\":1,\"Channel\":\"Microsoft-Windows-Sysmon/Operational\"}",   /* template disabled */
        "{}",
    };
    for (size_t i = 0; i < sizeof other / sizeof other[0]; i++) {
        bson_t b;
        CHECK(to_bson(other[i], strlen(other[i]), &b) == 0);
        const schema_t *s = schema_acquire_detect(bson_data(&b), bson_len(&b));
        checks++;
        if (s) { fprintf(stderr, "FAIL: detected as %s: %s\n", schema_id(s), other[i]); fails++; }
        schema_release(s);
        bson_free(&b);
    }
    schema_release(kp);
}

/* ---------- reload on mtime, rejected reload, concurrency ---------- */
static void wschema(int version, const char *detect_eq) {
    char s[512];
    (void)snprintf(s, sizeof s, "{\"format_version\":1,\"id\":\"r\",\"version\":%d,\"os\":\"l\",\"label\":\"L\",\"enabled\":true,"
                                "\"event_type\":\"event\",\"detect\":{\"path\":\"event\",\"eq\":\"%s\"},\"index_paths\":[\"k%d\"]}",
                   version, detect_eq, version);
    wfile(g_tmp, "r.json", s);
}
static int cur_version(void) {
    const schema_t *s = schema_acquire_id("r");
    int v = s ? schema_version(s) : 0;
    schema_release(s);
    return v;
}
static void sleep_ms(long ms) { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {} }

static atomic_int g_stop;
static atomic_long g_reads;
static void *reader(void *arg) {
    (void)arg;
    bson_t b;
    if (to_bson("{\"event\":\"x\"}", 13, &b) != 0) return NULL;
    while (!atomic_load(&g_stop)) {
        const schema_t *s = schema_acquire_detect(bson_data(&b), bson_len(&b));
        const schema_t *t = schema_acquire_id("r");
        if (s) {
            int v = schema_version(s);
            if ((v != 1 && v != 2) || strcmp(schema_id(s), "r") != 0) { fprintf(stderr, "FAIL: reader saw v%d\n", v); fails++; }
            if (!schema_cond_eval(s, SCHEMA_COND_DETECT, bson_data(&b), bson_len(&b))) { fprintf(stderr, "FAIL: reader eval\n"); fails++; }
        }
        char **ip = NULL;
        size_t n = schema_index_paths(&ip);
        if (n > 1) { fprintf(stderr, "FAIL: %zu index paths\n", n); fails++; }
        schema_index_paths_free(ip, n);
        schema_release(t);
        schema_release(s);
        atomic_fetch_add(&g_reads, 1);
    }
    bson_free(&b);
    return NULL;
}

static void test_reload(void) {
    char err[256];
    wfile(g_tmp, "index.json", "{\"schemas\":[\"r.json\"]}");
    (void)unlink("/dev/null/x");
    char p[256];
    (void)snprintf(p, sizeof p, "%s/t.json", g_tmp); (void)unlink(p);
    wschema(1, "x");
    CHECK(schema_registry_init(g_tmp, err, sizeof err) == 0);
    CHECK(cur_version() == 1);
    const schema_t *held = schema_acquire_id("r");          /* held across reloads: must stay valid */
    CHECK(held != NULL);

    schema_registry_maybe_reload();                          /* nothing changed */
    CHECK(cur_version() == 1);
    wschema(2, "x");                                         /* same size: only mtime/content differ */
    struct timespec tv[2] = { { 0, UTIME_OMIT }, { 0, 0 } };
    (void)clock_gettime(CLOCK_REALTIME, &tv[1]);
    tv[1].tv_sec += 5;
    (void)snprintf(p, sizeof p, "%s/r.json", g_tmp);
    CHECK(utimensat(AT_FDCWD, p, tv, 0) == 0);
    schema_registry_maybe_reload();                          /* rate-limited: < 1 s since init */
    CHECK(cur_version() == 1);
    sleep_ms(1100);
    schema_registry_maybe_reload();
    CHECK(cur_version() == 2);
    CHECK(held && schema_version(held) == 1 && strcmp(schema_id(held), "r") == 0);   /* old snapshot alive */
    schema_release(held);

    /* a file that loaded before and now fails: the whole previous set stays */
    wfile(g_tmp, "r.json", "{\"format_version\":1,\"id\":\"r\"");
    sleep_ms(1100);
    schema_registry_maybe_reload();
    CHECK(cur_version() == 2);
    sleep_ms(1100);
    schema_registry_maybe_reload();                          /* not retried, still kept */
    CHECK(cur_version() == 2);
    /* an unreadable index.json keeps it too */
    wschema(3, "x");
    wfile(g_tmp, "index.json", "{\"schemas\":");
    sleep_ms(1100);
    schema_registry_maybe_reload();
    CHECK(cur_version() == 2);
    /* fixed: picked up */
    wfile(g_tmp, "index.json", "{\"schemas\":[\"r.json\"]}");
    wschema(1, "x");
    sleep_ms(1100);
    schema_registry_maybe_reload();
    CHECK(cur_version() == 1);
    /* removing a file from the index removes its schema */
    wfile(g_tmp, "index.json", "{\"schemas\":[]}");
    sleep_ms(1100);
    schema_registry_maybe_reload();
    CHECK(cur_version() == 0);
    wfile(g_tmp, "index.json", "{\"schemas\":[\"r.json\"]}");

    /* concurrency: 4 readers while the registry is swapped 300 times */
    CHECK(schema_registry_init(g_tmp, err, sizeof err) == 0);
    pthread_t th[4];
    atomic_store(&g_stop, 0);
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[i], NULL, reader, NULL) == 0);
    for (int i = 0; i < 300; i++) {
        wschema(1 + (i & 1), "x");
        if (schema_registry_init(g_tmp, err, sizeof err) != 0) { fprintf(stderr, "FAIL: init %d: %s\n", i, err); fails++; }
        if (i % 100 == 0) schema_registry_maybe_reload();
    }
    sleep_ms(1050);
    wschema(2, "x");
    schema_registry_maybe_reload();
    sleep_ms(50);
    atomic_store(&g_stop, 1);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    CHECK(atomic_load(&g_reads) > 100);
    schema_registry_shutdown();
    CHECK(schema_acquire_id("r") == NULL);
    schema_registry_maybe_reload();                          /* after shutdown: no-op */
    schema_registry_shutdown();                              /* twice: fine */
}

int main(void) {
    (void)snprintf(g_tmp, sizeof g_tmp, "/tmp/schema_test.XXXXXX");
    if (!mkdtemp(g_tmp)) { perror("mkdtemp"); return 2; }
    if (to_bson(DOC, strlen(DOC), &g_doc) != 0) { fprintf(stderr, "DOC did not convert\n"); return 2; }
    bson_init(&g_i32);
    bson_append_int32(&g_i32, "i", 7);
    bson_append_int64(&g_i32, "l", -3);
    if (bson_finish(&g_i32) != 0) return 2;

    test_conds();
    test_reject();
    test_fixtures();
    test_reload();

    bson_free(&g_doc);
    bson_free(&g_i32);
    rmrf_files(g_tmp);
    if (fails) { fprintf(stderr, "schema_test: %d of %d checks failed\n", fails, checks); return 1; }
    printf("schema_test: ok (%d checks)\n", checks);
    return 0;
}
