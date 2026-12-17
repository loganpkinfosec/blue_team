/* purge_events — list / purge benchmark events by webhook (uses deploy/siemd.conf creds, never prints them).
 *   purge_events [-c conf] list                          per-webhook_id event counts (indexed group), live = webhook still exists
 *   purge_events [-c conf] [-n] purge <token|webhook_id>...   delete that webhook's events in batches of 10000 (-n / --dry-run: only report)
 * A token is resolved once to its webhook_id (find limit 1; may scan if the token's events are rare/late — pass the
 * 24-hex webhook_id from `list` to skip that). Deletes filter by webhook_id (indexed) and by _id; refuses live webhooks. */
#include "mongo.h"
#include <stdio.h>
#include <time.h>
#define BATCH 10000
static const char *coll = "events";   /* -C alerts: purge the alerts of a webhook instead (pass the 24-hex webhook_id) */
static char *val(char *conf, const char *k) {
    size_t kl = strlen(k);
    for (char *p = conf; *p; p += strlen(p) + 1)
        if (!strncmp(p, k, kl) && p[kl] == '=') return p + kl + 1;
    return NULL;
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
static int run(mongo_conn *m, bson_t *cmd, buf_t *rep) {
    bson_finish(cmd);
    int rc = mongo_command(m, cmd, rep);
    bson_free(cmd);
    if (rc) fprintf(stderr, "command failed rc=%d: %s\n", rc, mongo_last_error(m));
    return rc;
}
static void hex(const uint8_t *o, char *out) { for (int i = 0; i < 12; i++) snprintf(out + 2 * i, 3, "%02x", o[i]); }
static int unhex(const char *s, uint8_t *o) {
    if (strlen(s) != 24) return -1;
    for (int i = 0; i < 12; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) { char ch = s[2 * i + j]; v <<= 4;
            if (ch >= '0' && ch <= '9') v |= (unsigned)(ch - '0'); else if (ch >= 'a' && ch <= 'f') v |= (unsigned)(ch - 'a' + 10); else return -1; }
        o[i] = (uint8_t)v;
    }
    return 0;
}
/* count docs in coll where field == oid */
static int64_t count_oid(mongo_conn *m, const char *coll, const char *field, const uint8_t *oid) {
    bson_t c; bson_init(&c); bson_append_cstr(&c, "count", coll);
    bson_append_doc_begin(&c, "query"); bson_append_oid(&c, field, oid); bson_append_doc_end(&c);
    buf_t rep = {0}; int64_t v = -1; bson_iter it;
    if (!run(m, &c, &rep) && (bson_find(rep.p, rep.len, "n", &it) != 1 || bson_iter_as_int64(&it, &v))) v = -1;
    buf_free(&rep); return v;
}
static int cmd_list(mongo_conn *m) {
    bson_t c; bson_init(&c); bson_append_cstr(&c, "aggregate", "events");
    bson_append_array_begin(&c, "pipeline");
    bson_append_doc_begin(&c, "0"); bson_append_doc_begin(&c, "$group");
    bson_append_cstr(&c, "_id", "$webhook_id");
    bson_append_doc_begin(&c, "n"); bson_append_int32(&c, "$sum", 1); bson_append_doc_end(&c);
    bson_append_doc_begin(&c, "tok"); bson_append_cstr(&c, "$first", "$token"); bson_append_doc_end(&c);
    bson_append_doc_end(&c); bson_append_doc_end(&c);
    bson_append_array_end(&c);
    bson_append_doc_begin(&c, "cursor"); bson_append_int32(&c, "batchSize", 1000); bson_append_doc_end(&c);
    buf_t rep = {0}; if (run(m, &c, &rep)) return 1;
    bson_iter fb; const uint8_t *arr; size_t al; int64_t total = 0;
    if (bson_find(rep.p, rep.len, "cursor.firstBatch", &fb) != 1 || bson_iter_doc(&fb, &arr, &al) || bson_iter_init(&fb, arr, al)) { fprintf(stderr, "bad reply\n"); buf_free(&rep); return 1; }
    printf("%-24s %10s %-5s %s\n", "webhook_id", "events", "live", "token-prefix");
    while (bson_iter_next(&fb) == 1) {
        const uint8_t *d; size_t dl; bson_iter e, f; const uint8_t *oid;
        if (bson_iter_doc(&fb, &d, &dl)) continue;
        int64_t n = 0; str_t tok = {0}; char h[25] = "(none)", pre[9] = "";
        if (bson_find(d, dl, "n", &e) == 1) bson_iter_as_int64(&e, &n);
        if (bson_find(d, dl, "tok", &f) == 1 && !bson_iter_utf8(&f, &tok) && tok.p) { size_t k = tok.n < 8 ? tok.n : 8; memcpy(pre, tok.p, k); pre[k] = 0; }
        int64_t live = 0;
        if (bson_find(d, dl, "_id", &e) == 1 && !bson_iter_oid(&e, &oid)) { hex(oid, h); live = count_oid(m, "webhooks", "_id", oid); }
        printf("%-24s %10lld %-5s %s\n", h, (long long)n, live > 0 ? "yes" : "no", pre);
        total += n;
    }
    printf("total %lld\n", (long long)total);
    buf_free(&rep); return 0;
}
/* token -> webhook_id via one sample event */
static int resolve(mongo_conn *m, const char *arg, uint8_t oid[12]) {
    if (!unhex(arg, oid)) return 0;
    bson_t c; bson_init(&c); bson_append_cstr(&c, "find", "events");
    bson_append_doc_begin(&c, "filter"); bson_append_cstr(&c, "token", arg); bson_append_doc_end(&c);
    bson_append_doc_begin(&c, "projection"); bson_append_int32(&c, "webhook_id", 1); bson_append_doc_end(&c);
    bson_append_int32(&c, "limit", 1);
    buf_t rep = {0}; if (run(m, &c, &rep)) return -1;
    bson_iter it; const uint8_t *o; int rc = -1;
    if (bson_find(rep.p, rep.len, "cursor.firstBatch", &it) == 1) {
        const uint8_t *arr; size_t al;
        if (!bson_iter_doc(&it, &arr, &al) && !bson_iter_init(&it, arr, al) && bson_iter_next(&it) == 1) {
            const uint8_t *d; size_t dl; bson_iter e;
            if (!bson_iter_doc(&it, &d, &dl) && bson_find(d, dl, "webhook_id", &e) == 1 && !bson_iter_oid(&e, &o)) { memcpy(oid, o, 12); rc = 0; }
        }
    }
    buf_free(&rep); return rc;
}
/* one batch: find up to BATCH _ids of the webhook (indexed), delete them by _id; returns deleted count, <0 on error */
static int64_t purge_batch(mongo_conn *m, const uint8_t *wid) {
    bson_t c; bson_init(&c); bson_append_cstr(&c, "find", coll);
    bson_append_doc_begin(&c, "filter"); bson_append_oid(&c, "webhook_id", wid); bson_append_doc_end(&c);
    bson_append_doc_begin(&c, "projection"); bson_append_int32(&c, "_id", 1); bson_append_doc_end(&c);
    bson_append_int32(&c, "limit", BATCH); bson_append_int32(&c, "batchSize", BATCH);
    buf_t rep = {0}; if (run(m, &c, &rep)) return -1;
    bson_iter fb; const uint8_t *arr; size_t al;
    if (bson_find(rep.p, rep.len, "cursor.firstBatch", &fb) != 1 || bson_iter_doc(&fb, &arr, &al) || bson_iter_init(&fb, arr, al)) { buf_free(&rep); return -1; }
    bson_t del; bson_init(&del); bson_append_cstr(&del, "delete", coll);
    bson_append_array_begin(&del, "deletes"); bson_append_doc_begin(&del, "0");
    bson_append_doc_begin(&del, "q"); bson_append_oid(&del, "webhook_id", wid);
    bson_append_doc_begin(&del, "_id"); bson_append_array_begin(&del, "$in");
    int64_t n = 0; char key[24];
    while (bson_iter_next(&fb) == 1) {
        const uint8_t *d; size_t dl; bson_iter e; const uint8_t *oid;
        if (bson_iter_doc(&fb, &d, &dl) || bson_find(d, dl, "_id", &e) != 1 || bson_iter_oid(&e, &oid)) { bson_free(&del); buf_free(&rep); return -1; }
        snprintf(key, sizeof key, "%lld", (long long)n++);
        bson_append_oid(&del, key, oid);
    }
    bson_append_array_end(&del); bson_append_doc_end(&del); bson_append_doc_end(&del);
    bson_append_int32(&del, "limit", 0); bson_append_doc_end(&del); bson_append_array_end(&del);
    buf_free(&rep);
    if (n == 0) { bson_free(&del); return 0; }
    buf_t r2 = {0}; if (run(m, &del, &r2)) return -1;
    bson_iter it; int64_t got = -1;
    if (bson_find(r2.p, r2.len, "n", &it) != 1 || bson_iter_as_int64(&it, &got)) got = -1;
    if (bson_find(r2.p, r2.len, "writeErrors", &it) == 1) { fprintf(stderr, "writeErrors in delete\n"); got = -1; }
    buf_free(&r2); return got;
}
int main(int argc, char **argv) {
    const char *path = "deploy/siemd.conf"; int a = 1, dry = 0;
    for (; a < argc; a++) {
        if (!strcmp(argv[a], "-c") && a + 1 < argc) path = argv[++a];
        else if (!strcmp(argv[a], "-C") && a + 1 < argc) coll = argv[++a];
        else if (!strcmp(argv[a], "-n") || !strcmp(argv[a], "--dry-run")) dry = 1;
        else break;
    }
    if (a >= argc || (strcmp(argv[a], "list") && (strcmp(argv[a], "purge") || a + 1 >= argc))) { fprintf(stderr, "usage: purge_events [-c conf] [-C events|alerts] [-n|--dry-run] list | purge <token|webhook_id>...\n"); return 2; }
    FILE *f = fopen(path, "r"); if (!f) { perror(path); return 1; }
    static char conf[8194]; size_t n = fread(conf, 1, sizeof conf - 2, f); conf[n] = 0; conf[n + 1] = 0; fclose(f);
    for (size_t i = 0; i < n; i++) if (conf[i] == '\n') conf[i] = 0;
    mongo_cfg c = { .host = val(conf, "mongo_host"), .port = atoi(val(conf, "mongo_port") ?: "27017"), .user = val(conf, "mongo_user"),
                    .pass = val(conf, "mongo_pass"), .authdb = val(conf, "mongo_authdb"), .db = val(conf, "mongo_db"), .timeout_ms = 30000 };
    if (!c.host || !c.db) { fprintf(stderr, "bad conf\n"); return 1; }
    mongo_conn *m; int rc = mongo_connect(&c, &m);
    if (rc) { fprintf(stderr, "connect: %d\n", rc); return 1; }
    int ret = 0;
    if (!strcmp(argv[a], "list")) ret = cmd_list(m);
    else for (int i = a + 1; i < argc && !ret; i++) {
        uint8_t wid[12]; char h[25];
        double t0 = now();
        if (resolve(m, argv[i], wid)) { fprintf(stderr, "arg %d: no events found for that token (or lookup failed)\n", i - a); ret = 1; break; }
        hex(wid, h);
        int64_t live = count_oid(m, "webhooks", "_id", wid), before = count_oid(m, coll, "webhook_id", wid);
        if (live != 0) { fprintf(stderr, "refusing %.8s: webhook still exists (or count failed)\n", h); ret = 1; break; }
        if (dry) { printf("dry-run: would delete %lld events of webhook_id %s (webhook gone)  resolve+count %.2fs\n", (long long)before, h, now() - t0); continue; }
        t0 = now(); int64_t del = 0;
        for (;;) {
            int64_t k = purge_batch(m, wid);
            if (k < 0) { ret = 1; break; }
            if (k == 0) break;
            del += k;
        }
        printf("%s before=%lld deleted=%lld after=%lld  %.2fs\n", h, (long long)before, (long long)del, (long long)count_oid(m, coll, "webhook_id", wid), now() - t0);
    }
    mongo_close(m);
    return ret;
}
