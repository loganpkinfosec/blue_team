/* count_events — prints the document count of a collection (default "events"), using deploy/siemd.conf creds.
 *   count_events [conf] [collection] [token]   (token => count only events of that webhook token) */
#include "mongo.h"
#include <stdio.h>
static char *val(char *conf, const char *k) {
    size_t kl = strlen(k);
    for (char *p = conf; *p; p += strlen(p) + 1)
        if (!strncmp(p, k, kl) && p[kl] == '=') return p + kl + 1;
    return NULL;
}
int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "deploy/siemd.conf", *coll = argc > 2 ? argv[2] : "events";
    FILE *f = fopen(path, "r"); if (!f) { perror(path); return 1; }
    static char conf[8194]; size_t n = fread(conf, 1, sizeof conf - 2, f); conf[n] = 0; conf[n + 1] = 0; fclose(f);
    for (size_t i = 0; i < n; i++) if (conf[i] == '\n') conf[i] = 0;
    mongo_cfg c = { .host = val(conf, "mongo_host"), .port = atoi(val(conf, "mongo_port") ?: "27017"), .user = val(conf, "mongo_user"),
                    .pass = val(conf, "mongo_pass"), .authdb = val(conf, "mongo_authdb"), .db = val(conf, "mongo_db"), .timeout_ms = 10000 };
    if (!c.host || !c.db) { fprintf(stderr, "bad conf\n"); return 1; }
    mongo_conn *m; int rc = mongo_connect(&c, &m);
    if (rc) { fprintf(stderr, "connect: %d\n", rc); return 1; }
    bson_t cmd; bson_init(&cmd); bson_append_cstr(&cmd, "count", coll);
    if (argc > 3) { bson_append_doc_begin(&cmd, "query"); bson_append_cstr(&cmd, "token", argv[3]); bson_append_doc_end(&cmd); }
    bson_finish(&cmd);
    buf_t rep = {0}; rc = mongo_command(m, &cmd, &rep);
    bson_iter it; int64_t v = -1;
    if (rc || bson_find(rep.p, rep.len, "n", &it) != 1 || bson_iter_as_int64(&it, &v)) { fprintf(stderr, "count failed rc=%d\n", rc); return 1; }
    printf("%lld\n", (long long)v);
    buf_free(&rep); bson_free(&cmd); mongo_close(m);
    return 0;
}
