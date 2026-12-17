/* schema.c — declarative log-schema registry (PLAN.md M15 D68). OWNER: crew-1. Contract: include/schema.h (Fro).
 * The file format and the <cond> semantics are specified in web/schemas/README.md, which web/schemas.js (crew-3)
 * implements too: keep the two in step.
 *
 * Every schema file is hostile input: strict key whitelist, explicit caps (file 256 KiB, <= 32 schemas, cond depth
 * <= 16, in-list <= 256, path <= 256 bytes / 16 segments), no unbounded recursion. A snapshot is immutable once
 * published; readers take a reference on it (via any schema_t it holds) and the last release frees it. */
#include "schema.h"
#include "bson.h"
#include "json.h"
#include "net.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SC_MAX_SCHEMAS   32
#define SC_MAX_FILE      (256u * 1024u)
#define SC_MAX_INDEX     (64u * 1024u)
#define SC_COND_DEPTH    16
#define SC_MAX_LIST      256          /* in-list values; also all/any children */
#define SC_MAX_CONDS     4096         /* cond nodes per schema */
#define SC_PATH_MAX      256
#define SC_PATH_SEGS     16
#define SC_MAX_ACT       16
#define SC_MAX_ICONS     64
#define SC_MAX_SUMMARY   32
#define SC_MAX_IDXPATHS  16
#define SC_MAX_DETAIL    16
#define SC_STR_MAX       1024         /* a string value inside a cond or icon list */
#define SC_NAME_MAX      64           /* file name in index.json */

/* ---------- arena (one per schema; freed with it) ---------- */
typedef struct ablk { struct ablk *next; size_t used, cap; max_align_t data[]; } ablk;
typedef struct { ablk *head; } arena;

static void *ar_alloc(arena *a, size_t n) {
    n = (n + sizeof(max_align_t) - 1) & ~(sizeof(max_align_t) - 1);
    if (!n || n > SC_MAX_FILE * 8) return NULL;
    if (!a->head || a->head->cap - a->head->used < n) {
        size_t cap = n > 16384 ? n : 16384;
        ablk *b = calloc(1, sizeof *b + cap);
        if (!b) return NULL;
        b->cap = cap; b->next = a->head; a->head = b;
    }
    void *p = (char *)a->head->data + a->head->used;
    a->head->used += n;
    return p;
}
static char *ar_strdup(arena *a, const char *s, size_t n) {
    char *d = ar_alloc(a, n + 1);
    if (d) { memcpy(d, s, n); d[n] = 0; }
    return d;
}
static void ar_free(arena *a) {
    for (ablk *b = a->head, *nx; b; b = nx) { nx = b->next; free(b); }
    a->head = NULL;
}

/* ---------- compiled paths and conditions ---------- */
typedef struct { const char *s; uint16_t n; uint8_t num; } seg_t;
typedef struct { const char *text; uint8_t nseg; seg_t seg[SC_PATH_SEGS]; } spath;

enum { V_STR, V_NUM, V_BOOL, V_NULL };
typedef struct { uint8_t t, b; uint32_t n; double num; const char *s; } sval;

enum { C_ALL, C_ANY, C_NOT, C_EXISTS, C_EQ, C_IN, C_TYPE };
enum { T_STRING, T_NUMBER, T_ARRAY, T_OBJECT, T_BOOL, T_NULL };
static const char *const TYPE_NAMES[] = { "string", "number", "array", "object", "bool", "null" };

typedef struct cond cond;
struct cond {
    uint8_t op, flag;            /* flag: exists bool, or T_* for type */
    uint32_t n;                  /* children (all/any) or values (eq = 1, in) */
    const spath *path;
    union { cond *kids; sval *vals; } u;
};

struct snap;
typedef struct { const char *kind, *key; const cond *match; } activity_t;
struct schema {
    struct snap *snap;
    arena ar;
    const char *id, *os, *label;
    int version;
    bool enabled;
    schema_model model;
    const cond *detect, *exec_match, *complete;
    const char *paths[SCHEMA_P__COUNT];
    size_t nact, nidx;
    activity_t act[SC_MAX_ACT];
    const char *idx[SC_MAX_IDXPATHS];
};

/* What a reload compares: index.json and every file it listed, by stat identity. */
typedef struct { int exists; dev_t dev; ino_t ino; off_t size; struct timespec mtim; } fsig;
typedef struct {
    fsig index;
    size_t n;
    char names[SC_MAX_SCHEMAS][SC_NAME_MAX + 1];
    fsig files[SC_MAX_SCHEMAS];
    uint8_t ok[SC_MAX_SCHEMAS];      /* the file loaded */
} dirsig;

struct snap { atomic_long ref; size_t n; schema_t *v[SC_MAX_SCHEMAS]; };

/* ---------- registry state ---------- */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;     /* guards g_cur */
static pthread_mutex_t g_reload = PTHREAD_MUTEX_INITIALIZER;   /* serialises reloads; guards g_sig, g_dir */
static struct snap *g_cur;
static dirsig g_sig;
static char g_dir[512];
static atomic_int g_inited;
static atomic_llong g_last_check_ms;

static void snap_free(struct snap *s) {
    for (size_t i = 0; i < s->n; i++) { arena a = s->v[i]->ar; ar_free(&a); }
    free(s);
}
static inline void snap_unref(struct snap *s) {
    if (s && atomic_fetch_sub_explicit(&s->ref, 1, memory_order_acq_rel) == 1) snap_free(s);
}
static struct snap *snap_acquire_cur(void) {
    if (pthread_mutex_lock(&g_lock) != 0) return NULL;
    struct snap *s = g_cur;
    if (s) atomic_fetch_add_explicit(&s->ref, 1, memory_order_relaxed);
    (void)pthread_mutex_unlock(&g_lock);
    return s;
}

/* ---------- validation context ---------- */
typedef struct {
    arena *ar;
    char err[256];
    int bad;
    size_t nconds;
} vctx;

static void verr(vctx *v, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void verr(vctx *v, const char *fmt, ...) {
    if (v->bad) return;   /* keep the first error */
    v->bad = 1;
    va_list ap; va_start(ap, fmt);
    (void)vsnprintf(v->err, sizeof v->err, fmt, ap);
    va_end(ap);
}
/* A key from the file, safe to log: printable ASCII only, at most 40 bytes. */
static const char *safe_key(const char *k, size_t n, char out[48]) {
    size_t j = 0;
    for (size_t i = 0; i < n && j < 40; i++) out[j++] = (k[i] >= 0x20 && k[i] < 0x7f) ? k[i] : '?';
    if (n > 40) { out[j++] = '.'; out[j++] = '.'; }
    out[j] = 0;
    return out;
}
static int keys_ok(vctx *v, const json_val *o, const char *where, const char *const *allowed) {
    if (!o || json_typeof(o) != JSON_OBJ) { verr(v, "%s: must be an object", where); return 0; }
    for (size_t i = 0; i < json_obj_len(o); i++) {
        const json_val *m = json_obj_at(o, i);
        int ok = 0;
        for (const char *const *a = allowed; *a; a++)
            if (strlen(*a) == m->klen && memcmp(*a, m->key, m->klen) == 0) { ok = 1; break; }
        if (!ok) { char sk[48]; verr(v, "%s: unknown key '%s'", where, safe_key(m->key, m->klen, sk)); return 0; }
    }
    return 1;
}
static inline int is_null(const json_val *x) { return !x || json_typeof(x) == JSON_NULL; }

/* Path syntax (README "Paths"): 1..256 bytes, 1..16 dot-separated segments, each non-empty, printable (no control
 * bytes), not starting with '$'. A segment of digits only is an array index: no leading zero, at most 9 digits. */
static int path_compile(vctx *v, const char *s, size_t n, const char *where, spath *out, const char **text) {
    if (n == 0 || n > SC_PATH_MAX || strlen(s) != n) { verr(v, "%s: path must be 1..%d bytes", where, SC_PATH_MAX); return 0; }
    char *t = ar_strdup(v->ar, s, n);
    if (!t) { verr(v, "%s: out of memory", where); return 0; }
    spath p = { .text = t, .nseg = 0 };
    size_t i = 0;
    while (i <= n) {
        size_t j = i;
        while (j < n && t[j] != '.') j++;
        size_t sl = j - i;
        if (sl == 0) { verr(v, "%s: empty path segment in '%.64s'", where, t); return 0; }
        if (p.nseg >= SC_PATH_SEGS) { verr(v, "%s: path has more than %d segments", where, SC_PATH_SEGS); return 0; }
        if (t[i] == '$') { verr(v, "%s: path segment starts with '$'", where); return 0; }
        int digits = 1;
        for (size_t k = i; k < j; k++) {
            unsigned char c = (unsigned char)t[k];
            if (c < 0x20 || c == 0x7f) { verr(v, "%s: control byte in path", where); return 0; }
            if (c < '0' || c > '9') digits = 0;
        }
        if (digits && ((sl > 1 && t[i] == '0') || sl > 9)) { verr(v, "%s: bad array index '%.16s'", where, t + i); return 0; }
        p.seg[p.nseg].s = t + i; p.seg[p.nseg].n = (uint16_t)sl; p.seg[p.nseg].num = (uint8_t)digits;
        p.nseg++;
        i = j + 1;
    }
    if (out) *out = p;
    if (text) *text = t;
    return 1;
}
/* A path-valued member: required (missing/null → error) or optional (missing/null → *text = NULL). */
static int get_path(vctx *v, const json_val *o, const char *key, const char *where, int required, const char **text) {
    const json_val *x = json_obj_get(o, key);
    *text = NULL;
    if (is_null(x)) {
        if (required) { verr(v, "%s.%s: required path", where, key); return 0; }
        return 1;
    }
    char w[96]; (void)snprintf(w, sizeof w, "%s.%s", where, key);
    if (json_typeof(x) != JSON_STR) { verr(v, "%s: must be a string path", w); return 0; }
    return path_compile(v, x->u.str, x->len, w, NULL, text);
}
static int get_str(vctx *v, const json_val *o, const char *key, const char *where, int required, size_t maxn,
                   int ident, const char **out) {
    const json_val *x = json_obj_get(o, key);
    *out = NULL;
    if (!x) { if (required) verr(v, "%s.%s: required", where, key); return !required; }
    if (json_typeof(x) != JSON_STR) { verr(v, "%s.%s: must be a string", where, key); return 0; }
    if (x->len == 0 || x->len > maxn || strlen(x->u.str) != x->len) { verr(v, "%s.%s: must be 1..%zu bytes", where, key, maxn); return 0; }
    if (ident)
        for (size_t i = 0; i < x->len; i++) {
            char c = x->u.str[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
                verr(v, "%s.%s: only a-z 0-9 - _ allowed", where, key); return 0;
            }
        }
    if (!(*out = ar_strdup(v->ar, x->u.str, x->len))) { verr(v, "out of memory"); return 0; }
    return 1;
}
static int get_int(vctx *v, const json_val *o, const char *key, const char *where, long lo, long hi, long *out) {
    const json_val *x = json_obj_get(o, key);
    double d;
    if (!x) { verr(v, "%s.%s: required", where, key); return 0; }
    if (json_get_num(x, &d) || d != (double)(long)d || d < (double)lo || d > (double)hi) {
        verr(v, "%s.%s: must be an integer %ld..%ld", where, key, lo, hi); return 0;
    }
    *out = (long)d;
    return 1;
}
/* One of a fixed set of words; missing → *idx = dflt (or an error when dflt < 0). */
static int get_enum(vctx *v, const json_val *o, const char *key, const char *where, const char *const *words, int dflt, int *idx) {
    const json_val *x = json_obj_get(o, key);
    if (is_null(x)) { if (dflt < 0) { verr(v, "%s.%s: required", where, key); return 0; } *idx = dflt; return 1; }
    if (json_typeof(x) == JSON_STR)
        for (int i = 0; words[i]; i++)
            if (strlen(words[i]) == x->len && memcmp(words[i], x->u.str, x->len) == 0) { *idx = i; return 1; }
    verr(v, "%s.%s: not an allowed value", where, key);
    return 0;
}

/* ---------- <cond> ---------- */
static int scalar(vctx *v, const json_val *x, sval *out, const char *where) {
    memset(out, 0, sizeof *out);
    switch (json_typeof(x)) {
    case JSON_STR:
        if (x->len > SC_STR_MAX || strlen(x->u.str) != x->len) { verr(v, "%s: string value too long or has NUL", where); return 0; }
        out->t = V_STR; out->n = (uint32_t)x->len;
        if (!(out->s = ar_strdup(v->ar, x->u.str, x->len))) { verr(v, "out of memory"); return 0; }
        return 1;
    case JSON_NUM:  out->t = V_NUM; out->num = x->u.num; return 1;
    case JSON_BOOL: out->t = V_BOOL; out->b = x->b ? 1 : 0; return 1;
    case JSON_NULL: out->t = V_NULL; return 1;
    default: verr(v, "%s: value must be a string, number, bool or null", where); return 0;
    }
}

static const cond *cond_parse(vctx *v, const json_val *x, const char *where, int depth) {
    if (v->bad) return NULL;
    if (depth > SC_COND_DEPTH) { verr(v, "%s: cond nested deeper than %d", where, SC_COND_DEPTH); return NULL; }
    if (!x || json_typeof(x) != JSON_OBJ) { verr(v, "%s: cond must be an object", where); return NULL; }
    if (++v->nconds > SC_MAX_CONDS) { verr(v, "%s: more than %d cond nodes", where, SC_MAX_CONDS); return NULL; }
    cond *c = ar_alloc(v->ar, sizeof *c);
    if (!c) { verr(v, "out of memory"); return NULL; }
    memset(c, 0, sizeof *c);
    const json_val *all = json_obj_get(x, "all"), *any = json_obj_get(x, "any"), *nt = json_obj_get(x, "not");
    size_t nk = json_obj_len(x);
    if (all || any) {
        const json_val *arr = all ? all : any;
        if (nk != 1) { verr(v, "%s: '%s' must be the only key", where, all ? "all" : "any"); return NULL; }
        size_t n = json_arr_len(arr);
        if (json_typeof(arr) != JSON_ARR || n == 0 || n > SC_MAX_LIST) {
            verr(v, "%s.%s: must be an array of 1..%d conds", where, all ? "all" : "any", SC_MAX_LIST); return NULL;
        }
        c->op = all ? C_ALL : C_ANY; c->n = (uint32_t)n;
        if (!(c->u.kids = ar_alloc(v->ar, n * sizeof(cond)))) { verr(v, "out of memory"); return NULL; }
        for (size_t i = 0; i < n; i++) {
            char w[96]; (void)snprintf(w, sizeof w, "%s.%s[%zu]", where, all ? "all" : "any", i);
            const cond *k = cond_parse(v, json_arr_at(arr, i), w, depth + 1);
            if (!k) return NULL;
            c->u.kids[i] = *k;
        }
        return c;
    }
    if (nt) {
        if (nk != 1) { verr(v, "%s: 'not' must be the only key", where); return NULL; }
        char w[96]; (void)snprintf(w, sizeof w, "%s.not", where);
        const cond *k = cond_parse(v, nt, w, depth + 1);
        if (!k) return NULL;
        c->op = C_NOT; c->n = 1;
        if (!(c->u.kids = ar_alloc(v->ar, sizeof(cond)))) { verr(v, "out of memory"); return NULL; }
        c->u.kids[0] = *k;
        return c;
    }
    const json_val *p = json_obj_get(x, "path");
    if (!p || json_typeof(p) != JSON_STR) { verr(v, "%s: cond needs all, any, not or a string path", where); return NULL; }
    if (nk != 2) { verr(v, "%s: a path cond takes exactly one of exists, eq, in, type", where); return NULL; }
    spath *sp = ar_alloc(v->ar, sizeof *sp);
    if (!sp) { verr(v, "out of memory"); return NULL; }
    char w[96]; (void)snprintf(w, sizeof w, "%s.path", where);
    if (!path_compile(v, p->u.str, p->len, w, sp, NULL)) return NULL;
    c->path = sp;
    const json_val *ex = json_obj_get(x, "exists"), *eq = json_obj_get(x, "eq"), *in = json_obj_get(x, "in"),
                   *ty = json_obj_get(x, "type");
    if (ex) {
        if (json_typeof(ex) != JSON_BOOL) { verr(v, "%s.exists: must be a bool", where); return NULL; }
        c->op = C_EXISTS; c->flag = ex->b ? 1 : 0;
    } else if (eq) {
        c->op = C_EQ; c->n = 1;
        if (!(c->u.vals = ar_alloc(v->ar, sizeof(sval)))) { verr(v, "out of memory"); return NULL; }
        (void)snprintf(w, sizeof w, "%s.eq", where);
        if (!scalar(v, eq, &c->u.vals[0], w)) return NULL;
    } else if (in) {
        size_t n = json_arr_len(in);
        if (json_typeof(in) != JSON_ARR || n == 0 || n > SC_MAX_LIST) { verr(v, "%s.in: must be an array of 1..%d values", where, SC_MAX_LIST); return NULL; }
        c->op = C_IN; c->n = (uint32_t)n;
        if (!(c->u.vals = ar_alloc(v->ar, n * sizeof(sval)))) { verr(v, "out of memory"); return NULL; }
        for (size_t i = 0; i < n; i++) {
            (void)snprintf(w, sizeof w, "%s.in[%zu]", where, i);
            if (!scalar(v, json_arr_at(in, i), &c->u.vals[i], w)) return NULL;
        }
    } else if (ty) {
        int t = -1;
        if (json_typeof(ty) == JSON_STR)
            for (int i = 0; i < 6; i++) if (strlen(TYPE_NAMES[i]) == ty->len && memcmp(TYPE_NAMES[i], ty->u.str, ty->len) == 0) t = i;
        if (t < 0) { verr(v, "%s.type: must be string|number|array|object|bool|null", where); return NULL; }
        c->op = C_TYPE; c->flag = (uint8_t)t;
    } else {
        char sk[48];
        const json_val *m0 = json_obj_at(x, 0), *m1 = json_obj_at(x, 1);
        const json_val *o = (m0 && m0->klen == 4 && memcmp(m0->key, "path", 4) == 0) ? m1 : m0;
        verr(v, "%s: unknown key '%s'", where, safe_key(o->key, o->klen, sk));
        return NULL;
    }
    return c;
}

/* Resolve a compiled path in raw BSON. 1 found (*out set), 0 missing (or malformed). A numeric segment matches the
 * array element of that index, or an object member of that literal name; a non-numeric segment on an array is
 * missing; descending through a scalar is missing. */
static int lookup(const uint8_t *doc, size_t len, const spath *p, bson_iter *out) {
    int in_arr = 0;
    for (uint8_t i = 0; i < p->nseg; i++) {
        const seg_t *sg = &p->seg[i];
        if (in_arr && !sg->num) return 0;
        bson_iter it;
        if (bson_iter_init(&it, doc, len)) return 0;
        int rc, found = 0;
        while ((rc = bson_iter_next(&it)) > 0)
            if (strncmp(it.key, sg->s, sg->n) == 0 && it.key[sg->n] == 0) { found = 1; break; }
        if (!found) return 0;
        if (i + 1 == p->nseg) { *out = it; return 1; }
        if (it.type == BSON_T_DOC) in_arr = 0;
        else if (it.type == BSON_T_ARRAY) in_arr = 1;
        else return 0;
        if (bson_iter_doc(&it, &doc, &len)) return 0;
    }
    return 0;
}
static inline int is_num_type(int t) { return t == BSON_T_DOUBLE || t == BSON_T_INT32 || t == BSON_T_INT64; }
static inline int val_eq(const bson_iter *it, const sval *v) {
    switch (v->t) {
    case V_STR: { str_t s; return it->type == BSON_T_UTF8 && !bson_iter_utf8(it, &s) && s.n == v->n && memcmp(s.p, v->s, s.n) == 0; }
    case V_NUM: { double d; return is_num_type(it->type) && !bson_iter_as_double(it, &d) && d == v->num; }
    case V_BOOL: { int b; return it->type == BSON_T_BOOL && !bson_iter_bool(it, &b) && (b ? 1 : 0) == v->b; }
    default: return it->type == BSON_T_NULL;
    }
}
static inline int type_is(int bt, int t) {
    switch (t) {
    case T_STRING: return bt == BSON_T_UTF8;
    case T_NUMBER: return is_num_type(bt);
    case T_ARRAY:  return bt == BSON_T_ARRAY;
    case T_OBJECT: return bt == BSON_T_DOC;
    case T_BOOL:   return bt == BSON_T_BOOL;
    default:       return bt == BSON_T_NULL;
    }
}
/* Recursion depth is bounded by SC_COND_DEPTH (checked at load). */
static bool cond_eval(const cond *c, const uint8_t *doc, size_t len) {
    bson_iter it;
    switch (c->op) {
    case C_ALL: for (uint32_t i = 0; i < c->n; i++) if (!cond_eval(&c->u.kids[i], doc, len)) return false; return true;
    case C_ANY: for (uint32_t i = 0; i < c->n; i++) if (cond_eval(&c->u.kids[i], doc, len)) return true; return false;
    case C_NOT: return !cond_eval(&c->u.kids[0], doc, len);
    case C_EXISTS: return (lookup(doc, len, c->path, &it) == 1) == (c->flag != 0);
    case C_EQ: return lookup(doc, len, c->path, &it) == 1 && val_eq(&it, &c->u.vals[0]);
    case C_IN:
        if (lookup(doc, len, c->path, &it) != 1) return false;
        for (uint32_t i = 0; i < c->n; i++) if (val_eq(&it, &c->u.vals[i])) return true;
        return false;
    case C_TYPE: return lookup(doc, len, c->path, &it) == 1 && type_is(it.type, c->flag);
    default: return false;
    }
}
/* A body must be valid BSON throughout; else every cond is false (no "not" can turn it true). */
static inline int body_ok(const uint8_t *b, size_t n) { return b && n >= 5 && bson_validate(b, n) == 0; }

/* ---------- schema file → schema_t ---------- */
static const char *const K_TOP[] = { "format_version", "id", "version", "os", "label", "enabled", "description", "detect",
                                     "event_type", "host", "process", "activity", "icons", "index_paths", NULL };
static const char *const K_PROC[] = { "model", "exec_match", "parts", "chain", "node", "exec", "parent_link", NULL };
static const char *const K_PARTS[] = { "group", "index", "complete", NULL };
static const char *const K_CHAIN[] = { "path", "depth", "order", "root_reached", NULL };
static const char *const K_NODE[] = { "key", "pid", "ppid", "name", "image", "user", "uid", "euid", "auid", NULL };
static const char *const K_EXEC[] = { "time", "time_unit", "filename", "syscall", "argv", "exec_argv", "result", "result_image", "result_detail", NULL };
static const char *const K_ARGV[] = { "path", "index", "join", NULL };
static const char *const K_PLINK[] = { "key", "parent_key", NULL };
static const char *const K_ACT[] = { "kind", "match", "key", "time", "time_unit", "summary", NULL };
static const char *const K_ICON[] = { "when", "icon", NULL };
static const char *const K_WHEN[] = { "field", "basename_in", "prefix_in", NULL };
static const char *const MODELS[] = { "chain", "parent_link", NULL };
static const char *const ORDERS[] = { "self_first", "root_first", NULL };
static const char *const UNITS[] = { "ns", "us", "ms", "s", NULL };
static const char *const JOINS[] = { "continue_last", "none", NULL };
static const char *const ICONS[] = { "shell", "interpreter", "network", "system", "kernel", "container", "package",
                                     "editor", "unknown", NULL };

/* An array of 0..max paths (missing/null = empty), each validated; unique when @uniq. */
static int path_list(vctx *v, const json_val *o, const char *key, const char *where, size_t max, int uniq,
                     const char **out, size_t *nout) {
    const json_val *x = json_obj_get(o, key);
    if (nout) *nout = 0;
    if (is_null(x)) return 1;
    size_t n = json_arr_len(x);
    if (json_typeof(x) != JSON_ARR || n > max) { verr(v, "%s.%s: must be an array of at most %zu paths", where, key, max); return 0; }
    const char *seen[SC_MAX_SUMMARY > SC_MAX_IDXPATHS ? SC_MAX_SUMMARY : SC_MAX_IDXPATHS];
    if (n > sizeof seen / sizeof seen[0]) { verr(v, "%s.%s: too many paths", where, key); return 0; }
    for (size_t i = 0; i < n; i++) {
        const json_val *e = json_arr_at(x, i);
        char w[96]; (void)snprintf(w, sizeof w, "%s.%s[%zu]", where, key, i);
        if (json_typeof(e) != JSON_STR) { verr(v, "%s: must be a string path", w); return 0; }
        const char *t;
        if (!path_compile(v, e->u.str, e->len, w, NULL, &t)) return 0;
        if (uniq)
            for (size_t j = 0; j < i; j++) if (strcmp(seen[j], t) == 0) { verr(v, "%s: duplicate path", w); return 0; }
        seen[i] = t;
        if (out) out[i] = t;
    }
    if (nout) *nout = n;
    return 1;
}
static int str_list(vctx *v, const json_val *x, const char *where) {
    size_t n = json_arr_len(x);
    if (!x || json_typeof(x) != JSON_ARR || n == 0 || n > SC_MAX_LIST) { verr(v, "%s: must be an array of 1..%d strings", where, SC_MAX_LIST); return 0; }
    for (size_t i = 0; i < n; i++) {
        const json_val *e = json_arr_at(x, i);
        if (json_typeof(e) != JSON_STR || e->len == 0 || e->len > SC_PATH_MAX || strlen(e->u.str) != e->len) {
            verr(v, "%s[%zu]: must be a string of 1..%d bytes", where, i, SC_PATH_MAX); return 0;
        }
    }
    return 1;
}

/* An optional argv-shaped object {path (required), index, join} (process.exec.argv and .exec_argv). */
static int argv_spec(vctx *v, const json_val *av, const char *where) {
    const char *t;
    int join;
    if (is_null(av)) return 1;
    return keys_ok(v, av, where, K_ARGV) && get_path(v, av, "path", where, 1, &t) && get_path(v, av, "index", where, 0, &t)
        && get_enum(v, av, "join", where, JOINS, 1, &join);
}

static int parse_process(vctx *v, const json_val *p, schema_t *s) {
    const char *W = "process", *t;
    if (!keys_ok(v, p, W, K_PROC)) return 0;
    int model;
    if (!get_enum(v, p, "model", W, MODELS, -1, &model)) return 0;
    s->model = model == 0 ? SCHEMA_MODEL_CHAIN : SCHEMA_MODEL_PARENT_LINK;
    if (!(s->exec_match = cond_parse(v, json_obj_get(p, "exec_match"), "process.exec_match", 1))) return 0;

    const json_val *parts = json_obj_get(p, "parts");
    if (!is_null(parts)) {
        if (!keys_ok(v, parts, "process.parts", K_PARTS)) return 0;
        if (!get_path(v, parts, "group", "process.parts", 1, &s->paths[SCHEMA_P_PART_GROUP])) return 0;
        if (!get_path(v, parts, "index", "process.parts", 0, &s->paths[SCHEMA_P_PART_INDEX])) return 0;
        const json_val *cp = json_obj_get(parts, "complete");
        if (!is_null(cp) && !(s->complete = cond_parse(v, cp, "process.parts.complete", 1))) return 0;
    }
    const json_val *ch = json_obj_get(p, "chain");
    if (s->model == SCHEMA_MODEL_CHAIN && is_null(ch)) { verr(v, "process.chain: required for model chain"); return 0; }
    if (!is_null(ch)) {
        int ord;
        if (!keys_ok(v, ch, "process.chain", K_CHAIN)) return 0;
        if (!get_path(v, ch, "path", "process.chain", 1, &s->paths[SCHEMA_P_CHAIN])) return 0;
        if (!get_path(v, ch, "depth", "process.chain", 0, &s->paths[SCHEMA_P_CHAIN_DEPTH])) return 0;
        if (!get_enum(v, ch, "order", "process.chain", ORDERS, 0, &ord)) return 0;
        if (!get_path(v, ch, "root_reached", "process.chain", 0, &t)) return 0;
    }
    const json_val *nd = json_obj_get(p, "node");
    if (!keys_ok(v, nd, "process.node", K_NODE)) return 0;
    for (const char *const *k = K_NODE; *k; k++)
        if (!get_path(v, nd, *k, "process.node", k == K_NODE, &t)) return 0;
        else if (k == K_NODE) s->paths[SCHEMA_P_NODE_KEY] = t;

    const json_val *ex = json_obj_get(p, "exec");
    if (!is_null(ex)) {
        int unit;
        if (!keys_ok(v, ex, "process.exec", K_EXEC)) return 0;
        if (!get_path(v, ex, "time", "process.exec", 0, &s->paths[SCHEMA_P_TIME])) return 0;
        if (!get_enum(v, ex, "time_unit", "process.exec", UNITS, 0, &unit)) return 0;
        if (!get_path(v, ex, "filename", "process.exec", 0, &t) || !get_path(v, ex, "syscall", "process.exec", 0, &t)
            || !get_path(v, ex, "result", "process.exec", 0, &t) || !get_path(v, ex, "result_image", "process.exec", 0, &t)) return 0;
        if (!argv_spec(v, json_obj_get(ex, "argv"), "process.exec.argv")
            || !argv_spec(v, json_obj_get(ex, "exec_argv"), "process.exec.exec_argv")) return 0;
        if (!path_list(v, ex, "result_detail", "process.exec", SC_MAX_DETAIL, 1, NULL, NULL)) return 0;
    }
    const json_val *pl = json_obj_get(p, "parent_link");
    if (s->model == SCHEMA_MODEL_PARENT_LINK && is_null(pl)) { verr(v, "process.parent_link: required for model parent_link"); return 0; }
    if (!is_null(pl)) {
        if (!keys_ok(v, pl, "process.parent_link", K_PLINK)) return 0;
        if (!get_path(v, pl, "key", "process.parent_link", 1, &t)) return 0;
        if (s->model == SCHEMA_MODEL_PARENT_LINK) s->paths[SCHEMA_P_SELF_KEY] = t;
        if (!get_path(v, pl, "parent_key", "process.parent_link", 1, &s->paths[SCHEMA_P_PARENT_KEY])) return 0;
    }
    if (s->model == SCHEMA_MODEL_CHAIN) s->paths[SCHEMA_P_SELF_KEY] = s->paths[SCHEMA_P_NODE_KEY];
    return 1;
}

static int parse_schema(vctx *v, const json_val *r, schema_t *s) {
    long fv, ver;
    const char *t;
    if (!keys_ok(v, r, "schema", K_TOP)) return 0;
    if (!get_int(v, r, "format_version", "schema", 1, 1, &fv)) return 0;
    if (!get_str(v, r, "id", "schema", 1, 64, 1, &s->id) || !get_int(v, r, "version", "schema", 1, 2147483647L, &ver)
        || !get_str(v, r, "os", "schema", 1, 32, 1, &s->os) || !get_str(v, r, "label", "schema", 1, 128, 0, &s->label)
        || !get_str(v, r, "description", "schema", 0, 4096, 0, &t)) return 0;
    s->version = (int)ver;
    const json_val *en = json_obj_get(r, "enabled");
    if (!en || json_typeof(en) != JSON_BOOL) { verr(v, "schema.enabled: required bool"); return 0; }
    s->enabled = en->b != 0;
    if (!(s->detect = cond_parse(v, json_obj_get(r, "detect"), "detect", 1))) return 0;
    if (!get_path(v, r, "event_type", "schema", 1, &s->paths[SCHEMA_P_EVENT_TYPE])) return 0;
    if (!get_path(v, r, "host", "schema", 0, &s->paths[SCHEMA_P_HOST])) return 0;

    const json_val *p = json_obj_get(r, "process");
    if (!is_null(p) && !parse_process(v, p, s)) return 0;

    const json_val *a = json_obj_get(r, "activity");
    if (!is_null(a)) {
        size_t n = json_arr_len(a);
        if (json_typeof(a) != JSON_ARR || n > SC_MAX_ACT) { verr(v, "activity: must be an array of at most %d", SC_MAX_ACT); return 0; }
        for (size_t i = 0; i < n; i++) {
            const json_val *e = json_arr_at(a, i);
            char w[48]; (void)snprintf(w, sizeof w, "activity[%zu]", i);
            char wm[64]; (void)snprintf(wm, sizeof wm, "activity[%zu].match", i);
            activity_t *ac = &s->act[i];
            int unit;
            if (!keys_ok(v, e, w, K_ACT) || !get_str(v, e, "kind", w, 1, 32, 1, &ac->kind)
                || !(ac->match = cond_parse(v, json_obj_get(e, "match"), wm, 1))
                || !get_path(v, e, "key", w, 1, &ac->key) || !get_path(v, e, "time", w, 0, &t)
                || !get_enum(v, e, "time_unit", w, UNITS, 0, &unit)
                || !path_list(v, e, "summary", w, SC_MAX_SUMMARY, 0, NULL, NULL)) return 0;
            for (size_t j = 0; j < i; j++)
                if (strcmp(s->act[j].kind, ac->kind) == 0) { verr(v, "%s.kind: duplicate kind '%s'", w, ac->kind); return 0; }
        }
        s->nact = n;
    }
    const json_val *ic = json_obj_get(r, "icons");
    if (!is_null(ic)) {
        size_t n = json_arr_len(ic);
        if (json_typeof(ic) != JSON_ARR || n > SC_MAX_ICONS) { verr(v, "icons: must be an array of at most %d", SC_MAX_ICONS); return 0; }
        for (size_t i = 0; i < n; i++) {
            const json_val *e = json_arr_at(ic, i), *wh;
            char w[48]; (void)snprintf(w, sizeof w, "icons[%zu]", i);
            char ww[64]; (void)snprintf(ww, sizeof ww, "icons[%zu].when", i);
            int field, icon;
            if (!keys_ok(v, e, w, K_ICON) || !get_enum(v, e, "icon", w, ICONS, -1, &icon)) return 0;
            wh = json_obj_get(e, "when");
            if (!keys_ok(v, wh, ww, K_WHEN) || !get_enum(v, wh, "field", ww, K_NODE, -1, &field)) return 0;
            const json_val *bi = json_obj_get(wh, "basename_in"), *pi = json_obj_get(wh, "prefix_in");
            if ((bi != NULL) == (pi != NULL)) { verr(v, "%s: exactly one of basename_in, prefix_in", ww); return 0; }
            char wl[80]; (void)snprintf(wl, sizeof wl, "%s.%s", ww, bi ? "basename_in" : "prefix_in");
            if (!str_list(v, bi ? bi : pi, wl)) return 0;
        }
    }
    if (!path_list(v, r, "index_paths", "schema", SC_MAX_IDXPATHS, 1, s->idx, &s->nidx)) return 0;
    return 1;
}

/* ---------- files ---------- */
static void fsig_of(const struct stat *st, fsig *f) {
    memset(f, 0, sizeof *f);
    f->exists = 1; f->dev = st->st_dev; f->ino = st->st_ino; f->size = st->st_size; f->mtim = st->st_mtim;
}
static int fsig_eq(const fsig *a, const fsig *b) {
    if (a->exists != b->exists) return 0;
    if (!a->exists) return 1;
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->mtim.tv_sec == b->mtim.tv_sec
        && a->mtim.tv_nsec == b->mtim.tv_nsec;
}
static void fsig_at(int dfd, const char *name, fsig *f) {
    struct stat st;
    memset(f, 0, sizeof *f);
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) fsig_of(&st, f);
}
/* Read a regular file (no symlink) of at most @max bytes. 0 or negative errno; *out is malloc'd (NUL-terminated). */
static int read_at(int dfd, const char *name, size_t max, char **out, size_t *outn, fsig *sig) {
    *out = NULL; *outn = 0;
    if (sig) memset(sig, 0, sizeof *sig);
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = -errno; close(fd); return e; }
    if (sig) fsig_of(&st, sig);
    if (!S_ISREG(st.st_mode)) { close(fd); return -EINVAL; }
    if (st.st_size < 0 || (size_t)st.st_size > max) { close(fd); return -EFBIG; }
    char *b = malloc(max + 1);
    if (!b) { close(fd); return -ENOMEM; }
    size_t n = 0;
    for (;;) {
        ssize_t r = read(fd, b + n, max + 1 - n);
        if (r < 0) { if (errno == EINTR) continue; int e = -errno; free(b); close(fd); return e; }
        if (r == 0) break;
        n += (size_t)r;
        if (n > max) { free(b); close(fd); return -EFBIG; }
    }
    close(fd);
    b[n] = 0;
    *out = b; *outn = n;
    return 0;
}
static int name_ok(const char *s, size_t n) {
    if (n < 6 || n > SC_NAME_MAX || s[0] == '.' || strlen(s) != n || memcmp(s + n - 5, ".json", 5) != 0) return 0;
    if (n == 10 && memcmp(s, "index.json", 10) == 0) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) return 0;
    }
    return 1;
}

typedef struct { char *p; size_t cap, used; } report;
static void rep(report *r, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void rep(report *r, const char *fmt, ...) {
    if (!r || !r->p || r->used + 1 >= r->cap) return;
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(r->p + r->used, r->cap - r->used, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    r->used = (size_t)n >= r->cap - r->used ? r->cap - 1 : r->used + (size_t)n;
}

/* Build a snapshot from @dir. -1 = dir or index.json unusable (err set; *sig still gets index.json's stat).
 * Otherwise 0 with *out set (possibly zero schemas) and *nbad = files skipped. Each problem goes to @r and, when
 * @log, to siem_log. */
static int load_dir(const char *dir, struct snap **out, dirsig *sig, report *r, int *nbad, char *err, size_t errlen, int log) {
    *out = NULL; *nbad = 0;
    memset(sig, 0, sizeof *sig);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) { (void)snprintf(err, errlen, "schema_dir %s: %s", dir, strerror(errno)); return -1; }
    char *ib; size_t in;
    int rc = read_at(dfd, "index.json", SC_MAX_INDEX, &ib, &in, &sig->index);
    if (rc) { (void)snprintf(err, errlen, "%s/index.json: %s", dir, strerror(-rc)); close(dfd); return -1; }
    json_doc *jd = NULL;
    rc = json_parse(ib, in, &jd);
    free(ib);
    const json_val *root = rc ? NULL : json_root(jd), *list = root ? json_obj_get(root, "schemas") : NULL;
    if (!root || json_typeof(root) != JSON_OBJ || json_obj_len(root) != 1 || !list || json_typeof(list) != JSON_ARR
        || json_arr_len(list) > SC_MAX_SCHEMAS) {
        (void)snprintf(err, errlen, "%s/index.json: must be {\"schemas\":[file, ... at most %d]}", dir, SC_MAX_SCHEMAS);
        json_free(jd); close(dfd); return -1;
    }
    struct snap *s = calloc(1, sizeof *s);
    if (!s) { (void)snprintf(err, errlen, "out of memory"); json_free(jd); close(dfd); return -1; }
    atomic_init(&s->ref, 1);
    for (size_t i = 0; i < json_arr_len(list); i++) {
        const json_val *e = json_arr_at(list, i);
        char msg[300];
        msg[0] = 0;
        if (json_typeof(e) != JSON_STR || !name_ok(e->u.str, e->len)) {
            (void)snprintf(msg, sizeof msg, "index.json schemas[%zu]: bad file name (want [A-Za-z0-9._-]+.json, no '/')", i);
            goto bad;
        }
        const char *name = e->u.str;
        for (size_t j = 0; j < sig->n; j++)
            if (strcmp(sig->names[j], name) == 0) { (void)snprintf(msg, sizeof msg, "%s: listed twice in index.json", name); goto bad; }
        size_t k = sig->n++;
        memcpy(sig->names[k], name, e->len + 1);
        char *fb; size_t fn;
        if ((rc = read_at(dfd, name, SC_MAX_FILE, &fb, &fn, &sig->files[k]))) {
            (void)snprintf(msg, sizeof msg, "%s: %s", name, rc == -EFBIG ? "larger than 256 KiB" : strerror(-rc));
            goto bad;
        }
        json_doc *fd = NULL;
        rc = json_parse(fb, fn, &fd);
        free(fb);
        if (rc) { (void)snprintf(msg, sizeof msg, "%s: not valid JSON (%s)", name, strerror(-rc)); goto bad; }
        schema_t tmp;
        memset(&tmp, 0, sizeof tmp);
        vctx v = { .ar = &tmp.ar };
        int ok = parse_schema(&v, json_root(fd), &tmp);
        json_free(fd);
        if (!ok) { (void)snprintf(msg, sizeof msg, "%s: %s", name, v.err); ar_free(&tmp.ar); goto bad; }
        for (size_t j = 0; j < s->n; j++)
            if (strcmp(s->v[j]->id, tmp.id) == 0) {
                (void)snprintf(msg, sizeof msg, "%s: duplicate id '%s' (first loaded wins)", name, tmp.id);
                ar_free(&tmp.ar); goto bad;
            }
        schema_t *sc = ar_alloc(&tmp.ar, sizeof *sc);
        if (!sc) { (void)snprintf(msg, sizeof msg, "%s: out of memory", name); ar_free(&tmp.ar); goto bad; }
        *sc = tmp;      /* the arena now holds its own owner; sc->ar is the live copy */
        sc->snap = s;
        s->v[s->n++] = sc;
        sig->ok[k] = 1;
        rep(r, "schema %s: ok (%s v%d, os %s, %s%s)\n", name, sc->id, sc->version, sc->os,
            sc->enabled ? "enabled" : "disabled", sc->model != SCHEMA_MODEL_NONE ? ", process tree" : "");
        continue;
    bad:
        (*nbad)++;
        rep(r, "schema %s\n", msg);
        if (log) siem_log("schema: %s (file skipped)", msg);
    }
    json_free(jd);
    close(dfd);
    *out = s;
    return 0;
}

static int64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static void install(struct snap *n) {
    (void)pthread_mutex_lock(&g_lock);
    struct snap *old = g_cur;
    g_cur = n;
    (void)pthread_mutex_unlock(&g_lock);
    snap_unref(old);
}
static void log_loaded(const struct snap *s, int nbad) {
    size_t en = 0;
    for (size_t i = 0; i < s->n; i++) en += s->v[i]->enabled;
    siem_log("schema: %zu loaded (%zu enabled), %d skipped, from %s", s->n, en, nbad, g_dir);
}

/* ---------- public API ---------- */
int schema_registry_init(const char *dir, char *err, size_t errlen) {
    char e2[16];
    if (!err || !errlen) { err = e2; errlen = sizeof e2; }
    err[0] = 0;
    if (!dir || !*dir || strlen(dir) >= sizeof g_dir) { (void)snprintf(err, errlen, "schema_dir: bad path"); return -1; }
    if (pthread_mutex_lock(&g_reload) != 0) { (void)snprintf(err, errlen, "lock"); return -1; }
    struct snap *s;
    dirsig sig;
    int nbad;
    if (load_dir(dir, &s, &sig, NULL, &nbad, err, errlen, 1) != 0) { (void)pthread_mutex_unlock(&g_reload); return -1; }
    (void)snprintf(g_dir, sizeof g_dir, "%s", dir);
    g_sig = sig;
    install(s);
    log_loaded(s, nbad);
    atomic_store(&g_last_check_ms, mono_ms());
    atomic_store(&g_inited, 1);
    (void)pthread_mutex_unlock(&g_reload);
    return 0;
}

/* Index in @nw of a file that loaded in @old and fails in @nw, or -1. Removing a file from index.json is allowed. */
static int regressed(const dirsig *old, const dirsig *nw) {
    for (size_t i = 0; i < nw->n; i++) {
        if (nw->ok[i]) continue;
        for (size_t j = 0; j < old->n; j++)
            if (old->ok[j] && strcmp(old->names[j], nw->names[i]) == 0) return (int)i;
    }
    return -1;
}

void schema_registry_maybe_reload(void) {
    if (!atomic_load(&g_inited)) return;
    int64_t now = mono_ms();
    long long last = atomic_load_explicit(&g_last_check_ms, memory_order_relaxed);
    if (now - last < 1000) return;
    if (!atomic_compare_exchange_strong(&g_last_check_ms, &last, now)) return;   /* another thread checks */
    if (pthread_mutex_trylock(&g_reload) != 0) return;
    int changed = 0, rc;
    int dfd = open(g_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    fsig f;
    if (dfd < 0) memset(&f, 0, sizeof f); else fsig_at(dfd, "index.json", &f);
    if (!fsig_eq(&f, &g_sig.index)) changed = 1;
    for (size_t i = 0; !changed && dfd >= 0 && i < g_sig.n; i++) {
        fsig_at(dfd, g_sig.names[i], &f);
        if (!fsig_eq(&f, &g_sig.files[i])) changed = 1;
    }
    if (dfd >= 0) close(dfd);
    if (changed) {
        struct snap *s;
        dirsig sig;
        int nbad;
        char err[300];
        if (load_dir(g_dir, &s, &sig, NULL, &nbad, err, sizeof err, 1) != 0) {
            siem_log("schema: reload failed, keeping the previous schemas: %s", err);
            g_sig.index = sig.index;   /* don't retry until index.json changes again */
        } else if ((rc = regressed(&g_sig, &sig)) >= 0) {
            siem_log("schema: reload rejected, keeping the previous schemas: %s loaded before and now fails", sig.names[rc]);
            snap_unref(s);
            /* Retry only once something changes again; ok[] stays "served by the kept snapshot", by name. */
            for (size_t i = 0; i < sig.n; i++) {
                sig.ok[i] = 0;
                for (size_t j = 0; j < g_sig.n; j++)
                    if (g_sig.ok[j] && strcmp(g_sig.names[j], sig.names[i]) == 0) sig.ok[i] = 1;
            }
            g_sig = sig;
        } else {
            g_sig = sig;
            install(s);
            log_loaded(s, nbad);
        }
    }
    (void)pthread_mutex_unlock(&g_reload);
}

void schema_registry_shutdown(void) {
    (void)pthread_mutex_lock(&g_reload);
    atomic_store(&g_inited, 0);
    install(NULL);
    memset(&g_sig, 0, sizeof g_sig);
    (void)pthread_mutex_unlock(&g_reload);
}

int schema_registry_check(const char *dir, char *report_buf, size_t replen) {
    report r = { report_buf, replen, 0 };
    if (report_buf && replen) report_buf[0] = 0;
    if (!dir || !*dir) { rep(&r, "schema_dir: empty\n"); return -1; }
    struct snap *s;
    dirsig sig;
    int nbad;
    char err[300];
    if (load_dir(dir, &s, &sig, &r, &nbad, err, sizeof err, 0) != 0) { rep(&r, "%s\n", err); return -1; }
    snap_unref(s);
    return nbad;
}

const schema_t *schema_acquire_detect(const uint8_t *body, size_t len) {
    if (!body_ok(body, len)) return NULL;
    struct snap *s = snap_acquire_cur();
    if (!s) return NULL;
    for (size_t i = 0; i < s->n; i++) {
        const schema_t *sc = s->v[i];
        if (sc->enabled && cond_eval(sc->detect, body, len)) return sc;   /* keeps the reference */
    }
    snap_unref(s);
    return NULL;
}
const schema_t *schema_acquire_id(const char *id) {
    if (!id) return NULL;
    struct snap *s = snap_acquire_cur();
    if (!s) return NULL;
    for (size_t i = 0; i < s->n; i++)
        if (s->v[i]->enabled && strcmp(s->v[i]->id, id) == 0) return s->v[i];
    snap_unref(s);
    return NULL;
}
void schema_release(const schema_t *s) { if (s) snap_unref(s->snap); }

const char *schema_id(const schema_t *s) { return s ? s->id : NULL; }
int schema_version(const schema_t *s) { return s ? s->version : 0; }
const char *schema_os(const schema_t *s) { return s ? s->os : NULL; }
bool schema_has_process(const schema_t *s) { return s && s->model != SCHEMA_MODEL_NONE; }
schema_model schema_process_model(const schema_t *s) { return s ? s->model : SCHEMA_MODEL_NONE; }

bool schema_cond_eval(const schema_t *s, int which, const uint8_t *body, size_t len) {
    if (!s || which < 0 || !body_ok(body, len)) return false;
    const cond *c = NULL;
    if (which == SCHEMA_COND_DETECT) c = s->detect;
    else if (which == SCHEMA_COND_EXEC) c = s->exec_match;
    else if (which == SCHEMA_COND_COMPLETE) c = s->complete;
    else if ((size_t)(which - SCHEMA_COND_ACTIVITY0) < s->nact) c = s->act[which - SCHEMA_COND_ACTIVITY0].match;
    return c ? cond_eval(c, body, len) : false;
}
const char *schema_path(const schema_t *s, int which) {
    return (s && which >= 0 && which < SCHEMA_P__COUNT) ? s->paths[which] : NULL;
}
size_t schema_activity_count(const schema_t *s) { return s ? s->nact : 0; }
const char *schema_activity_kind(const schema_t *s, size_t i) { return (s && i < s->nact) ? s->act[i].kind : NULL; }
const char *schema_activity_key(const schema_t *s, size_t i) { return (s && i < s->nact) ? s->act[i].key : NULL; }

size_t schema_index_paths(char ***out) {
    if (!out) return 0;
    *out = NULL;
    struct snap *s = snap_acquire_cur();
    if (!s) return 0;
    char **v = calloc(SC_MAX_SCHEMAS * SC_MAX_IDXPATHS, sizeof *v);
    size_t n = 0;
    for (size_t i = 0; v && i < s->n; i++) {
        if (!s->v[i]->enabled) continue;
        for (size_t j = 0; j < s->v[i]->nidx; j++) {
            const char *p = s->v[i]->idx[j];
            size_t k = 0;
            while (k < n && strcmp(v[k], p) != 0) k++;
            if (k < n) continue;
            if (!(v[n] = strdup(p))) { schema_index_paths_free(v, n); v = NULL; n = 0; break; }
            n++;
        }
    }
    snap_unref(s);
    if (v && n == 0) { free(v); v = NULL; }
    *out = v;
    return n;
}
void schema_index_paths_free(char **v, size_t n) {
    if (!v) return;
    for (size_t i = 0; i < n; i++) free(v[i]);
    free(v);
}
