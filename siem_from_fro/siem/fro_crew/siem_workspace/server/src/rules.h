/* rules.h — enabled basic/simple/hex rules compiled into one refcounted Aho-Corasick snapshot. OWNER: crew-1. */
#ifndef SIEM_RULES_H
#define SIEM_RULES_H
#include "ac.h"
#include "mongo.h"
#include "json.h"
#include "notify.h"

#define RULE_TERMS_MAX 16     /* D36: present 1..16, absent 0..16 */
#define RULE_TERM_MAX_B 1024
#define RULE_SOURCES_MAX 256  /* D49: webhook ids per rule, 1..256 */
#define RULE_EMAIL_MAX 254    /* D62: one address */
enum { RULE_SIMPLE, RULE_HEX, RULE_BASIC };   /* alert mode */
/* D49: the rule's sources are snap->src[src_off .. src_off+nsrc), sorted (nsrc >= 1). */
typedef struct rule_meta { uint8_t oid[12]; char name[129]; uint8_t mode, email; uint16_t nsrc; uint32_t src_off; uint8_t to_n; char to[RULE_EMAIL_MAX + 1]; } rule_meta;   /* email, to: D62 */
/* term[i] describes automaton pattern i (D36: every present/absent term of every rule is one pattern). */
typedef struct rule_term { int rule; uint8_t absent; } rule_term;

typedef struct rules_snap {
    _Atomic int ref;
    ac_automaton *ac;
    rule_meta *meta;     /* meta[r] describes rule r */
    rule_term *term;     /* term[i] maps automaton pattern i to its rule */
    uint8_t (*src)[12];  /* every rule's sorted sources, back to back */
    int n, nterms;
} rules_snap;

/* Category name → bit (1..5), 0 if not a known category. */
unsigned rules_cat_bit(const char *s, size_t n);

/* Compile a rule pattern. hex = mode "hex" (D23): hex pairs with optional braces, compiled as if wrapped in "{ }";
 * otherwise ac_pattern_compile as-is ("simple"). Same returns as ac_pattern_compile; an all-wildcard pattern is -EINVAL. */
int rules_compile(int hex, const char *p, size_t n, ac_rule *out, char *err, size_t errn);

/* Reload enabled basic + legacy simple/hex rules from the `rules` collection and publish a new snapshot (serialized).
 * A stored rule that does not compile is skipped and logged. 0 or negative errno (old snapshot kept). */
int rules_rebuild(mongo_conn *c);
/* D36 basic-rule terms: present 1..RULE_TERMS_MAX, absent 0..RULE_TERMS_MAX, each 1..RULE_TERM_MAX_B bytes, no NUL,
 * compiling with @rules_compile(0, ...) (text, or "{ hex }"). 0, or -EINVAL with a reason naming the term in err. */
int rules_terms_check(const str_t *present, int np, const str_t *absent, int na, char *err, size_t errn);
/* Publishes ac/meta/term/src (ownership passes to the snapshot). Used by rules_rebuild and tests. */
int rules_publish(ac_automaton *ac, rule_meta *meta, int n, rule_term *term, int nterms, uint8_t (*src)[12]);
int rules_loaded(void);          /* 1 once any snapshot was published */
uint64_t rules_gen(void);        /* bumps on every publish: cheap "did it change" check */
int rules_count(void);           /* rules in the current snapshot (lock-free) */
rules_snap *rules_acquire(void); /* NULL before the first publish */
void rules_release(rules_snap *s);
void rules_fini(void);
/* D49: $pull webhook oid from every rule's sources; rules left with none get enabled:false; bumps the D34 rules gen.
 * Runs on the caller's connection. 0 or negative errno. */
int rules_drop_source(mongo_conn *c, const uint8_t oid[12]);
/* D49 migration (siemd start, before serving): rules with categories and no sources get sources = the webhooks of
 * those categories (none listed = all webhooks), categories removed; [] → enabled:false. Idempotent. 0 or -errno.
 * Originals are first copied unchanged into rules_m8_backup (same _id, first copy kept); if that fails nothing is rewritten. */
int rules_migrate_sources(void);
/* The same on c with named collections (tests). */
int rules_migrate_sources_in(mongo_conn *c, const char *rules, const char *hooks, const char *backup);
/* D49 source sets. A rule's sources are a sorted, duplicate-free array of 1..RULE_SOURCES_MAX webhook ObjectIds. */
/* JSON array of 24-hex ids (POST /api/rules). Count, or -EINVAL (not an array, empty, too many, bad id). */
int rules_sources_from_json(const json_val *a, uint8_t out[RULE_SOURCES_MAX][12]);
/* D51: one POST/PUT /api/rules body. The str_t values point into the parsed JSON doc, so keep it alive while using them. */
typedef struct rule_def {
    str_t name, mode, pat, terms[2][RULE_TERMS_MAX];   /* terms[0] present, [1] absent */
    str_t email_to;                                    /* D62: valid address or empty (= notify_default_to) */
    int nterm[2], nsrc, enabled, basic, email, have_email, have_to;   /* have_*: key present in the body */
    uint8_t src[RULE_SOURCES_MAX][12];
} rule_def;
/* Validates the body (no DB access; the caller still runs rules_sources_exist). 0, -EINVAL with err set, or -ENOMEM. */
int rules_def_parse(const json_val *root, rule_def *r, char *err, size_t errn);
/* Stored BSON array of ObjectIds (NULL = missing). Count, or -EINVAL as above. */
int rules_sources_from_bson(const uint8_t *arr, size_t n, uint8_t out[RULE_SOURCES_MAX][12]);
/* 0 if every id names a webhook, -ENOENT if one does not (→ 400 unknown_source), other negative errno = db error. */
int rules_sources_exist(mongo_conn *c, const uint8_t src[][12], int n);
/* Appends key: [ObjectId, ...]. */
void rules_sources_append(bson_t *d, const char *key, const uint8_t src[][12], int n);
/* Appends ["hex", ...] for a stored sources array (NULL = []; non-ObjectId elements skipped). 0 or -ENOMEM. */
int rules_sources_json(buf_t *b, const uint8_t *arr, size_t n);
/* 1 if oid is in the sorted array src[0..n). */
static inline int rules_src_has(const uint8_t (*src)[12], int n, const uint8_t oid[12]) {
    int lo = 0, hi = n;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2, c = memcmp(src[mid], oid, 12);
        if (c == 0) return 1;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return 0;
}
/* D49 migration choice (pure): webhooks whose category bit is in rule_cats (0 = every webhook) → their indexes in
 * out[] (room for nhooks). Same semantics as the old category scope, so migrated rules match what they matched. */
int rules_migrate_select(unsigned rule_cats, const unsigned *hook_bits, int nhooks, int *out);
/* D62 email-on-alert fields, shared by rules (rule alerts) and webhooks (hit alerts). */
/* Reads email_on_alert / email_to from a stored rule or webhook doc. A stored address that is not a valid one
 * (notify_addr_ok) is dropped, so the mailer falls back to notify_default_to. */
static inline void rules_email_from_bson(const uint8_t *d, size_t l, int *email, char to[RULE_EMAIL_MAX + 1], size_t *to_n) {
    bson_iter it;
    str_t s;
    *email = 0; *to_n = 0; to[0] = '\0';
    if (bson_find(d, l, "email_on_alert", &it) == 1) (void)bson_iter_bool(&it, email);
    if (bson_find(d, l, "email_to", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && s.n && s.n <= RULE_EMAIL_MAX &&
        notify_addr_ok(s.p, s.n) == 1) {
        memcpy(to, s.p, s.n); to[s.n] = '\0'; *to_n = s.n;
    }
}
/* The alert side: email_state:"pending" (+ email_to when set) if the source has email_on_alert. */
static inline void alert_email_append(bson_t *a, int email, const char *to, size_t to_n) {
    if (!email) return;
    bson_append_cstr(a, "email_state", "pending");
    if (to_n) bson_append_utf8(a, "email_to", to, to_n);
}
/* ,"email_on_alert":b[,"email_to":"…"] for the GET lists; email_to is omitted when empty (= default recipient).
 * 0 or -ENOMEM. */
static inline int rules_email_json(buf_t *b, int email, str_t to) {
    int rc = buf_append_str(b, email ? ",\"email_on_alert\":true" : ",\"email_on_alert\":false");
    if (rc || !to.n) return rc;
    rc = buf_append_str(b, ",\"email_to\":");
    return rc ? rc : json_write_str(b, to.p, to.n);
}
/* A JSON email_to value: "" or one valid address. 1 = ok. */
static inline int rules_email_ok(str_t s) { return s.n == 0 || (s.n <= RULE_EMAIL_MAX && notify_addr_ok(s.p, s.n) == 1); }
#endif
