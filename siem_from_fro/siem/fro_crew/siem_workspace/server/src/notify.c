/* notify.c — email on alert (PLAN.md M13 D62 + D65): siemd mailer thread polling pending alerts, at most one email
 * per (alert type, recipient) per throttle window, rolling 24 h cap, GET /api/notify/status, POST /api/notify/test.
 * OWNER: crew-1.
 * The SMTP password is read from smtp_secret_file for every send and wiped right after; it is never logged. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "notify.h"
#include "bson.h"
#include "config.h"
#include "dbpool.h"
#include "hook.h"
#include "json.h"
#include "mongo.h"
#include "net.h"
#include "smtp.h"
#include <pthread.h>
#include <stdio.h>
#include <time.h>

#define BATCH_MAX   500
#define DIGEST_MAX  50
#define MAX_TRIES   3
#define TEST_GAP_MS 10000
#define DAY_MS      86400000LL
#define DAY_CAP_MAX 100000
#define QUERY_MS    10000
#define THROT_MAX   4096   /* (type, recipient) windows tracked; expired ones are reused */
#define LOG_TTL_S   (2 * 86400)   /* notify_log rows live 2 days (TTL index "at_ttl") */
#define LOG_ERR_INTERRUPTED "send interrupted before its result was logged"

typedef struct { uint8_t hit, id[12]; char to[256]; int64_t last; } tslot;   /* type key: rule_id or ("hit", webhook_id) */

static struct {
    int enabled, configured, port, throttle_ms, poll_ms, max_per_day;
    char host[256], secret[CFG_STR_MAX], from[256], default_to[256], coll[64], log_coll[64];
    char base[CFG_STR_MAX];                /* D67: base_url without trailing '/', for links in email bodies only */
    int ring_head, ring_n;                 /* send attempts in the rolling 24 h (tests count, D65) */
    int seeded;                            /* M13-P: ring loaded from notify_log; until then the cap counts as reached */
    int seed_logged, idx_done;
    int64_t last_sent_at, last_test_ms;
    char last_error[128];
} G = { .coll = "alerts", .log_coll = "notify_log" };
static int64_t g_ring[DAY_CAP_MAX];
static tslot g_throt[THROT_MAX];
static int g_nthrot;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv;
static pthread_t g_thr;
static int g_on, g_stop;

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int label_ok(const char *s, size_t n) {
    if (n == 0 || n > 63 || s[0] == '-' || s[n - 1] == '-') return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-')) return 0;
    return 1;
}

int notify_addr_ok(const char *s, size_t n) {
    if (!s || n == 0 || n > 254) return 0;
    const char *at = memchr(s, '@', n);
    if (!at) return 0;
    size_t ll = (size_t)(at - s), dl = n - ll - 1;
    if (ll == 0 || ll > 64 || dl < 3 || memchr(at + 1, '@', dl)) return 0;
    for (size_t i = 0; i < ll; i++) {   /* dot-atom: printable ASCII minus specials, no leading/trailing/double dot */
        unsigned char ch = (unsigned char)s[i];
        if (ch <= 0x20 || ch >= 0x7f || strchr("()<>[]:;@\\,\"", ch)) return 0;
        if (ch == '.' && (i == 0 || i == ll - 1 || s[i - 1] == '.')) return 0;
    }
    const char *d = at + 1, *e = d + dl;
    int labels = 0;
    while (d < e) {
        const char *dot = memchr(d, '.', (size_t)(e - d));
        size_t l = dot ? (size_t)(dot - d) : (size_t)(e - d);
        if (!label_ok(d, l)) return 0;
        labels++;
        d += l + (dot ? 1 : 0);
        if (dot && d == e) return 0;   /* trailing dot */
    }
    return labels >= 2;
}

/* user=… / pass=… lines. Returns 0, or <0 (-EACCES bad mode/owner, -EINVAL bad content). */
static int load_secret(const char *path, char user[256], char pass[256]) {
    char *buf; size_t n;
    int rc = config_read_private(path, &buf, &n);
    if (rc) return rc;
    user[0] = pass[0] = 0;
    rc = 0;
    for (char *p = buf, *end = buf + n; p < end && !rc; ) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        size_t adv = ll + (nl ? 1 : 0);
        if (ll && p[ll - 1] == '\r') ll--;
        char *dst = NULL;
        if (ll >= 5 && memcmp(p, "user=", 5) == 0) dst = user;
        else if (ll >= 5 && memcmp(p, "pass=", 5) == 0) dst = pass;
        else if (ll && p[0] != '#') rc = -EINVAL;
        if (dst) {
            if (ll - 5 == 0 || ll - 5 > 255 || memchr(p + 5, 0, ll - 5)) rc = -EINVAL;
            else { memcpy(dst, p + 5, ll - 5); dst[ll - 5] = 0; }
        }
        p += adv;
    }
    secure_zero(buf, n);
    free(buf);
    if (!rc && (!user[0] || !pass[0])) rc = -EINVAL;
    if (rc) { explicit_bzero(pass, 256); user[0] = 0; }
    return rc;
}

/* Bounded copy; config validation keeps these short, so truncation would only shorten a bad value. */
static void scpy(char *d, size_t n, const char *s) { size_t l = strnlen(s, n - 1); memcpy(d, s, l); d[l] = 0; }

/* D67: email links derive from base_url. config.c validates it already; check again (defence in depth): https://,
 * printable ASCII only (no CR/LF/space: it lands in the body, never in a header), trailing '/'s dropped.
 * Writes "" and returns -EINVAL when unusable. */
static int base_set(char *d, size_t dn, const char *u) {
    size_t n = u ? strnlen(u, dn) : 0;
    d[0] = 0;
    if (n >= dn) return -EINVAL;
    while (n && u[n - 1] == '/') n--;
    if (n <= 8 || memcmp(u, "https://", 8) != 0) return -EINVAL;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)u[i] <= 0x20 || (unsigned char)u[i] >= 0x7f) return -EINVAL;
    memcpy(d, u, n);
    d[n] = 0;
    return 0;
}

/* Snapshot of the link base (under g_mu: notify_configure may run on another thread in tests). */
static void base_get(char *d, size_t dn) {
    pthread_mutex_lock(&g_mu);
    scpy(d, dn, G.base);
    pthread_mutex_unlock(&g_mu);
}

int notify_configure(const siem_config *c) {
    char user[256], pass[256];
    pthread_mutex_lock(&g_mu);
    G.enabled = c->notify_enabled; G.port = c->smtp_port;
    G.throttle_ms = c->notify_throttle_ms; G.poll_ms = c->notify_poll_ms; G.max_per_day = c->notify_max_per_day;
    G.configured = 0; G.ring_head = G.ring_n = 0; G.seeded = G.seed_logged = G.idx_done = 0; g_nthrot = 0; G.last_sent_at = 0; G.last_test_ms = 0; G.last_error[0] = 0;
    scpy(G.host, sizeof G.host, c->smtp_host);
    (void)snprintf(G.secret, sizeof G.secret, "%s", c->smtp_secret_file);
    scpy(G.default_to, sizeof G.default_to, c->notify_default_to);
    int brc = base_set(G.base, sizeof G.base, c->base_url);
    pthread_mutex_unlock(&g_mu);
    if (brc) {   /* links would be wrong or unsafe: no email rather than a bad one */
        siem_log("notify: base_url is not a usable https URL for email links: email disabled");
        return 0;
    }
    int rc = load_secret(c->smtp_secret_file, user, pass);
    explicit_bzero(pass, sizeof pass);
    if (rc) {
        siem_log("notify: %s unusable (%s; need a regular file of ours, mode 0600, user=/pass= lines): email disabled",
                 c->smtp_secret_file, strerror(-rc));
        return 0;
    }
    const char *from = c->notify_from[0] ? c->notify_from : user;
    pthread_mutex_lock(&g_mu);
    scpy(G.from, sizeof G.from, from);
    G.configured = notify_addr_ok(G.from, strlen(G.from)) && notify_addr_ok(G.default_to, strlen(G.default_to)) && G.host[0] &&
                   G.base[0];
    pthread_mutex_unlock(&g_mu);
    if (!G.configured) siem_log("notify: notify_from/smtp user is not a valid address: email disabled");
    explicit_bzero(user, sizeof user);
    return 0;
}

void notify_set_collection(const char *coll) { (void)snprintf(G.coll, sizeof G.coll, "%s", coll); }

/* Under g_mu: drop ring entries older than 24 h; returns the sends in the rolling day. */
static int day_count(int64_t now) {
    while (G.ring_n && g_ring[G.ring_head] <= now - DAY_MS) { G.ring_head = (G.ring_head + 1) % DAY_CAP_MAX; G.ring_n--; }
    return G.ring_n;
}

/* Reserve one send in the rolling 24 h; 0 = over notify_max_per_day, or the count is unknown (notify_log not read
 * yet: fail safe, M13-P). */
static int cap_take(int64_t now) {
    pthread_mutex_lock(&g_mu);
    int ok = G.seeded && day_count(now) < G.max_per_day;
    if (ok) g_ring[(G.ring_head + G.ring_n++) % DAY_CAP_MAX] = now;
    pthread_mutex_unlock(&g_mu);
    return ok;
}

/* Give back a reservation that was never attempted (its log row could not be written). Only the newest entry can be
 * popped; if another send came after it, the slot stays used (over-counting is the safe side). */
static void cap_refund(int64_t at) {
    pthread_mutex_lock(&g_mu);
    if (G.ring_n && g_ring[(G.ring_head + G.ring_n - 1) % DAY_CAP_MAX] == at) G.ring_n--;
    pthread_mutex_unlock(&g_mu);
}

/* Mailer thread only. Window slot of (type, to); NULL if the table is full of open windows. */
static tslot *throt_slot(int hit, const uint8_t id[12], const char *to, int64_t now, int throttle_ms) {
    tslot *spare = NULL;
    for (int i = 0; i < g_nthrot; i++) {
        tslot *t = &g_throt[i];
        if (t->hit == hit && memcmp(t->id, id, 12) == 0 && strcmp(t->to, to) == 0) return t;
        if (!spare && t->last <= now - throttle_ms) spare = t;
    }
    if (!spare && g_nthrot < THROT_MAX) spare = &g_throt[g_nthrot++];
    if (spare) { spare->hit = (uint8_t)hit; memcpy(spare->id, id, 12); (void)snprintf(spare->to, sizeof spare->to, "%s", to); spare->last = 0; }
    return spare;
}

/* Test hook (notify_test.c): connect/io timeouts. */
int notify_connect_ms = 10000, notify_io_ms = 30000;

static int send_mail(const char *to, const char *subject, const char *body, char *err, size_t errn) {
    char user[256], pass[256], host[256], secret[CFG_STR_MAX], from[256];
    pthread_mutex_lock(&g_mu);
    memcpy(host, G.host, sizeof host); memcpy(secret, G.secret, sizeof secret); memcpy(from, G.from, sizeof from);
    int port = G.port;
    pthread_mutex_unlock(&g_mu);
    int rc = load_secret(secret, user, pass);
    if (rc) (void)snprintf(err, errn, "smtp secret unreadable");
    else {
        smtp_cfg sc = { .host = host, .port = port, .user = user, .pass = pass, .connect_ms = notify_connect_ms, .io_ms = notify_io_ms };
        rc = smtp_send(&sc, from, to, subject, body, err, errn);
    }
    explicit_bzero(pass, sizeof pass);
    explicit_bzero(user, sizeof user);
    pthread_mutex_lock(&g_mu);
    if (rc == 0) { G.last_sent_at = now_ms(); G.last_error[0] = 0; }
    else (void)snprintf(G.last_error, sizeof G.last_error, "%s", err);
    pthread_mutex_unlock(&g_mu);
    return rc;
}

/* ---- mailer pass ---- */

typedef struct {
    uint8_t id[12], wid[12], rid[12], eid[12];
    int hit, has_wid, has_eid, attempts, state;   /* state: 0 untouched, 1 sent, 2 failed attempt */
    int64_t at;
    char rule[129], cat[48], to[256];
    const char *err;
} pend;
typedef struct { pend *v; int n; } pvec;
typedef struct { uint8_t id[12]; char name[129]; } wname;
typedef struct { wname *v; int n, cap; } wvec;

static void copy_clean(char *dst, size_t dn, const char *s, size_t n) {   /* control chars → '?' */
    size_t i = 0;
    for (; i < n && i + 1 < dn; i++) dst[i] = ((unsigned char)s[i] < 0x20 || s[i] == 0x7f) ? '?' : s[i];
    dst[i] = 0;
}

/* ---- send log (M13-P): notify_log {_id, at, kind: "digest"|"test", ok, err?}, TTL 2 days on `at`. No address is
 * stored: the cap needs only a count. A row is written BEFORE each SMTP attempt (ok:false) and its result after, so a
 * crash mid-send still counts. The in-memory ring is a cache seeded from it; until seeded, no email goes out. ---- */

void notify_set_log_collection(const char *coll) {
    pthread_mutex_lock(&g_mu);
    (void)snprintf(G.log_coll, sizeof G.log_coll, "%s", coll);
    G.idx_done = 0;
    pthread_mutex_unlock(&g_mu);
}

static void log_coll(char out[64]) { pthread_mutex_lock(&g_mu); memcpy(out, G.log_coll, 64); pthread_mutex_unlock(&g_mu); }

/* createIndexes {at:1} expireAfterSeconds 2 days. Idempotent; needs only readWrite (no collMod). */
static int log_index(mongo_conn *c, const char *coll) {
    bson_t cmd;
    bson_init(&cmd);
    bson_append_cstr(&cmd, "createIndexes", coll);
    bson_append_array_begin(&cmd, "indexes");
    bson_append_doc_begin(&cmd, "0");
    bson_append_doc_begin(&cmd, "key"); bson_append_int32(&cmd, "at", 1); bson_append_doc_end(&cmd);
    bson_append_cstr(&cmd, "name", "at_ttl");
    bson_append_int32(&cmd, "expireAfterSeconds", LOG_TTL_S);
    bson_append_doc_end(&cmd);
    bson_append_array_end(&cmd);
    buf_t rep = { 0 };
    int rc = bson_finish(&cmd);
    if (!rc) rc = mongo_command(c, &cmd, &rep);
    bson_free(&cmd); buf_free(&rep);
    return rc;
}

typedef struct { int64_t now, *at, last_ok; int n, have_ok, have_last; char last_err[128]; } seedst;

static int seed_cb(const uint8_t *d, size_t l, void *ud) {   /* rows come newest first */
    seedst *s = ud;
    bson_iter it;
    int64_t at = s->now;   /* a row without a valid `at` still counts (as now) */
    int ok = 0;
    str_t e;
    if (bson_find(d, l, "at", &it) == 1) (void)bson_iter_datetime(&it, &at);
    if (bson_find(d, l, "ok", &it) == 1 && bson_iter_bool(&it, &ok) != 0) ok = 0;
    if (!s->have_last) {
        s->have_last = 1;
        if (!ok) {
            if (bson_find(d, l, "err", &it) == 1 && bson_iter_utf8(&it, &e) == 0 && e.n) copy_clean(s->last_err, sizeof s->last_err, e.p, e.n);
            else scpy(s->last_err, sizeof s->last_err, LOG_ERR_INTERRUPTED);
        }
    }
    if (ok && !s->have_ok) { s->have_ok = 1; s->last_ok = at; }
    int in_day = at > s->now - DAY_MS;
    if (in_day && s->n < DAY_CAP_MAX) s->at[s->n++] = at;
    return !in_day && s->have_ok;   /* past the day and last_sent_at known: done */
}

/* Load the rolling-day count, last_sent_at and last_error from notify_log (and make its TTL index). 0 = seeded (now
 * or before); <0 = unreadable: the cap stays "reached", logged once until it works. */
static int notify_seed(mongo_conn *c) {
    pthread_mutex_lock(&g_mu);
    int done = G.seeded, idx = G.idx_done;
    pthread_mutex_unlock(&g_mu);
    if (done) return 0;
    char coll[64];
    log_coll(coll);
    seedst s = { .now = now_ms(), .at = malloc(DAY_CAP_MAX * sizeof(int64_t)) };
    int rc = c ? 0 : -EAGAIN;
    if (!s.at) rc = -ENOMEM;
    if (!rc && !idx) {
        int irc = log_index(c, coll);
        if (irc == 0 || mongo_is_open(c)) idx = 1;   /* a server-side refusal is logged once, not retried */
        if (irc && idx) siem_log("notify: %s TTL index not created: %s (%s); rows will not expire", coll, strerror(-irc), mongo_last_error(c));
        else if (irc) rc = irc;
    }
    bson_t f, so, pr;
    bson_init(&f); bson_append_doc_begin(&f, "at"); bson_append_datetime(&f, "$gt", s.now - 2 * DAY_MS); bson_append_doc_end(&f);
    bson_init(&so); bson_append_int32(&so, "at", -1);
    bson_init(&pr); bson_append_int32(&pr, "at", 1); bson_append_int32(&pr, "ok", 1); bson_append_int32(&pr, "err", 1);
    if (!rc) rc = bson_finish(&f);
    if (!rc) rc = bson_finish(&so);
    if (!rc) rc = bson_finish(&pr);
    if (!rc) rc = mongo_find_ex(c, coll, &f, &so, &pr, 0, QUERY_MS, seed_cb, &s);
    bson_free(&f); bson_free(&so); bson_free(&pr);
    pthread_mutex_lock(&g_mu);
    int log_it = 0, n = 0;
    if (rc == 0 && !G.seeded) {
        G.ring_head = 0; G.ring_n = s.n;
        for (int i = 0; i < s.n; i++) g_ring[i] = s.at[s.n - 1 - i];   /* oldest first */
        if (s.have_ok && s.last_ok > G.last_sent_at) G.last_sent_at = s.last_ok;
        if (!G.last_error[0] && s.last_err[0]) scpy(G.last_error, sizeof G.last_error, s.last_err);
        G.seeded = 1; G.seed_logged = 0; G.idx_done = idx;
        log_it = 1; n = s.n;
    } else if (rc) {
        G.idx_done = idx;
        log_it = !G.seed_logged; G.seed_logged = 1;
    }
    pthread_mutex_unlock(&g_mu);
    if (log_it && rc == 0) siem_log("notify: send log read: %d email attempt(s) in the last 24 h", n);
    else if (log_it) siem_log("notify: send log %s unreadable (%s%s%s): daily cap held as reached until it can be read",
                              coll, strerror(-rc), c && rc != -EINVAL ? ", " : "", c && rc != -EINVAL ? mongo_last_error(c) : "");   /* EINVAL: refused locally, no server error */
    free(s.at);
    return rc;
}

/* Row for one attempt, before it is made. 0 or <0 (then the email must not be sent). */
static int log_begin(mongo_conn *c, const char *kind, int64_t at, uint8_t id[12]) {
    if (!c) return -EAGAIN;
    char coll[64];
    log_coll(coll);
    bson_t d;
    bson_init(&d);
    int rc = bson_oid_generate(id);
    bson_append_oid(&d, "_id", id);
    bson_append_datetime(&d, "at", at);
    bson_append_cstr(&d, "kind", kind);
    bson_append_bool(&d, "ok", 0);
    if (!rc) rc = bson_finish(&d);
    if (!rc) rc = mongo_insert_one(c, coll, &d);
    bson_free(&d);
    if (rc) {
        char sid[7];
        oid_short(id, sid);
        siem_log("notify: send log row %s not written: %s (%s); email not sent", sid, strerror(-rc), mongo_last_error(c));
    }
    return rc;
}

/* Result of the attempt. Failure is only logged: the row already counts toward the cap. */
static void log_end(mongo_conn *c, const uint8_t id[12], int ok, const char *err) {
    char coll[64], sid[7];
    log_coll(coll);
    oid_short(id, sid);
    if (!c) { siem_log("notify: send log row %s result not written (db unavailable)", sid); return; }
    bson_t f, u;
    bson_init(&f); bson_append_oid(&f, "_id", id);
    bson_init(&u); bson_append_doc_begin(&u, "$set");
    bson_append_bool(&u, "ok", ok);
    if (!ok) {
        const char *e0 = err && err[0] ? err : "send failed";
        char e[128];
        copy_clean(e, sizeof e, e0, strlen(e0));   /* copy_clean stops at sizeof e - 1 */
        bson_append_cstr(&u, "err", e);
    }
    bson_append_doc_end(&u);
    int rc = bson_finish(&f);
    if (!rc) rc = bson_finish(&u);
    if (!rc) rc = mongo_update_one(c, coll, &f, &u);
    bson_free(&f); bson_free(&u);
    if (rc) siem_log("notify: send log row %s result not written: %s (%s)", sid, strerror(-rc), mongo_last_error(c));
}

static int pend_cb(const uint8_t *d, size_t l, void *ud) {
    pvec *pv = ud;
    if (pv->n >= BATCH_MAX) return 1;
    pend *p = &pv->v[pv->n];
    memset(p, 0, sizeof *p);
    bson_iter it; const uint8_t *o; str_t s; int64_t x;
    if (bson_find(d, l, "_id", &it) != 1 || bson_iter_oid(&it, &o) != 0) return 0;
    memcpy(p->id, o, 12);
    if (bson_find(d, l, "webhook_id", &it) == 1 && bson_iter_oid(&it, &o) == 0) { memcpy(p->wid, o, 12); p->has_wid = 1; }
    if (bson_find(d, l, "rule_id", &it) == 1 && bson_iter_oid(&it, &o) == 0) memcpy(p->rid, o, 12);
    if (bson_find(d, l, "event_id", &it) == 1 && bson_iter_oid(&it, &o) == 0) { memcpy(p->eid, o, 12); p->has_eid = 1; }
    if (bson_find(d, l, "kind", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "hit")) p->hit = 1;
    if (bson_find(d, l, "rule_name", &it) == 1 && bson_iter_utf8(&it, &s) == 0) copy_clean(p->rule, sizeof p->rule, s.p, s.n);
    if (bson_find(d, l, "category", &it) == 1 && bson_iter_utf8(&it, &s) == 0) copy_clean(p->cat, sizeof p->cat, s.p, s.n);
    if (bson_find(d, l, "email_to", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && s.n < sizeof p->to) copy_clean(p->to, sizeof p->to, s.p, s.n);
    if (bson_find(d, l, "email_attempts", &it) == 1 && bson_iter_as_int64(&it, &x) == 0 && x > 0 && x < 1000) p->attempts = (int)x;
    if (bson_find(d, l, "matched_at", &it) == 1) (void)bson_iter_datetime(&it, &p->at);
    pv->n++;
    return 0;
}

static int wname_cb(const uint8_t *d, size_t l, void *ud) {
    wvec *w = ud;
    bson_iter it; const uint8_t *o; str_t s;
    if (bson_find(d, l, "_id", &it) != 1 || bson_iter_oid(&it, &o) != 0) return 0;
    if (w->n == w->cap) {
        int nc = w->cap ? w->cap * 2 : 64;
        wname *nv = realloc(w->v, (size_t)nc * sizeof *nv);
        if (!nv) return 1;
        w->v = nv; w->cap = nc;
    }
    wname *e = &w->v[w->n++];
    memcpy(e->id, o, 12);
    e->name[0] = 0;
    if (bson_find(d, l, "name", &it) == 1 && bson_iter_utf8(&it, &s) == 0) copy_clean(e->name, sizeof e->name, s.p, s.n);
    return 0;
}

static const char *wh_name(const wvec *w, const pend *p) {
    if (p->has_wid) for (int i = 0; i < w->n; i++) if (memcmp(w->v[i].id, p->wid, 12) == 0) return w->v[i].name;
    return "(deleted webhook)";
}

static void iso(char out[32], int64_t ms) {
    time_t t = (time_t)(ms / 1000);
    struct tm tm;
    if (!gmtime_r(&t, &tm) || strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) (void)snprintf(out, 32, "?");
}

static void type_label(char *out, size_t n, const pend *p, const wvec *w) {
    if (p->hit) (void)snprintf(out, n, "Endpoint hit \xe2\x80\x94 %s", wh_name(w, p));
    else (void)snprintf(out, n, "%s", p->rule[0] ? p->rule : "(rule)");
}

/* D66 deep links <base>/#alert/<id>, <base>/#alerts/rule|hit/<id> (UI hash router, no slash after #); D67: base = base_url */
static const uint8_t ZERO_OID[12];

/* Plain-text body for the alerts in `idx` (metadata only, never event payloads). All of them share one type, so the
 * first line links to that type's group (D66); each listed alert is followed by its own link line. */
static int digest(buf_t *b, const char *base, const pend *v, const int *idx, int n, const wvec *w) {
    char line[700], ts[32], hex[25], type[200];
    int len;
    if (n < 1) return -EINVAL;
    const pend *p0 = &v[idx[0]];
    const uint8_t *gid = p0->hit ? (p0->has_wid ? p0->wid : NULL) : p0->rid;
    if (gid && memcmp(gid, ZERO_OID, 12) != 0) {
        bson_oid_to_hex(gid, hex);
        len = snprintf(line, sizeof line, "View all %d alert%s of this type: %s/#alerts/%s/%s\n\n", n, n == 1 ? "" : "s", base,
                       p0->hit ? "hit" : "rule", hex);
        if (len < 0 || (size_t)len >= sizeof line) return -EINVAL;
        if (buf_append(b, line, (size_t)len)) return -ENOMEM;
    }
    len = snprintf(line, sizeof line, "%d new alert%s in gaia SIEM:\n\n", n, n == 1 ? "" : "s");
    if (len < 0 || (size_t)len >= sizeof line) return -EINVAL;
    if (buf_append(b, line, (size_t)len)) return -ENOMEM;
    for (int i = 0; i < n && i < DIGEST_MAX; i++) {   /* one entry = the alert line + its link line */
        const pend *p = &v[idx[i]];
        iso(ts, p->at);
        bson_oid_to_hex(p->id, hex);
        type_label(type, sizeof type, p, w);
        len = snprintf(line, sizeof line, "%s  %s  webhook: %s  category: %s  id: %s\n",
                       ts, type, wh_name(w, p), p->cat[0] ? p->cat : "-", hex);
        if (len < 0) return -EINVAL;
        if ((size_t)len >= sizeof line) { len = (int)sizeof line - 1; line[len - 1] = '\n'; }   /* keep the link on its own line */
        if (buf_append(b, line, (size_t)len)) return -ENOMEM;
        len = snprintf(line, sizeof line, "%s/#alert/%s\n", base, hex);
        if (len < 0 || (size_t)len >= sizeof line) return -EINVAL;
        if (buf_append(b, line, (size_t)len)) return -ENOMEM;
        if (p->has_eid && strcmp(p->cat, "endpoint") == 0) {   /* M15 Q-M15-4: the category alone decides; no schema detection */
            bson_oid_to_hex(p->eid, hex);
            len = snprintf(line, sizeof line, "Process tree: %s/#tree/%s\n", base, hex);
            if (len < 0 || (size_t)len >= sizeof line) return -EINVAL;
            if (buf_append(b, line, (size_t)len)) return -ENOMEM;
        }
    }
    if (n > DIGEST_MAX) {
        len = snprintf(line, sizeof line, "+%d more\n", n - DIGEST_MAX);
        if (len < 0 || (size_t)len >= sizeof line) return -EINVAL;
        if (buf_append(b, line, (size_t)len)) return -ENOMEM;
    }
    len = snprintf(line, sizeof line, "\nReview: %s/\n", base);
    if (len < 0 || (size_t)len >= sizeof line) return -EINVAL;
    return buf_append(b, line, (size_t)len) ? -ENOMEM : buf_append_byte(b, 0);
}

/* Only email_* fields change; the filter keeps it to still-pending docs. */
static int write_back(mongo_conn *c, const pend *p, int64_t at) {
    bson_t f, u;
    bson_init(&f);
    bson_append_oid(&f, "_id", p->id);
    bson_append_cstr(&f, "email_state", "pending");
    int rc = bson_finish(&f);
    bson_init(&u);
    bson_append_doc_begin(&u, "$set");
    if (p->state == 1) { bson_append_cstr(&u, "email_state", "sent"); bson_append_datetime(&u, "email_at", at); }
    else {
        if (p->attempts + 1 >= MAX_TRIES) { bson_append_cstr(&u, "email_state", "failed"); bson_append_datetime(&u, "email_at", at); }
        bson_append_cstr(&u, "email_err", p->err ? p->err : "send failed");
    }
    bson_append_doc_end(&u);
    if (p->state == 2) { bson_append_doc_begin(&u, "$inc"); bson_append_int32(&u, "email_attempts", 1); bson_append_doc_end(&u); }
    if (rc == 0) rc = bson_finish(&u);
    if (rc == 0) rc = mongo_update_one(c, G.coll, &f, &u);
    bson_free(&f); bson_free(&u);
    return rc == -ENOENT ? 0 : rc;   /* no longer pending: nothing to do */
}

/* One poll (D65): every (type, recipient) whose throttle window is open gets ONE email covering all of its
 * pending alerts; the rest stay pending. Returns the number of emails sent, or <0. */
int notify_tick(void) {
    pvec pv = { calloc(BATCH_MAX, sizeof(pend)), 0 };
    wvec wv = { 0 };
    int *idx = calloc(BATCH_MAX, sizeof(int)), sent = 0, rc;
    char (*errs)[128] = calloc(BATCH_MAX, sizeof *errs);
    buf_t body = { 0 };
    if (!pv.v || !idx || !errs) { rc = -ENOMEM; goto out; }
    mongo_conn *c = dbpool_get(2000);
    if (!c) { rc = -EAGAIN; goto out; }
    (void)notify_seed(c);   /* no-op once seeded; on failure cap_take refuses (fail safe), alerts stay pending */
    bson_t q, s, pr;
    bson_init(&q); bson_append_cstr(&q, "email_state", "pending"); rc = bson_finish(&q);
    bson_init(&s); bson_append_int32(&s, "matched_at", 1); if (!rc) rc = bson_finish(&s);
    bson_init(&pr);
    static const char *const keep[] = { "kind", "rule_id", "rule_name", "webhook_id", "category", "matched_at", "email_to", "email_attempts",
                                        "event_id" };
    for (size_t i = 0; i < sizeof keep / sizeof *keep; i++) bson_append_int32(&pr, keep[i], 1);
    if (!rc) rc = bson_finish(&pr);
    if (!rc) rc = mongo_find_ex(c, G.coll, &q, &s, &pr, BATCH_MAX, QUERY_MS, pend_cb, &pv);
    bson_free(&q); bson_free(&s); bson_free(&pr);
    if (!rc && pv.n) {
        bson_init(&pr); bson_append_int32(&pr, "name", 1); rc = bson_finish(&pr);
        if (!rc) rc = mongo_find_ex(c, "webhooks", NULL, NULL, &pr, 0, QUERY_MS, wname_cb, &wv);
        bson_free(&pr);
    }
    if (rc) siem_log("notify: query failed: %s (%s)", strerror(-rc), mongo_last_error(c));
    dbpool_put(c, !mongo_is_open(c));   /* not held across SMTP */
    if (rc || pv.n == 0) goto out;

    char def[256];
    pthread_mutex_lock(&g_mu);
    memcpy(def, G.default_to, sizeof def);
    int throttle = G.throttle_ms;
    pthread_mutex_unlock(&g_mu);
    for (int i = 0; i < pv.n; i++) if (!pv.v[i].to[0]) memcpy(pv.v[i].to, def, sizeof def);
    int64_t now = now_ms();
    for (int i = 0; i < pv.n; i++) {
        pend *p0 = &pv.v[i];
        if (p0->state) continue;
        const uint8_t *key = p0->hit ? p0->wid : p0->rid;
        int n = 0;
        for (int j = i; j < pv.n; j++) {
            pend *q2 = &pv.v[j];
            if (!q2->state && q2->hit == p0->hit && memcmp(q2->hit ? q2->wid : q2->rid, key, 12) == 0 && strcmp(q2->to, p0->to) == 0)
                idx[n++] = j;
        }
        int st;
        const char *err = errs[i];
        tslot *t = throt_slot(p0->hit, key, p0->to, now, throttle);
        if (!notify_addr_ok(p0->to, strlen(p0->to))) {
            st = 2; (void)snprintf(errs[i], sizeof errs[i], "invalid recipient");
            for (int k = 0; k < n; k++) pv.v[idx[k]].attempts = MAX_TRIES;   /* no point retrying */
        } else if (!t || (t->last && now - t->last < throttle)) st = -1;      /* window closed: stays pending */
        else if (!cap_take(now)) st = -1;                                      /* daily cap: stays pending */
        else {
            char subj[300], type[200], sid[7];
            uint8_t lid[12];
            type_label(type, sizeof type, p0, &wv);
            (void)snprintf(subj, sizeof subj, "[gaia SIEM] %s: %d new alert%s", type, n, n == 1 ? "" : "s");
            buf_reset(&body);
            char base[CFG_STR_MAX];
            base_get(base, sizeof base);
            if (!base[0]) rc = -EINVAL;   /* unreachable while configured; never send a body without its links */
            else rc = digest(&body, base, pv.v, idx, n, &wv);
            if (rc != 0) { cap_refund(now); goto out; }
            mongo_conn *lc = dbpool_get(2000);
            int lrc = log_begin(lc, "digest", now, lid);
            if (lc) dbpool_put(lc, !mongo_is_open(lc));
            if (lrc) { cap_refund(now); st = -1; }   /* no row, no email: stays pending */
            else {
                t->last = now;   /* failures wait for the next window too */
                st = send_mail(p0->to, subj, (const char *)body.p, errs[i], sizeof errs[i]) == 0 ? 1 : 2;
                lc = dbpool_get(5000);
                log_end(lc, lid, st == 1, errs[i]);
                if (lc) dbpool_put(lc, !mongo_is_open(lc));
                if (st == 1) sent++;
                else { oid_short(key, sid); siem_log("notify: email for %d alert(s) of %s %s failed: %s", n, p0->hit ? "webhook" : "rule", sid, errs[i]); }
            }
        }
        for (int k = 0; k < n; k++) { pv.v[idx[k]].state = st; pv.v[idx[k]].err = err; }
    }
    int any = 0;
    for (int i = 0; i < pv.n; i++) any |= pv.v[i].state > 0;
    if (!any) goto out;
    if ((c = dbpool_get(5000)) == NULL) { rc = -EAGAIN; siem_log("notify: db unavailable for write-back (alerts stay pending)"); goto out; }
    for (int i = 0; i < pv.n && rc == 0; i++) if (pv.v[i].state > 0) rc = write_back(c, &pv.v[i], now);
    if (rc) siem_log("notify: write-back failed: %s (%s)", strerror(-rc), mongo_last_error(c));
    dbpool_put(c, !mongo_is_open(c));
out:
    free(pv.v); free(wv.v); free(idx); free(errs); buf_free(&body);
    return rc ? rc : sent;
}

static void *loop(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mu);
    while (!g_stop) {
        struct timespec dl;
        clock_gettime(CLOCK_MONOTONIC, &dl);
        int64_t ns = dl.tv_nsec + (int64_t)G.poll_ms * 1000000;
        dl.tv_sec += ns / 1000000000; dl.tv_nsec = ns % 1000000000;
        while (!g_stop && pthread_cond_timedwait(&g_cv, &g_mu, &dl) != ETIMEDOUT) {}
        if (g_stop) break;
        pthread_mutex_unlock(&g_mu);
        (void)notify_tick();
        pthread_mutex_lock(&g_mu);
    }
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

int notify_start(void) {
    if (!G.enabled || !G.configured) { siem_log("notify: email on alert %s", G.enabled ? "not configured" : "disabled"); return 0; }
    pthread_condattr_t ca;
    if (pthread_condattr_init(&ca) != 0) return -ENOMEM;
    int rc = pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(&g_cv, &ca);
    pthread_condattr_destroy(&ca);
    if (rc) return -rc;
    g_stop = 0;
    if ((rc = pthread_create(&g_thr, NULL, loop, NULL)) != 0) { pthread_cond_destroy(&g_cv); return -rc; }
    g_on = 1;
    siem_log("notify: mailer started (poll %d ms, one email per alert type per %d ms, max %d/day)", G.poll_ms, G.throttle_ms, G.max_per_day);
    return 0;
}

void notify_stop(void) {
    if (!g_on) return;
    pthread_mutex_lock(&g_mu);
    g_stop = 1;
    pthread_cond_signal(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(g_thr, NULL);
    pthread_cond_destroy(&g_cv);
    g_on = 0;
}

/* ---- routes ---- */

static int jstr_or_null(buf_t *b, const char *s) { return s && s[0] ? json_write_str(b, s, strlen(s)) : buf_append_str(b, "null"); }

int notify_status(const http_req *req, http_resp *resp) {
    if (!req->db) return resp_error(resp, 503, "db_unavailable", "database unavailable");
    bson_t cmd;
    bson_init(&cmd);
    bson_append_cstr(&cmd, "count", G.coll);
    bson_append_doc_begin(&cmd, "query"); bson_append_cstr(&cmd, "email_state", "pending"); bson_append_doc_end(&cmd);
    bson_append_int32(&cmd, "maxTimeMS", QUERY_MS);
    buf_t rep = { 0 };
    int64_t pending = 0;
    int rc = bson_finish(&cmd);
    if (!rc) rc = mongo_command(req->db, &cmd, &rep);
    bson_iter it;
    if (!rc && (bson_find(rep.p, rep.len, "n", &it) != 1 || bson_iter_as_int64(&it, &pending) != 0)) rc = -EPROTO;
    bson_free(&cmd); buf_free(&rep);
    if (rc) return resp_error(resp, 503, "db_unavailable", "database unavailable");
    (void)notify_seed(req->db);   /* a failure shows as send_log_ok:false, cap_reached:true */

    char ts[32], num[200];
    pthread_mutex_lock(&g_mu);
    int64_t now = now_ms(), sent = 0;
    sent = day_count(now);
    buf_t *b = &resp->body;
    rc = buf_append_str(b, G.enabled ? "{\"enabled\":true" : "{\"enabled\":false");
    if (!rc) rc = buf_append_str(b, G.configured ? ",\"configured\":true,\"default_to\":" : ",\"configured\":false,\"default_to\":");
    if (!rc) rc = json_write_str(b, G.default_to, strlen(G.default_to));
    if (!rc) rc = buf_append_str(b, ",\"from\":");
    if (!rc) rc = json_write_str(b, G.from, strlen(G.from));
    (void)snprintf(num, sizeof num, ",\"throttle_ms\":%d,\"max_per_day\":%d,\"sent_last_day\":%lld,\"send_log_ok\":%s,\"cap_reached\":%s,\"pending\":%lld,\"last_sent_at\":",
                   G.throttle_ms, G.max_per_day, (long long)sent, G.seeded ? "true" : "false",
                   !G.seeded || sent >= G.max_per_day ? "true" : "false", (long long)pending);
    if (!rc) rc = buf_append_str(b, num);
    if (G.last_sent_at) iso(ts, G.last_sent_at);
    if (!rc) rc = jstr_or_null(b, G.last_sent_at ? ts : NULL);
    if (!rc) rc = buf_append_str(b, ",\"last_error\":");
    if (!rc) rc = jstr_or_null(b, G.last_error);
    if (!rc) rc = buf_append_byte(b, '}');
    pthread_mutex_unlock(&g_mu);
    if (rc) return rc;
    resp->status = 200;
    resp->content_type = "application/json; charset=utf-8";
    return 0;
}

int notify_test(const http_req *req, http_resp *resp) {
    char to[256];
    pthread_mutex_lock(&g_mu);
    memcpy(to, G.default_to, sizeof to);
    pthread_mutex_unlock(&g_mu);
    if (req->body_len) {
        json_doc *d = NULL;
        if (req->body_len > 4096 || json_parse((const char *)req->body, req->body_len, &d) != 0 || json_typeof(json_root(d)) != JSON_OBJ) {
            json_free(d);
            return resp_error(resp, 400, "bad_request", "body must be a JSON object");
        }
        const json_val *v = json_obj_get(json_root(d), "to");
        str_t s;
        if (v && (json_get_str(v, &s) != 0 || !notify_addr_ok(s.p, s.n))) { json_free(d); return resp_error(resp, 400, "invalid_to", "to must be one email address"); }
        if (v) { memcpy(to, s.p, s.n); to[s.n] = 0; }
        json_free(d);
    }
    pthread_mutex_lock(&g_mu);
    int conf = G.enabled && G.configured;
    int64_t now = now_ms();
    int early = conf && G.last_test_ms && now - G.last_test_ms < TEST_GAP_MS;
    if (conf && !early) G.last_test_ms = now;
    pthread_mutex_unlock(&g_mu);
    if (!conf) return resp_error(resp, 503, "not_configured", "email is not configured");
    if (early) return resp_error(resp, 429, "rate_limited", "one test email per 10 seconds");
    char err[128] = "", base[CFG_STR_MAX], tb[CFG_STR_MAX + 64];
    base_get(base, sizeof base);
    int tl = snprintf(tb, sizeof tb, "This is a test email from gaia SIEM.\n\n%s/\n", base);
    if (!base[0] || tl < 0 || (size_t)tl >= sizeof tb)   /* unreachable while configured (D67 link base) */
        return resp_error(resp, 503, "not_configured", "email is not configured");
    /* M13-P: no send unless the day's count is known and this attempt has its notify_log row */
    if (!req->db || notify_seed(req->db) != 0) return resp_error(resp, 503, "db_unavailable", "email send log unavailable");
    if (!cap_take(now)) return resp_error(resp, 429, "daily_cap", "daily email cap reached");
    uint8_t lid[12];
    if (log_begin(req->db, "test", now, lid) != 0) { cap_refund(now); return resp_error(resp, 503, "db_unavailable", "email send log unavailable"); }
    int src = send_mail(to, "[gaia SIEM] test email", tb, err, sizeof err);
    log_end(req->db, lid, src == 0, err);
    if (src != 0) {
        buf_t *b = &resp->body;
        int rc = buf_append_str(b, "{\"error\":\"smtp_failed\",\"detail\":");
        if (!rc) rc = json_write_str(b, err, strlen(err));
        if (!rc) rc = buf_append_byte(b, '}');
        if (rc) return rc;
        resp->status = 502;
    } else {
        buf_t *b = &resp->body;
        int rc = buf_append_str(b, "{\"ok\":true,\"to\":");
        if (!rc) rc = json_write_str(b, to, strlen(to));
        if (!rc) rc = buf_append_byte(b, '}');
        if (rc) return rc;
        resp->status = 200;
    }
    resp->content_type = "application/json; charset=utf-8";
    return 0;
}
