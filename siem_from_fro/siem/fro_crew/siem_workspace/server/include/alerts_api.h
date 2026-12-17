/* alerts_api.h — alert deletion (M6-D, D48), grouping by rule (D48), closure + archive (M10). OWNER: crew-3 (M10: crew-2). */
#ifndef SIEM_ALERTS_API_H
#define SIEM_ALERTS_API_H
#include "http.h"
#include "json.h"
#include "bson.h"
#include "mongo.h"

#define ALERTS_RULES_MAX 256

/* A validated POST /api/alerts/delete body (D48). */
typedef struct {
    uint8_t rules[ALERTS_RULES_MAX][12];
    int nrules, have_from, have_to;
    int by_webhook;                /* M13 {webhooks:[...]}: rules[] holds webhook ids (their open kind:"hit" alerts) */
    int64_t from, to;              /* matched_at: from and to both inclusive (D32, as search) */
} alerts_del_def;

/* Strict validation (unknown fields rejected; at least one filter; from < to). NULL on success, else a short reason. */
const char *alerts_del_parse(const json_val *root, alerts_del_def *out);

/* Comma-separated 24hex ids (s,n) → out; returns the count (1..max) or -EINVAL. */
int alerts_parse_ids(const char *s, size_t n, uint8_t (*out)[12], int max);

/* GET /api/alerts/groups pieces, exposed for tests: the aggregate pipeline (r/have = from,to) and one result doc
 * {_id,rule_name,count,last} appended as {"rule_id","rule_name","count","last"} (comma first unless `first`). */
int alerts_build_groups(bson_t *p, const int64_t r[2], const int have[2]);
int alerts_group_json(buf_t *out, int first, const uint8_t *doc, size_t len);

/* Route handlers (ROUTE_AUTH). alerts_delete_one takes the id from the path after "/api/alerts/". */
int alerts_delete_one(const http_req *req, http_resp *resp);
int alerts_delete_bulk(const http_req *req, http_resp *resp);
int alerts_groups(const http_req *req, http_resp *resp);   /* GET /api/alerts/groups?from=&to= (D48) */

/* ---- M10 closure + archive (D52-D55) ---- */
#define ALERTS_CLOSE_IDS_MAX 1000
#define ALERTS_IOCS_MAX      64

/* A validated closure (D54). Strings point into the parsed JSON: keep the doc alive. seen: bit i = field i present
 * (0 closed_by_kind, 1 closed_by, 2 disposition, 3 reasoning, 4 severity, 5 actions_taken, 6 iocs, 7 ticket_ref, 8 ai_confidence). */
typedef struct {
    str_t kind, by, disp, reasoning, severity, actions, ticket, iocs[ALERTS_IOCS_MAX];
    int niocs, conf;
    unsigned seen;
} alerts_closure;

/* POST /api/alerts/close body: exactly one of ids, rules, webhooks (M13), plus an optional closure (D63). */
typedef struct {
    uint8_t ids[ALERTS_CLOSE_IDS_MAX][12];
    int n, by_rule, by_webhook;   /* M13 by_webhook: ids are webhook ids (their open kind:"hit" alerts) */
    alerts_closure c;
} alerts_close_def;

/* GET /api/alerts status/archive filters. status 0 open (default), 1 closed, 2 all; seen bits: 0 status, 1 disposition,
 * 2 closed_by_kind, 3 from, 4 to (r[0], r[1], ms on closure.closed_at, both inclusive), 5 kind (rule|hit; M13, any status;
 * kind=rule also matches pre-M13 alerts without kind). */
typedef struct {
    int status;
    unsigned seen;
    int64_t r[2];
    str_t disp, kind;
    str_t akind;   /* M13 kind=rule|hit (seen bit 5; any status) */
} alerts_list_def;

/* Strict validation; NULL on success, else the 400 message. */
const char *alerts_closure_parse(const json_val *obj, alerts_closure *out);
const char *alerts_close_parse(const json_val *root, alerts_close_def *out);
/* u = {$set:{status:"closed", closure:{..., closed_at: now}}} (finished). */
int alerts_closure_update(bson_t *u, const alerts_closure *c, int64_t now);
/* A stored closure subdoc → JSON object (dates and ints as numbers). */
int alerts_closure_json(buf_t *out, const uint8_t *doc, size_t len);
/* D62 delivery fields of one alert, appended after email_state (each only when set):
 * ,"email_at":"YYYY-MM-DDTHH:MM:SS.mmmZ" (have_at; omitted outside years 1..9999), ,"email_attempts":N (N > 0),
 * ,"email_err":"..." (err.n > 0; capped at ALERTS_EMAIL_ERR_MAX bytes on a UTF-8 boundary). */
#define ALERTS_EMAIL_ERR_MAX 256
int alerts_email_json(buf_t *out, int have_at, int64_t at_ms, int64_t attempts, str_t err);
/* One "key=value" of the GET /api/alerts query (s,n): 0 taken, -EINVAL unknown/duplicate/bad value. */
int alerts_list_param(const char *s, size_t n, alerts_list_def *d);
/* Appends the status/closure filter to f and the sort key to sort; -EINVAL if archive filters lack status=closed
 * or from >= to. */
int alerts_list_filter(bson_t *f, bson_t *sort, const alerts_list_def *d);

int alerts_close_one(const http_req *req, http_resp *resp);    /* POST /api/alerts/{id}/close (ROUTE_PREFIX) */
int alerts_close_bulk(const http_req *req, http_resp *resp);   /* POST /api/alerts/close */

/* ---- M10-R archive retention (D57): TTL index on alerts.closure.closed_at. OWNER: crew-2 ---- */
#define ALERTS_TTL_FIELD "closure.closed_at"
#define ALERTS_TTL_NAME  "closed_at"   /* M10's plain index name, kept so the conversion is in place */
#define ALERTS_RETENTION_MIN 1
#define ALERTS_RETENTION_MAX 3650
/* Days closed alerts are kept (default 30). Set once at start, before workers run; -EINVAL out of range. */
int  alerts_set_retention_days(int days);
int  alerts_retention_days(void);
/* What listIndexes says about the single-field index on ALERTS_TTL_FIELD. */
typedef struct { int found, has_ttl; int64_t ttl; char name[128]; } alerts_ttl_state;
/* Scan a listIndexes reply ({cursor:{firstBatch:[...]}}). 0 or -EBADMSG. */
int  alerts_ttl_scan(const uint8_t *reply, size_t len, alerts_ttl_state *st);
enum { ALERTS_TTL_OK, ALERTS_TTL_CREATE, ALERTS_TTL_CONVERT, ALERTS_TTL_UPDATE };
int  alerts_ttl_action(const alerts_ttl_state *st, int days);
/* {createIndexes:"alerts", indexes:[{key:{closure.closed_at:-1}, name, expireAfterSeconds}]} */
int  alerts_ttl_create_cmd(bson_t *cmd, int days);
/* {dropIndexes:"alerts", index:name}; -EINVAL on empty name. (No collMod: the app role lacks it.) */
int  alerts_ttl_drop_cmd(bson_t *cmd, const char *name);
/* At start: list, then create / convert / update / leave the TTL index; logs one line. 0 or negative errno. */
int  alerts_ttl_ensure(mongo_conn *c, int days);
int  alerts_archive_policy(const http_req *req, http_resp *resp);   /* GET /api/archive/policy -> {"retention_days":N} */
#endif
