# M13 (crew-2) — hit alerts, rule alerts always on, email fields, optional closure, webhook PATCH
Read PLAN.md "M13" (D60–D64) first: it is the contract. Summary of your part:

1. D60 hit alerts. For an event stored on a webhook with alert_on_hit=true, write one alert
   {kind:"hit", rule_id:null, rule_name:"Endpoint hit", mode:"hit", event_id, webhook_id, category, matched_at,
   notify:true, status:"open"}. Only after the event insert succeeded (I6). It must never change the ingest ack.
   Reuse the batched alert path (scan.c insert_many) unless you have a better reason; say which you chose.
   Flood guard: hook_alert_config(int max_per_sec) in hook.h (crew-1 calls it from main.c with
   g_cfg.alert_on_hit_max_per_sec; default 1000, 0 = unlimited), per webhook; suppressed count logged every 30 s
   (6-char id). The sweep (NoSQL) path doesn't create hit alerts (hits come from ingest only).
2. D61: rule alerts always notify:true (scan.c + sweep.c). Remove alert_on_hit gating of rule alerts.
3. Groups: hit alerts group per webhook. Group JSON adds "kind":"rule"|"hit"; for hit, "webhook_id" and the
   current webhook name ($lookup webhooks, fallback "Endpoint hit"). Bulk close AND bulk delete accept
   {webhooks:[ids]} (open hit alerts of those webhooks), exclusive with ids/rules. Closed stay immutable (D53).
4. D62 fields: webhooks and rules gain email_on_alert:bool (default false) + email_to:string (optional). Validate
   email_to with notify_addr_ok() from include/notify.h (crew-1 writes notify.c; until it lands, code against the
   header: `int notify_addr_ok(const char *s, size_t n);` returns 1 if ok). Rule POST/PUT, webhook POST, GET lists
   return both. The alert gets email_state:"pending" (+ email_to if set) when its source has email_on_alert
   (rule for rule alerts, webhook for hit alerts). Propagate via the rules snapshot / webhook cache. Add an index
   to the api.c table: partial {email_state:1, matched_at:1} with partialFilterExpression {email_state:"pending"}.
5. PATCH /api/webhooks/{id} {description?, alert_on_hit?, email_on_alert?, email_to?}: name/category/transport/token
   are immutable (400 if supplied), unknown keys 400, 404 if missing. meta_gen_bump so the collector cache sees it.
   (Check how tc_lookup caches the webhook and make sure alert_on_hit/email changes take effect within one
   meta-gen tick.)
6. Wire crew-1's routes in api.c: GET /api/notify/status → notify_status, POST /api/notify/test → notify_test
   (both ROUTE_AUTH). Add notify.c/smtp.c are crew-1's; don't edit them.
7. D63: closure fully optional on POST /api/alerts/{id}/close and /api/alerts/close (closure object may be absent or
   {}). Absent closed_by_kind → "analyst"; other absent fields are omitted. Supplied fields are validated as before.

Files you own: server/src/hook.c, include/hook.h (or wherever hook.h lives), scan.c/h, sweep.c, rules.c/h, api.c,
alerts_api.c/h, net.c/ws.c only if needed for (1), and tests: rules_api_test, alerts_close_test, alerts_api_test,
ingest_batch_test, plus new tests/hit_alert_test.c (add to the test Makefile target; coordinate: crew-1 owns the
top-level Makefile entries for notify; if you need a Makefile edit for your test, make it, and tell me in the debrief.
crew-1 is told the same, so keep your Makefile edit to your own lines).
Do NOT edit config.c/h, main.c, siemd.conf, notify.*, smtp.*, web/.

Constraints: same hardening flags, -Werror clean; no tokens > 6 chars or secrets in logs; ack-after-durable (I1–I9)
must still hold; never restart the live daemons; never read deploy/smtp.secret.
Done = build clean, ALL TESTS PASSED (incl. new tests for hit alerts + flood guard + email_state + optional closure +
PATCH + groups/close by webhooks), ASan/UBSan on the new tests, a debrief listing the JSON shapes as implemented
(so crew-3's UI matches), and any deviation from PLAN.md D60–D63.
