# M13-V (crew-1) — live e2e for M13 (deployed: siemd 1025069, collector 1025104)
## HARD RULE: ZERO REAL EMAILS
The user allowed 5 emails in total for M13 testing, and Fro has used 2. You may cause NONE:
- Never call POST /api/notify/test.
- Never set email_on_alert=true on a webhook that receives events, or on a rule whose sources receive events.
  You MAY test the email FIELDS (create/PATCH/PUT/GET/$unset, validation 400s) on objects that never get events,
  and delete them afterwards.
- Read GET /api/notify/status before you start and after every phase. If sent_last_day or pending rises above
  its starting value, STOP at once and report.
## Do
1. Extend tests/e2e.sh with an m13 block: optional closure ({} and no closure → closed, closed_by_kind analyst),
   supplied-field validation still 400s; PATCH /api/webhooks/{id} (allowed keys, immutable → 400, unknown → 400,
   404, email_to "" unsets); rule PUT email fields; hit alerts (webhook alert_on_hit=true, email OFF: N events → N
   alerts kind:"hit"; groups entry kind:"hit" + webhook_id/webhook_name; GET /api/alerts?webhook_id=&kind=hit;
   bulk close by {webhooks:[id]}; exclusive ids/rules/webhooks → 400); rule alerts have kind:"rule" and alert on a
   webhook with alert_on_hit=false (D61); PATCH alert_on_hit false→true takes effect within a few seconds;
   notify/status shape (all keys of D65) and 401 without auth; POST /api/notify/test without auth → 401 (the
   unauthenticated case only).
2. A flood-guard check: on a hit webhook (email off), send ~300 events in <1 s and confirm stored events = 300 and
   hit alerts ≤ about 100–200 (per-second guard), plus the collector log line with only the 6-char id.
3. Run the full e2e.sh live via https://gaia and report counts.
4. Clean up every webhook/rule you create; close leftover test alerts with disposition "test". Report the events added.
Files: tests/e2e.sh only (plus scratch). Don't edit server/ or web/; report bugs with a repro. Don't restart daemons.
Never print admin_key, the smtp secret or full tokens (≤6 chars). Never read deploy/smtp.secret.
Done = e2e counts, the flood-guard numbers, notify/status before/after (sent_last_day must equal its start), anomalies
in the logs since 14:37 (redacted).
