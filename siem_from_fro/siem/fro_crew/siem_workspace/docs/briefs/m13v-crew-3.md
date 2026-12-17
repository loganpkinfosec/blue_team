# M13-V (crew-3) — live UI smoke for M13 (deployed: siemd 1025069, collector 1025104)
## HARD RULE: ZERO REAL EMAILS
The user allowed 5 emails in total for M13 testing, and Fro has used 2. You may cause NONE:
- Do NOT click "Send test email" on live. Check the button renders, is enabled, and shows the default recipient.
  If you want to exercise its result handling, intercept fetch for /api/notify/test inside the page (stub it in
  the harness) so nothing reaches the server, and say so.
- Never tick "Email on alert" on a webhook that receives events, or on a rule whose sources receive events.
  You MAY tick it on a throwaway webhook/rule that gets no events, save, check that it round-trips, then delete it.
- Read GET /api/notify/status before and after. If sent_last_day or pending rises, STOP and report.
## Do (live https://gaia, Marionette)
1. Source picker: global Select all / Deselect all and per category.
2. Close dialog with NOTHING filled → closes; Archive shows "—" fields and closed_by_kind analyst.
3. Webhook with "Alert on every hit" (email OFF): curl 3 events → "Endpoint hit — <name>" group of 3 → "Close 3
   alerts…" → archive. Webhook Edit: toggle alert_on_hit and change the description; name/category/transport
   read-only; the change persists after reload.
4. Email panel: status renders (configured, default recipient, "Sent today: 2 / 450", throttle text), no cap
   warning. Email fields on a throwaway webhook and rule round-trip (then delete).
5. Regression: run.sh/ioc.sh-equivalent quick live checks for the archive, IOC copy and rule edit. No console errors.
6. Clean up everything you create.
Files: harness only; don't edit web/ or server/. Report defects with a repro. Never print secrets or full tokens.
Done = pass/fail per step, and notify/status before/after (sent_last_day unchanged).
