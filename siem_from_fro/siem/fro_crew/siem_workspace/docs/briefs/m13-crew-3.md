# M13 (crew-3) — UI: select all / deselect all, optional closure, hit alerts, email on alert, test email
Read PLAN.md "M13" (D60–D64): it is the contract. The server side is being built in parallel by crew-2 and
crew-1. Build against the contract, and extend web/mock.js so that everything is testable now.

1. D64 rule source picker (renderSrcs, app.js ~950): global "Select all" and "Deselect all" buttons above the list,
   and per category "Select all" / "Deselect all". Keep the existing behaviour otherwise.
2. D63 close dialog: NO field is required. Remove required markers and attributes, send only filled fields (omit
   empty ones; an empty closure is fine). Note in the dialog that analyst is the default. Archive rows show "—" for
   missing fields. "Close…" wording stays (closing, not deleting).
3. D60 webhook form: relabel alert_on_hit to something like "Alert on every hit (no rule needed)", with a one-line
   hint: "Every event received becomes an alert. Use it for feeds such as an IDS, where every event matters."
   Webhook list: show it. Add a webhook Edit (description, alert on every hit, email) → PATCH /api/webhooks/{id}.
   Name/category/transport are shown read-only.
4. Hit alerts in the Alerts view: groups with kind:"hit" show "Endpoint hit — <webhook name>", and "Close N alerts…"
   for those groups sends {webhooks:[id]}. Rule groups are unchanged.
5. D62 email: webhook form/edit AND rule form/edit get "Email on alert" (checkbox) + an optional recipient input,
   whose placeholder/hint shows the default recipient from GET /api/notify/status default_to ("Default:
   <address>"). Client-side check of the address (single address, no spaces/commas); the server is authoritative.
6. Alert screen: an "Email notifications" panel (collapsible is fine) showing status from GET /api/notify/status
   (configured/enabled, default recipient, from, last sent, last error, pending, sent in the last hour / max), and
   "Send test email" with an optional recipient (default shown) → POST /api/notify/test. Render 200/400/429/502/503
   as in-app messages (never alert()/confirm()). Disable the button while a request is in flight.
7. Same rules as before: no innerHTML sinks with data (textContent/el()), in-app dialogs only, aria-live where
   it helps, D40 check passes.

Files you own: web/app.js, web/index.html, web/style.css, web/mock.js, and your harness under /dev/shm/fro_crew/crew-3-uitest/.
Do NOT edit server/ or tests/.
Done = mock harness run with a pass/fail count covering 1–6 + a regression of the existing suites (archive, IOC chips,
rule edit), no console errors, a D40 PASS, and a list of the JSON shapes you assumed (I'll reconcile with crew-2's).
