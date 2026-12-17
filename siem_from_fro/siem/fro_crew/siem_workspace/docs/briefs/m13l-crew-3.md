# M13-L (crew-3) — deep links from alert emails (PLAN.md D66)
Emails will carry links like https://gaia/#alert/<24hex>, https://gaia/#alerts/rule/<rule_id>,
https://gaia/#alerts/hit/<webhook_id>. Extend route() in web/app.js (~402) to handle them:
1. #alert/<id> → GET /api/alerts/<id> (new, crew-2; same shape as a list item, includes closure when closed;
   400/404). Open → Alerts page with that alert shown and highlighted (scroll into view, focus it for a11y).
   It must work even if the alert isn't in the first page of the list: render it as a pinned "Linked alert" card at the
   top if needed. It has a link to the event drill-down (#event/<event_id>?alert=<id>) and a Close… button.
   Closed → Archive page with that alert's archived record shown and highlighted the same way.
   404 → in-app message "Alert not found: it may have been deleted, or expired 30 days after it was closed."
2. #alerts/rule/<id> and #alerts/hit/<webhook_id> → Alerts page filtered to that group (rule_id / webhook_id&kind=hit),
   with a visible "Showing: <group name> · Show all" control.
3. Logged out: keep the hash through login, then route to it. Validate ids as 24 lowercase hex before any request;
   otherwise fall back to #alerts.
4. mock.js: GET /api/alerts/<id> (open, closed and 404 cases) and the group filters.
Files: web/app.js, index.html, style.css, mock.js, harness. Not server/ or tests/. Same rules: no innerHTML, in-app
messages only, D40 PASS. Do NOT click Send test email on live; NO real emails.
Done = a mock run with a pass/fail count for 1–4, a regression of m13.sh/run.sh/ioc.sh, no console errors, D40 PASS.
