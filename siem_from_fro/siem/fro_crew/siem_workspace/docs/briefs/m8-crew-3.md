# M8 — UI: rules by telemetry source, alerts by alert name (crew-3)
Read first: CREW_STYLE.md (binding), PLAN.md "M8" (D50 is your contract; D48/D49 are the APIs crew-1/crew-2 are building now).
You own: web/* (incl. mock.js), tests/e2e.sh. Do NOT edit server/.
- Rule create form: Telemetry sources multi-select grouped by log category, each category header with "select all in category"
  (pick helper: selects current sources only); ≥1 required, inline error otherwise. Sends `sources:[ids]`, never `categories`.
  Rules table: source names, "(deleted)" for unknown ids.
- Alerts page: group-by-alert-name list from GET /api/alerts/groups (name, count, last); multi-select names + optional time range →
  "Delete matching alerts" via ui.confirm (names + total count, danger) → POST /api/alerts/delete {rules, from?, to?}. Remove the old
  log-category filter there. Clicking a group can filter the alert list (GET /api/alerts?rules=<id>).
- mock.js mirrors D48/D49 exactly; harness cases for all of the above; e2e.sh cases per D50 (they will run live once docker is back).
- tests/no_browser_dialogs.sh must still pass.
Done: harness (mock) green, D40 check PASS, bash -n e2e.sh. Debrief: changes, results, skipped/risk lines.
