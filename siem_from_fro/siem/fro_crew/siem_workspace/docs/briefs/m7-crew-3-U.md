# M7-U — In-page confirm/ask modal (crew-3)
Read first: CREW_STYLE.md (binding), PLAN.md section "M7" → "M7-U" and decision D40.

Objective: the UI must never use browser primitives (window.confirm / prompt / alert). Today web/app.js has them at the webhook,
saved-query, rule, alert and bulk-alert deletes (confirm) and the saved-query name (prompt).

Build ONE house modal in web/app.js + web/style.css:
- `ui.confirm({title, body, ok, danger}) → Promise<bool>`; `ui.ask({title, label, max, validate}) → Promise<string|null>`.
- role="alertdialog", aria-modal="true", aria-labelledby/-describedby; focus trapped; focus returns to the invoking element;
  Esc / backdrop click = cancel; Enter = the default button; for danger dialogs Cancel has initial focus and OK is styled danger.
- All user-supplied text (webhook/rule/query names, alert descriptions) goes in via textContent, never innerHTML.
- One dialog at a time (a second call while open queues or rejects; pick the smaller correct option).
- Replace all 6 call sites; keep their messages and behavior (bulk delete keeps "This cannot be undone").
- Theme: match existing style.css tokens (light + dark).

Files you own: web/* (except web/mock.js stays a test fixture), tests/ (new static check only; tests/e2e.sh if it needs a touch).
Do NOT touch server/, deploy/nginx/.

D40 static check: add a test (shell, run by tests/e2e.sh or standalone tests/no_browser_dialogs.sh) that greps web/*.js excluding
mock.js for `(window\.)?\b(confirm|prompt|alert)\(` and fails if anything matches (careful: `ui.confirm(` must not trip it, so anchor it
to require no `.` other than `window.` before the name).

Verify: the static check passes; run your UI harness (/dev/shm/fro_crew/crew-3-uitest if still present, else rebuild a minimal one)
against the live stack at https://gaia: each of the 6 flows → Cancel leaves the item, OK deletes, Esc cancels, focus returns.
tests/e2e.sh still passes. Never print the admin key or full webhook tokens.

Debrief: what changed (files + line counts), test results, then the skipped/risk lines per CREW_STYLE.md.
