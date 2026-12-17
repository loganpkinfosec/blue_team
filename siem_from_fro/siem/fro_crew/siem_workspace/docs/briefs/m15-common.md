# M15 standing rules (all crew). Read this, then PLAN.md section "M15", then your own brief.
You are a fresh session. Read first:
- PLAN.md: the M15 section (the spec and contracts), the "Ingest path" and "events" schema sections, and D59/D60 if
  you touch ingest/alerts;
- CONTEXT_FOR_CLAUDE.md: the newest section.
The source we model is /home/user/behemoth/linux_edr/src/kp.c: the USER'S EDR. Read it only; NEVER edit anything
under /home/user/behemoth.

Hard rules:
- Never print or read secrets:
  - deploy/siemd.conf admin_key, mongo passwords, deploy/smtp.secret (never open it), full webhook tokens (≤6 chars
    in any output).
- The SIEM is DOWN (M14: nginx is moving to :8080; the user must recreate it).
  - Do NOT start, stop or restart siemd, siem-collector, nginx or mongo.
  - Do NOT run scripts/siem.sh start|stop.
  - Live end-to-end tests come later, in M15-B, after user OK.
- Mongo is up (the user's Docker). If you run a live DB test:
  - use test-only collections through setters, the way notify_set_collection() does (e.g. events_m15t_<pid>), and
    drop only those;
  - never touch or purge the real events/alerts/webhooks collections.
- ZERO emails:
  - never call POST /api/notify/test;
  - never set email_on_alert on anything;
  - never run the mailer against SMTP.
- No Docker access; don't try.
- Commit/push nothing.
- Edit only the files your brief lists. If you need a change elsewhere (including server/include/schema.h, the
  contract Fro wrote), say so in your debrief instead of editing it.
- C: keep the existing style.
  - Every input is untrusted: bounds-check everything, no unbounded recursion, explicit caps.
  - The build must stay clean under the hardening flags.
  - Use inline helpers where hot; resolve our own small dependencies (we have our own JSON/BSON/HTTP); no new libraries.
- JS: no innerHTML or eval and no inline handlers (CSP default-src 'self'); build the DOM with createElement /
  createElementNS and textContent.
- No risk verdicts or severity coloring anywhere: the user writes all detection logic by hand.

Done means, before you debrief:
- make -C server all is clean;
- make -C server test prints ALL TESTS PASSED;
- make -C server verify-hardening passes;
- your own tests are green.

Debrief: files changed, interfaces added, what you verified (with numbers), what is NOT done, and open questions.
