# M8 — Alerts grouped by alert name (crew-2)
Read first: CREW_STYLE.md (binding), PLAN.md "M8" (D48 is your contract; D49 for the webhook-delete hook).
You own: server/src/api.c, server/src/alerts_api.c, server/include/alerts_api.h, their tests. Do NOT edit rules.c/scan.c/sweep.c/
main.c (crew-1) or web/ (crew-3).
- NEW GET /api/alerts/groups (aggregate $group by rule_id, label = newest rule_name, count, last; optional from/to).
- POST /api/alerts/delete: `rules` replaces `categories` (categories → 400). Keep the no-wipe-all, from<to and 504 rules.
- GET /api/alerts: optional rules= filter.
- Indexes in api.c: add alerts {rule_id:1, matched_at:-1}; drop category_matched only if grep shows nothing else queries alerts.category
  (if it is only dropped from the list, existing deployments keep the old index — say how you handle that, smallest correct way).
- Webhook DELETE handler: call `rules_drop_source(oid)` from rules.h (crew-1 adds the prototype + stub first; if it is not there yet
  when you need it, code to the PLAN.md D49 prototype and tell Fro). A failure there must not leave the webhook half-deleted silently:
  log it and return the error the handler already uses.
- If the mongo layer lacks aggregate, add the smallest helper in the existing mongo.c style (you own mongo.c for this).
Tests: unit tests for request validation (rules ids, categories rejected, empty body) and the group JSON shape; live parts blocked
(docker down) — say so. Done: make clean, make test ALL PASSED, verify-hardening PASS. Debrief: changes, results, skipped/risk lines.
