# M8 — Rules scoped to telemetry sources (crew-1)
Read first: CREW_STYLE.md (binding), PLAN.md "M8" (D49 is your contract; D48/D50 for context).
You own: server/src/rules.c, server/include/rules.h, server/src/scan.c, server/src/sweep.c, server/src/main.c (migration call only),
tests for these. Do NOT edit api.c / alerts_api.c (crew-2) or web/ (crew-3).
FIRST (within your first few minutes): add the two prototypes to rules.h exactly as in D49
(`int rules_drop_source(const uint8_t oid[12]);`, `int rules_migrate_sources(void);`) with stub bodies that compile, so crew-2 can
code against them. Then implement:
- POST /api/rules validation (sources required, 1..256, each an existing webhook → else 400 unknown_source; categories → 400).
  GET /api/rules returns sources. Basic/hex/nosql modes all take sources.
- Snapshot: per-rule source set; scan.c hit counts only if event webhook ∈ rule sources. No per-hit malloc, no Mongo trip.
- sweep.c: add webhook_id $in sources to each NoSQL rule filter.
- rules_drop_source: $pull + disable rules left empty + bump meta gen (D34).
- rules_migrate_sources: idempotent, siemd only, before serving; log counts only.
Tests: unit tests for source scoping in scan (hit on listed vs non-listed webhook) and validation; migration logic as far as testable
without Mongo (pure function for categories→sources selection). Live Mongo tests are blocked (docker down): say so.
Done: make clean build no new warnings; make test ALL PASSED; verify-hardening PASS. Debrief: changes, results, skipped/risk lines.
