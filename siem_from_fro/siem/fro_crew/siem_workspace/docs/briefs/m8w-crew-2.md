# M8-W — wire D49 into api.c + 2 rules.c fixes (crew-2)
Read first: CREW_STYLE.md, PLAN.md M8 (D49), and crew-1's handoff below. For THIS task you also own server/src/rules.c + rules.h
(crew-1 is busy on live M7 tests and will not edit code).
1. api.c h_rule_create: "categories" → 400; rules_sources_from_json (<0 → 400); rules_sources_exist(req->db, ...) -ENOENT → 400
   {"error":"unknown_source"}; rules_sources_append(&doc,"sources",...). rule_list_cb: emit rules_sources_json, not categories.
2. rules_drop_source currently takes its own pooled conn (dbpool_get 2000 ms) while the webhook DELETE handler already holds req->db
   → pool-pressure stall/-EAGAIN. Change it to `int rules_drop_source(mongo_conn *c, const uint8_t oid[12])` and pass req->db. Update
   rules_test.c accordingly.
3. rules_migrate_sources: BEFORE rewriting a rule, insert the original doc unchanged into collection `rules_m8_backup` (same _id;
   duplicate-key = already backed up = fine, so it stays idempotent). If the backup insert fails for any other reason, do NOT rewrite
   that rule (log + skip). Add a test (live Mongo works from your session per crew-1).
Do NOT restart siemd/siem-collector: they were started by the user; Fro asks before deploying.
Done: make clean build no new warnings, make test ALL PASSED, verify-hardening PASS. Debrief short + skipped/risk lines.
