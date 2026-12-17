# CONTEXT_FOR_CLAUDE.md — session handoff (Fro, 2026-11-26)

Read this first, then PLAN.md (the source of truth for contracts, decisions D1–D20b, ownership and milestones) and CREW_STYLE.md (the binding coding directive for every crew brief).

## Who / how
- You are **Fro**, captain of crew-1, crew-2 and crew-3 (Claude Opus 5.5 background sessions in this workspace). Drive them through `/dev/shm/fro_crew/box` (send / wait-replies [run in background] / read / status / rest).
- Rules of engagement:
  - Plan in PLAN.md and delegate implementation.
  - Verify every debrief yourself: build, tests, hardening, spot-reads.
  - Rest members at natural breaks (about 60–75% context).
  - One task per member at a time, with explicit file ownership in each brief.
- Every brief references CREW_STYLE.md (the user's "lazy senior developer" directive). Every debrief must end with skipped/risk lines.
- Escalate to the user when requirements are ambiguous, a change affects scope, sudo/system work is needed, or a DB operation is destructive.
- Never print secrets: admin_key, mongo passwords, or full webhook tokens (≤6 chars in logs).
- Docker needs `sg docker -c '...'` in Fro's session.
- Crew sessions sometimes take a task and go idle without working on it. Fix: SendMessage to the crew session name (ListAgents) telling it to read its inbox. If crew-1 is stuck, the live session id is in `/dev/shm/fro_crew/crew-N.state` (`bg_output`); the user can `claude attach <id>`.

## What the user asked for (cumulative)
- **SIEM stack:** C backend, plus JS/HTML/CSS frontend. Own HTTP/JSON/BSON/Mongo wire/SCRAM implementations; OpenSSL for TLS. Speed with error checking.
- **Hardening:** PIE, NX, full RELRO, stack protector, FORTIFY=3, stack-clash protection and -fcf-protection=full.
  - CET is NOT active in the final ELF, because Debian crt objects lack IBT/SHSTK; `make verify-hardening` reports this honestly.
  - SEH has no Linux equivalent.
- **Webhooks:** token of 32 random bytes, base64url (43 chars). Fields: name, description, category (network, endpoint, service, third party, misc), alert_on_hit.
- **Deployment:** HTTPS at https://gaia:8443. Static admin key login. MongoDB in Docker on 127.0.0.1 with auth.
- **M3** (search, rules, detection):
  - Aho-Corasick engine per /home/gaia/ids_aho_corasick_walkthrough.html, with a separate wildcard mask.
  - Rules are hex `{ 41 41 ?? 11 42 }`, text with `?` wildcards, or NoSQL.
  - Simple rules are scanned in real time by a pthread pool started via a function pointer.
  - NoSQL rules are swept every 30 s with the loop `for (int r = 0; r < adv_rule; r++)`.
  - A read-only Unix socket query service, mode 0600, runs over a shared connection pool.
  - Search page: category + webhook (subtype) multi-select; simple AND/OR strings, or NoSQL.
  - Rules page; Alerts page.
  - Alerts are always recorded, with notify = webhook.alert_on_hit.
  - Scaling target: 4 cores / 8 GB.
- **Last request:** a single script to build and start everything. Delivered as `scripts/siem.sh`.

## State at handoff — M1, M2, M2.5, P1 and M3 all DONE (M3 pending user review)
- **Run it:**
  - `./scripts/siem.sh [start|stop [--all]|status]`.
  - siemd was left RUNNING for the user (pid 2731770 at handoff), with mongo healthy.
  - The login key is the admin_key line in deploy/siemd.conf (0600).
- **Verified by Fro, last run:**
  - `make -C server` clean.
  - `make -C server test` ALL TESTS PASSED (incl. live sweep/mongo tests).
  - verify-hardening passes (6 hard checks; CET reported off).
  - crew e2e (tests/e2e.sh) 69/69.
- **Mongo container:** mem_limit 3g, `--wiredTigerCacheSizeGB 1.5`, named volume deploy_mongo_data.
  - NanoCpus is currently 40 (effectively unlimited; a `docker update` quirk). Recreating via compose clears it.
- **4-core bench** (`tests/bench/run_4core.sh`; numbers in tests/bench/README.md):
  - After batched alert inserts (mongo_insert_many, batches of 64 items): ~4.9k req/s, p99 40–44 ms, 2 alerts per event, persisted == sent, alerts == expected, alert drain lag ~10 s.
  - Caveat: siemd was pinned to cores 0–3 while mongo had only a 4-cpu quota elsewhere, so a real 4-core box will be lower.
- **Known limits:**
  - A retried sweep window can duplicate NoSQL alerts.
  - sweep/dbsock start failure exits siemd (fail-closed).
  - There is no alert-delete API; 1 orphan test alert remains.
  - siem.sh doesn't recognise a siemd started another way, and reports "port busy".

## Crew at handoff (2026-11-27, all rested/fresh after M5)
| Member | Owns | Last work |
|---|---|---|
| crew-1 | auth.c, http.c, rules.c, savedq.c, scan.c | M4 auth/hex rules, M5 savedq + D27 sort, M5-R UI review |
| crew-2 | api.c (h_search), query.c, nosql.c, ac.c, dbpool, indexes | M5 search API, A4 use-after-free fix, A5 ASan sweep (clean) |
| crew-3 | web/*, tests/e2e.sh, uitest harness (/dev/shm/fro_crew/crew-3-uitest), siem.sh | M5 UI workspace + M5-F review fixes |
Always run `box wait-replies` with run_in_background (never `& disown`).

## M4 (2026-11-27) DONE pending user review
Same-origin check (D21) fixed the login loop; hash routing; alert -> #event/<id> full JSON; hex rule mode (no braces); all-wildcard rules rejected. See PLAN.md M4. Baseline pre-M4 copies in .m4base/ (delete after user accepts).

## M5 (2026-11-27) DONE pending user review
UI rebuilt in the style of the user's screenshots (no vendor names): Log Sources sidebar, Simple/NoSQL editor, time range picker (relative/range/typed), Home (recent/saved/examples) + Data (total, histogram w/ zoom, JSON rows, keys, Load more) tabs; restyled Webhooks/Rules/Alerts. Backend: cursor paging, sort, histogram, exact totals, saved queries (/api/queries, D27 optional sort), compound indexes D25/D26. Bug fixed: category search use-after-free (A4). ASan sweep clean (A5). Perf at 1.48M events: cursor pages 8-18 ms, page 1 0.6-1.7 s. Baseline pre-M5 copies in .m5base/ (delete after user accepts). Details: PLAN.md M5.

## Open / next (waiting on the user)
-1. M5 open questions: Analysis tab (recommend per-field top-value counts) vs out; out-of-scope items (AI, query explanation, pre-computed queries, sharing, search stats); permission to delete ~800 harness test events + few probe alerts (destructive, needs OK).
-2. The user's search/parser ALGORITHM spec (plugs into search path; crew-2 owns).
0. Which URL the user browses from; serve https://gaia on 443? (needs root)
1. User review of M3 in the UI.
2. Spec for what `alert_on_hit` should DO when an alert fires (currently it only sets notify:true in alerts).
3. Optional: a true shared-4-core bench (siemd + mongo on the same 4 cores, tune scan_threads).
4. Optional, user's call: CET would need rebuilt crt objects.

## M6 (2026-12-12) DONE — supersedes run/ports info above
- Stack: nginx (compose, host net) :443 + :8443 → /hook/ → siem-collector 127.0.0.1:9444; / → siemd 127.0.0.1:9443 (both TLS,
  upstream cert verified). `scripts/siem.sh start|stop [--all]|status` manages all four. URL: https://gaia.
- siemd = UI/API/search/rules+alerts CRUD/dbsock. siem-collector = ingest + scan threads + NoSQL sweep; learns rule/webhook changes
  via Mongo meta gen poll (≤1 s, D34). Basic rules v2 (present ANY + absent NONE, D36). Alert delete single + bulk (D32 inclusive).
- ac.c kept; proven equal to /home/gaia/blue_team/ids/ids_ahocorasick.h by tests/ac_ids_equiv_test.c (D33).
- Future (user FYI): on-prem ids.c + DNS/TLS-SNI telemetry → on-prem python3 collector → our collector; sensors fetch rulesets
  from us (docs/ids_integration.md §3). k8s deferred (D31).

## 2026-12-14 (afternoon) — M7 + M8 code-complete; awaiting verify + user deploy OK. READ THIS FIRST after compaction.
- M7 (PLAN.md M7, D40–D47): in-page modal (no browser dialogs), WS ingest wss://gaia/hook/<tok> (ws.c, hook_ingest shared with POST),
  per-webhook transport immutable (D45), nginx WS passthrough + no tokens in nginx logs (D47), ws_client test tool, lingering close (M7-C).
  Live M7-V (old M7 build) passed except oversize-1009 via nginx → fixed by M7-C, not yet deployed.
- M8 (PLAN.md M8, D48–D50): alerts grouped/bulk-deleted by alert name (= rule_id); rules scoped to telemetry sources (≥1 webhook), category
  = UI pick-helper; webhook delete pulls source (empty rule → disabled); siemd-start migration categories→sources with backup to
  rules_m8_backup ($merge, backup failure → no rewrite).
- Live stack: started BY THE USER at 12:27 (M7 build, pre-M7-C, pre-M8). Fro has NO docker access (user not in docker group in Fro's
  session); gaia resolves. Never restart user-started procs without OK.
- Combined M7-C+M8 build VERIFIED by Fro 12:58: clean build no warnings, make test ALL PASSED (rules 140, alerts_api 35, ws 98, ...), verify-hardening PASS (CET off), D40 PASS, e2e syntax OK. Next = deploy (needs user OK).
- PENDING USER DECISIONS: (1) OK to restart siemd + siem-collector to deploy M7-C + M8 (runs migration once). (2) OK to purge ~1.1k test
  events of deleted webhooks 6b202c1b5d276c8bb80bfdbe/…bf (+ ~800 older harness events). (3) Optional WS throughput bench (many conns).
- After deploy: tests/e2e.sh (has M8 cases), ws_client --abuse via https://gaia (expect 11/11), crew-3 live UI click-through
  (dialogs, sources picker, alerts by name), check rules_m8_backup + siemd.log migration count.
- Briefs live in docs/briefs/. Crew all rested 12:57 (fresh). Ownership per PLAN.md M7/M8 tables.

## 2026-12-14 (evening) — state after M9–M12. READ THIS FIRST after compaction.
Live (deployed): M9 rule edit, M10 alert close/archive, M10-B group label, M10-R retention UI+endpoint (TTL index NOT yet active: collMod unauthorized), M11 IOC chips (web/ served from disk).
Built + verified, NOT deployed (one restart needs user OK): M10-R2 TTL via drop+create; M12 group-commit ingest (6.5–6.9x at C32W32, acked==stored) + M12-F review fixes.
Restart recipe: config --check, then TERM collector then siemd via deploy/run/*.pid (verify /proc/<pid>/comm), start siemd then collector with nohup setsid server/build/<name> -c deploy/siemd.conf >> deploy/run/<x>.log; never siem.sh stop (it stops nginx via docker; Fro has no docker).
Open with user: nginx -t + nginx log token grep (needs docker); purge ~645k test events from deleted test webhooks; search/parser algorithm spec; alert_on_hit spec; archive paging >100; close dialog IOC preview (not built).

## 2026-12-15 (evening) — state after M13 (READ FIRST after compaction)
LIVE: siemd 1106904 / collector 1106937 (pid files correct; restart recipe unchanged; $! after nohup setsid is the
wrapper → re-read pids with pgrep -x). M12 batching, M10-R2 TTL, M13 (hit alerts, rule alerts always, optional
closure, select/deselect-all, webhook PATCH, email on alert with a per-type 2 s throttle + 450/day cap persisted in
notify_log, deep links #alert/<id> #alerts/rule|hit/<id>, GET /api/alerts/{id}), Recent Queries subnav = site blue.
Gmail credential: deploy/smtp.secret (0600, copied by Fro from the user's HunterAPI.py defaults; never print or read).
USER EMAIL BUDGET for M13 testing: 5 max; 3 used (2 before notify_log existed + 1). The crew may cause ZERO emails.
Login for API checks: the admin_key from deploy/siemd.conf piped to POST /api/login with X-SIEM-CSRF: 1 (never echo it).
Open with the user: email link click result (alerts …41f04/…41f06 left open for it), nginx keepalive 16→64 (Docker,
user), purge of ~870k test events + closing old open test alerts (needs OK), search/parser algorithm spec.
Crew: crew-1 48%, crew-2 36%, crew-3 rested after M13-L2. Latest briefs: docs/briefs/m13*.md.

## 2026-12-16 (night) — state after M15-A (READ FIRST after compaction)
- The SIEM is DOWN. M14 (front door on :8080 only) is done in files. The user must recreate nginx before the next
  start.
- M15 process tree viewer is complete in files and verified offline (see the PLAN.md M15 section + the progress
  lines). The schema files are in web/schemas/.
  - The user's EDR is /home/user/behemoth/linux_edr/src/kp.c: NEVER edit it. The user adds the "host" field
    themselves.
  - No risk verdicts in the UI.
- Next: M15-B live test (user OK needed).
- Email budget: 3 of 5 used. The crew must cause zero emails.
