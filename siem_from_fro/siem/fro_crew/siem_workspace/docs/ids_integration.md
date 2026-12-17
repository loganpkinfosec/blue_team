# ids.c integration plan (M6-R, crew-1, 2026-12-12)
Sources read: /home/gaia/blue_team/ids/{ids.c, ids_ahocorasick.h, multi_thread.c (head), rulesrv.py};
ours: server/include/ac.h, server/src/{ac.c, rules.c/.h, scan.c/.h, sweep.c, api.c (hook path), main.c}. No code was changed.

## 1. ids_ahocorasick.h vs our ac.c
**ids_ahocorasick.h** is header-only (`static inline` everywhere). Before you include it you must define `rule_entry`
`{pointer, short len, nchildren, children, index}`, `QUESTION_MARK_HEX` (0x3F), `rule_matches_here()` and `rule_children_match()`.
- Data: one `ac_state S[]` `{fchild, nsib, fail, dict, out, dense, ch}`; `dtab[][256]` rows for the root and for states with more than 4 kids;
  per-rule `atom_off/atom_len/out_next`; `wild[]` for rules that are all wildcards. `ac->rules` *points at the caller's rule table* (no copy).
- Build (`ac_build(&ac, rules, n)`, frees the old automaton first): 6 passes. (1) pick atoms = the longest run of non-0x3F bytes;
  (2) insert the atoms depth by depth, so states come out in BFS order; (3) outputs; (4) dense rows, with the root never failing;
  (5) fail links; (6) dict links.
- Scan (`int ac_scan(&ac, data, len)`): one pass. Each atom hit → `ac_confirm` (the rule at start = i+1-atom_len-atom_off,
  bounds-checked, then `rule_children_match`). It returns **only the lowest-numbered matching rule** (-1 if none) and stops
  early when it finds rule 0.
- Wildcard: **in-band**. Byte 0x3F in a rule means any byte, so a literal `?` can never be matched. Hex `??` is turned into 0x3F by rulesrv.py.
- Children (AND terms): checked by a naive sliding `rule_matches_here` over the whole payload, per child, after the parent
  confirms. That is O(plen × len) per child, and the children are not in the automaton.
- Threads/global state: there is **no stamp[]** (it needs no dedup, because it returns the minimum), so the automaton is read-only
  during a scan. ids.c has one `static ac_automaton ids_ac`, rebuilt in `main()` on the same thread that scans (`parse_rulesets`),
  so there is no race there. The workers in multi_thread.c handle TLS-SNI/DNS and do not scan. Rule refresh rewrites
  `primary_rules` in place and then rebuilds; that is safe only because everything runs on one thread.

**Ours (ac.c/ac.h)** uses the same algorithm, line for line: the same state struct, the same 6 passes in the same order, the same dense rule (>4 kids, root),
the same scan loop and confirm arithmetic. It is the walkthrough's "engine 2", which is also what ids_ahocorasick.h says it is.
The deliberate differences (all required by how the SIEM uses the engine):
| | ids_ahocorasick.h | ours |
|---|---|---|
| wildcard | in-band 0x3F | separate `mask[]` (D16): literal 0x3F is matchable |
| result | lowest rule index only | callback for **every** matching rule, plus its start offset (alerts need all hits; search needs a term bitset) |
| dedup | none needed | `stamp[]` in a per-thread `ac_scratch` (D-M3) |
| rule storage | borrows the caller's table | copies into its own blob; immutable after build, so it can be shared across threads via the refcounted snapshot |
| children | `rule_children_match` (naive) | none in the engine (AND/OR handled in query.c `sq_eval` over the term bitset) |
| errors | -1 on OOM; no overflow checks | -EINVAL/-ENOMEM, nrules cap 2^24, `total` overflow check, len 1..4096 |
| API | non-const, macro-coupled to ids.c | opaque types, const automaton |
Nothing is missing from ours that SIEM detection needs. The only ids.c feature we lack is "children", and section 4 covers it
better with one automaton over all terms, instead of a second naive pass.

## 2. Recommendation: keep ac.c (it already *is* the ids.c engine). Do not vendor the header.
Vendoring as-is breaks three things: D16 (`?` could no longer be matched literally), multi-hit (scan.c and query.c need every hit), and
snapshot ownership (the automaton borrows rule memory that rules.c frees after the build). An "adapted" copy would be ac.c again.
Hardening is unaffected: ac.c is already built with the Makefile HARDEN flags (warnings, FORTIFY=3, PIE).
Concrete diff plan, if the user wants the lineage visible (optional, about 0 net lines, owner crew-2):
1. ac.c: split `ac_build` into the header's named `static inline` passes (`ac_pick_atoms`, `ac_insert_atoms`,
   `ac_attach_outputs`, `ac_build_dense`, `ac_link_fail`, `ac_link_dict`) and `ac_scan`'s body into `ac_step` and
   `ac_check_outputs`, keeping the mask, stamp, callback and every bounds check. ac.h is unchanged, so no caller changes.
2. tests/ac_test.c: add a differential self-check. Build the same random rules (no 0x3F bytes, no children) with a test-only
   copy `tests/vendor/ids_ahocorasick.h` plus a 10-line shim, scan random payloads, and assert that ids `ac_scan()` equals the
   lowest index our callback reports. That shows equivalence, which is better proof than copying the code.
No engine change is needed for rules v2 (section 4).

## 3. ids.c rule wire format and rulesrv.py
- ids.c sends `GET /rules/ids HTTP/1.1`, `Host: <sensor hostname>`, over TLS to a **hard-coded IP 3.91.194.13:443**, every 1800 s.
  It sends **no auth**. It does **no certificate verification** (`SSL_CTX_new` with no verify, and `SSL_connect`/`connect` return values are
  ignored). It reads until EOF, into a buffer of about 4 MB.
- Body (ids.c ignores the HTTP status and headers; it searches the buffer for delimiters):
  `LLLL;{!};HEX…` = parent rule, `LLLL;{%};HEX…` = child of the parent above it (it must also be present), end marker `![%]!`.
  LLLL = byte length as 4 hex digits; HEX = 2 uppercase hex digits per byte; wildcard bytes are sent as `3F`. One record per line.
  Limits: len 1..1023, ≤10000 parents, ≤100 children per parent, 10 MB total. A parent that loses children to truncation is dropped.
- rulesrv.py (python http.server, TLS 1.2+, self-signed cert for an IP SAN) re-parses `yararules.txt` on every request. Each line is
  `$name = "text" {hex ??} …#description;severity`; the first pattern is the parent and the rest are children.
  Groups with any pattern ≥1024 bytes are skipped.
- Alerts: ids.c `POST /webhook/ids {"rule":"<N>"}`. N = the 0-based parent position in the list ids.c last fetched. rulesrv maps it
  back by re-reading the file, which is **racy**: if the file changes inside the 30-min window, the alert is mapped to the wrong rule.
  rulesrv then forwards `{rule, severity, name}` to a third-party webhook URL that is **hard-coded with its secret token in
  rulesrv.py** (not copied here; it should move to config/env).

**What our future "ruleset fetch" must emit for ids.c** (shape only):
`GET /api/v1/ruleset/ids` (per-sensor bearer token, see ISSUES) → `text/plain`, the exact wire format above, ordered by rule `_id` so
the order is stable, with an optional ignored first line `# version <rules_gen>`. Each basic rule maps to `present[0]` → `{!}` and
`present[1..]` → `{%}`. A sidecar `GET /api/v1/ruleset/ids.json` → `{"version":N,"rules":[{"index":i,"id":"<oid>","name":…}]}` lets the on-prem
collector map `{"rule":"N"}` to a rule id without the rulesrv race. **Excluded from the ids feed** (ids.c cannot express them):
nosql rules; rules with `absent` terms (an unknown `;{^};` line would be silently skipped → false positives); patterns that
contain a literal 0x3F byte (ids.c would read it as a wildcard); patterns ≥1024 bytes. Category scope is not
representable, so the rule is sent to every sensor.

## 4. Basic rules v2 (present + absent strings)
Data model, `rules`: add `mode:"basic"`, `present:[pat,…]` (1..16) and `absent:[pat,…]` (0..16). Each pat uses the same syntax as a search term:
text with `?` wildcard, or `{hex}`. `pattern` becomes optional. Legacy `simple`/`hex` rules load as `present:[pattern]`, so there is no migration.
Reject: zero present terms (an absent-only rule would alert on almost every event), any term with no literal byte, more than 32 terms.
- **AC engine: nothing new.** Put every term of every rule (present and absent) into the one automaton. The existing all-hits callback
  plus stamp dedup already gives "term i occurred". The scan must not stop early (scan.c's hit_cb already returns 0).
- rules.c: `load_cb` emits one `ac_rule` per term plus a term table `{int rule; uint8_t absent;}`; `rule_meta` gains
  `uint8_t npresent`. `rules_compile` is reused per term. rule_meta.hex stays (it sets the alert's `mode`).
- scan.c: `hit_cb(term)`: absent → mark rule dead; present → count++ (each term is deduped by stamp, so count == npresent means all
  present). After `ac_scan`, alert for every touched rule with count==npresent && !dead (plus the existing category check). Per-scan
  rule state goes in `scan_ctx` as `uint32_t gen[nrules]` + counters, reset by generation (the same trick as stamp), so nothing is cleared per event.
  `MAX_HITS` stays a cap on alerts, not on terms. `offset` in the alert = start of the first present term.
- api.c `POST /api/rules`: validate `present`/`absent` arrays with `rules_compile`. `GET /api/rules` returns them. web/ Rules form: two
  lists (crew-3).
- query.c: unchanged (search has no NOT; not asked). sweep.c: unchanged (nosql rules already have `$not`/`$nin`). It only must keep
  ignoring `mode:"basic"`, which it does, because it filters on `mode:"nosql"`.
- Cost: absent terms only add trie states. Evaluation is O(touched rules), not O(all rules).

## 5. Collector split
New binary `siem-collector` built from the same tree: Makefile gets a second target and `src/collector_main.c`; `main.c` stays siemd's.
| module | collector | siemd | note |
|---|---|---|---|
| net, tls, http, router, config, common, json, jsonbson, bson, mongo, scram, token | ✓ | ✓ | shared objects |
| `/hook/<token>` ingest (+ D9b token cache, D13 hit counters) | ✓ | – | move from api.c into new `src/hook.c` |
| scan.c, rules.c snapshot, ac.c | ✓ | ac.c + `rules_compile` only | siemd needs compile for rule validation and ac for search |
| sweep.c (nosql detection) | ✓ (exactly one instance) | – | the checkpoint is one Mongo doc; two sweepers duplicate alerts |
| dbpool | ✓ (scan/sweep) | ✓ (search/dbsock) | per process |
| api.c (management), auth, query, nosql, savedq, alerts_api, static web, dbsock | – | ✓ | the collector carries no admin key, no UI, and no dbsock |
Stateful pieces that break across two processes, and the fix:
1. **D9b `webhook_epoch`** is process-local. A webhook deleted in siemd would stay accepted in the collector's cache until it is evicted.
   Fix: a Mongo doc `meta {_id:"gen", webhooks:N, rules:N}`. siemd `$inc`s it on every webhook delete/modify and rule change.
   The collector polls it once a second (one `find _id` on a single thread) and stores it into its atomic epoch, so the cache still works.
   **Window ≤ ~1 s**, which weakens D9b's "no stale acceptance" (Fro/user decide; the strict alternative is no cache, one DB hit per event).
2. **rules_rebuild** is called in-process by the rule API (api.c:829/932). The collector would never see rule edits.
   Fix: the same poll; when `rules` changes → `rules_rebuild(c)`. Startup loads it as today (main.c:58).
3. D13 counters, the scan queue and the sweep checkpoint all live on the collector side only: fine. Login throttle and the session
   HMAC are siemd only: fine.
4. Listening: the collector gets its own port (e.g. 8444). The nginx L7 task routes `/hook/` → collector and everything else → siemd,
   so `base_url` and the webhook URLs shown in the UI stay the same. Mongo connections: collector workers + 2 pools ≈ the same
   total, because siemd no longer runs scan/sweep.
