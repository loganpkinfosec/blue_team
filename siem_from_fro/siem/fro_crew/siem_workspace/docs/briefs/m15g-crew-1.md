# M15-G crew-1 — schema format additions, then a read-only review of crew-3's browser code
Read docs/briefs/m15-common.md. You own schema.c, web/schemas/* and tests/schema_test.c, as before.

Part 1 — format additions (Fro decision). kp.c really emits these, so they become official format v1 keys; existing
files stay valid.
- process.chain.root_reached: path of the summary flag (kp: "root_reached").
- process.exec.exec_argv: {path, index, join}, the same shape as argv (kp: "exec_argv", "exec_argv_i", "continue_last").
- activity[i].time_unit: "ns" | "us" | "ms" | "s", optional, defaulting to process.exec.time_unit.
- Put them in schema.c validation, README.md (the spec), linux-kp.json and the disabled templates (as placeholders),
  and schema_test.
- crew-3's web/schemas.js already accepts the first two as an "extension" that its strict whitelist doesn't allow
  yet. Keep the key names and error messages consistent with it: read web/schemas.js validate().
- Do NOT edit web/schemas.js; Fro routes any JS change to crew-3.

Part 2 — READ-ONLY review of web/schemas.js and web/proctree.js, plus the M15 entry points in web/app.js. Look for:
1. Injection/XSS:
   - any path from a body or schema string into markup, attributes, href or style;
   - #tree/<id> and event-link hrefs built safely (only 24hex ids);
   - SVG built with createElementNS + textContent.
2. Hostile-data DoS in the browser:
   - huge argv or a deep or wide tree, cycles in chains (a uuid that is its own ancestor);
   - duplicate parts, a part index of the wrong type, a non-string uuid;
   - prototype pollution: keys like __proto__/constructor in bodies or schema files, objects used as maps without
     Object.create(null) or Map.
3. Parity with schema.c:
   - cond semantics: numeric compare, missing path, array index segment;
   - validation messages: crew-3 reports 418/0 parity, so spot-check the method.
4. Correctness of assemble():
   - argv continue_last joining; parts grouping with host;
   - root_reached / truncated / host_scoped banners;
   - activity attached by key.
Debrief: Part 1 changes + test counts; Part 2 findings ranked, each with file:line, a failure scenario and a fix
(say "none" for an empty category). Do not edit the JS.
Done when: make all is clean, make test prints ALL TESTS PASSED, --check reports schemas ok.
