# M16-S crew-1 — schema key process.exec.result_image (C validator only)
Standing rules: docs/briefs/m16-common.md (files only; SIEM is live — do not restart; siemd reloads schemas on mtime).
Files: server/src/schema.c, tests/schema_test.c (+ server/include/schema.h only if an accessor is truly needed; say so).
Add optional string key process.exec.result_image (a body path, same rules as the other exec path keys: e.g. "exe"
for kp's started line). Validate like its siblings; unknown-key rejection stays for everything else. Do NOT edit
web/schemas/*.json (crew-3 adds the key after you). Tests: accepted when a valid path, rejected when wrong type/empty/
overlong; existing 630+ checks still green. Verify: make all, make test ALL TESTS PASSED, verify-hardening, and
`server/build/siemd -c deploy/siemd.conf --check` from the repo root ("schemas ok").
