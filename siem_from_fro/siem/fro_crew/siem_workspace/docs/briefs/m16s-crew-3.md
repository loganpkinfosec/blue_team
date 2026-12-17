# M16-S crew-3 — "exe (after exec)" row via schema key (after crew-1's C change is in)
Standing rules: docs/briefs/m16-common.md. Files: web/schemas.js, web/proctree.js, web/schemas/linux-kp.json,
web/schemas/README.md, your harness. crew-1 has ALREADY made the C validator accept process.exec.result_image.
Order matters (the site is live; siemd reloads schemas on mtime and the browser validates on load):
1. schemas.js: accept optional process.exec.result_image (string path) with the same rules as C.
2. Do NOT edit web/schemas/linux-kp.json now: the LIVE siemd still runs the old C validator and would reject it on
   its mtime reload. Instead write the exact edit to docs/briefs/m16s-pending-schema.md ("result_image": "exe" under
   process.exec, "version": 2) — Fro applies it at the next siemd restart. README: document the key now.
3. proctree.js: show "exe (after exec)" from the started line's result_image path when present (focus exec only).
   Drop the "name before exec" row (it duplicates "comm (at exec call)").
4. Run your parity harness (C vs JS) — must stay 0 mismatches; m15/m16/m13 green; mock: a mock schema WITH result_image shows
   "exe (after exec)"; live (schema without the key): no row, no errors, "name before exec" gone; screenshot p2-curl.png.
   Also check with the NEW build that a temp copy of the schema dir with the edit applied passes: copy web/schemas to
   /dev/shm/fro_crew/crew-3-uitest/schemas-v2/, apply the edit there, and run `server/build/siemd -c deploy/siemd.conf
   --check` with schema_dir overridden if --check supports it; otherwise report how you validated it.
Login for live checks: the m16b-common.md method is approved (key into a variable, typed into the field, unset, never printed).
