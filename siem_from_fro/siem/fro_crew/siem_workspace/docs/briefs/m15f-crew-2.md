# M15-F crew-2 — fixes from crew-1's review of /api/proctree
Read docs/briefs/m15-common.md. You own proctree.c/.h, api.c (proctree and schema parts) and tests/proctree_test.c,
as before.

The full review is in `/dev/shm/fro_crew/box read crew-1` (task 32). Fro's decisions:

FIX (all of these):
- HIGH-1 parts-candidate memory DoS (cand_cb / line_make ~:429-442, :492).
  - Candidates must count against PT_STORE_MAX.
  - Better: a two-step lookup. First project only _id, received_at, group, index and self key; choose the winners;
    then fetch the full winners by _id in $in chunks.
  - When the byte cap is hit, set truncated.parts.
- MED-2 activity starvation (:585, :631). Hitting the scan cap must not stop the other kinds or chunks.
  - Run one query per activity kind, sorted by time, with a per-key limit (act_max) and a scan budget per kind.
  - Flag truncated.activity and continue.
- MED-3 host scope.
  - If the focus line's host path exists and is not a string → 422 {"error":"no_tree","schema":id,"reason":"bad_host"}.
  - Every scoped query must also require the host to be a string (an $type:"string" guard), so an array host
    ["h1","h2"] never joins both trees.
  - Missing host → webhook scope with host_scoped:false (unchanged).
- LOW-4 siblings must be real siblings: {<chain>: {$elemMatch: {<node_key>: parent, <depth>: 1}}}, with paths from
  the schema. Confirm with explain() in the live test that it still uses the multikey tree.uuid index.
- LOW-6 always keep the focus line, even when it alone exceeds the response cap.
  - Keep a line only if it fits; otherwise skip it and flag its real category.
  - Check the size before appending, so the buffer never grows far past the cap.
- LOW-8 a focus line_keep -ENOSPC → 413 or 422 as appropriate (pick one and document it), not -ENOMEM/500.
- Event rows (append_schema path): call schema_registry_maybe_reload() once per list/search response (rate-limited
  and cheap), so a changed schema file shows up without a proctree call.
- Missing tests (all), in proctree_test:
  - an oversized or non-string uuid;
  - seq as a doc or array;
  - host as an array or doc;
  - a chain longer than PT_DEPTH_MAX;
  - the PT_OUT_MAX cut;
  - the candidate byte cap;
  - activity starvation (a noisy node must not hide another node's network line);
  - extra query params → 400;
  - a DB failure → 503 (if you can simulate it cleanly, e.g. a bad collection or connection; otherwise say so).

ACCEPTED, NOT FIXED (document them in the proctree.c header comment):
- truncated values are cap-hit counts.
- LOW-5: indexes are created only at start; the compound parts index assumes body.seq. Fro will add a schema.h API
  later if a non-seq schema appears.
- LOW-7: kp middle argv parts carry no uuid, so parts without a self key are accepted inside the ±window. Lines
  that do carry a self key must match.

Done when:
- make all is clean;
- make test prints ALL TESTS PASSED;
- verify-hardening passes;
- proctree_test is green, with the counts reported.
Debrief: per-finding fix + test name.
