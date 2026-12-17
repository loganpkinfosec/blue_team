# M15-J crew-2 — finish M15-F: tests for the proctree fixes
Read docs/briefs/m15-common.md, docs/briefs/m15-crew-2.md and docs/briefs/m15f-crew-2.md. You may have no memory of
the earlier work. Your own last debrief is at `/dev/shm/fro_crew/box read crew-2`; read it first.
You own server/src/proctree.c/.h, api.c (proctree/schema parts) and tests/proctree_test.c.

State: all M15-F fixes are coded in proctree.c and build clean. Tests are NOT updated, and make test fails.
1. Update the 4 expectations that changed by design:
   - proctree_test.c :67 and :74: the builder JSON now carries the host guard;
   - :328 and :330: act_max now counts per (node, kind), so A1 (mmap) and A3 (read) are both kept.
   - Check each against the code; don't just paste the new output.
2. Add the tests from m15f-crew-2.md:
   - an oversized or non-string uuid;
   - seq as a doc or array;
   - host as an array or doc → 422 bad_host;
   - a chain longer than PT_DEPTH_MAX;
   - the PT_OUT_MAX cut (focus always kept);
   - the candidate byte cap → truncated.parts;
   - activity starvation (a noisy node must not hide another node's network line);
   - extra query params → 400;
   - a DB failure → 503, if it can be simulated cleanly (otherwise say so);
   - LOW-8: a too_large focus → 422.
   - Also run explain() on the sibling $elemMatch query in the live part and assert it uses the tree.uuid index.
3. Fro accepts your two deviations:
   - activity is split by the event_type path (no cond→filter API exists);
   - sibling $elemMatch depth $in[0,1] keeps the parent's own exec.
   - Document both in the proctree.c header if not already there.
Done when:
- make -C server all is clean;
- make -C server test prints ALL TESTS PASSED;
- make -C server verify-hardening passes;
- you report the proctree_test count.
