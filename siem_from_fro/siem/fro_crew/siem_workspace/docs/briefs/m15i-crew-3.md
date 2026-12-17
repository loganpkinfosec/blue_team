# M15-I crew-3 — schemas.js fixes from crew-1's review, then a green run
Read docs/briefs/m15-common.md and docs/briefs/m15-crew-3.md (your M15 brief). You may have no memory of the earlier
work: your files are web/schemas.js, web/proctree.js, web/app.js (M15 parts), index.html, style.css, mock.js, and the
harness at /dev/shm/fro_crew/crew-3-uitest/ (m15.sh, m13.sh, parity_gen.js, parity_run.js, fixtures.js).
Do NOT edit web/schemas/*.json (crew-1's).

Fix all of these:
1. HIGH: root_reached, exec_argv and activity time_unit are now OFFICIAL format v1 keys (see web/schemas/README.md and
   server/src/schema.c):
   - process.chain.root_reached is a path;
   - process.exec.exec_argv is {path, index, join}, the same shape as argv, or null;
   - activity[i].time_unit is "ns" | "us" | "ms" | "s", optional, defaulting to process.exec.time_unit.
   - Add them to the validate() whitelist with the same messages as schema.c, and drop the old "extension"
     special-case.
   - Today the browser rejects linux-kp.json, so the tree shows "Schema not loaded".
2. Your parseStrict reports a 'duplicate key "time_unit"' in linux-kp.json. Fro checked with Python: no object has a
   duplicate key. "time_unit" appears 5 times, in different objects (exec + 4 activity kinds). Your duplicate check
   must be per object; fix the false positive and add a test for it.
3. HIGH DoS: joinArgv (schemas.js ~330-345). A hostile argv index of up to 65535 pads nulls to ARGV_MAX per exec,
   twice; 2000 events give ~262M slots and the tab runs out of memory.
   - Use one global element budget per assemble(), and cap the index jump (index ≤ current length + 1); beyond it,
     mark the argv "gap" and stop that exec's join.
4. MED CPU: the cycle walk in link (~418) is up to 4096 steps per link, which is O(n·4096). Memoize depth/visited per
   assemble, or cap the chain per exec at 1024.
5. MED: timeMs (~489) uses only exec.time_unit. Activity must use its own activity[i].time_unit.
6. LOW: the node key "more:<k>" collides with the "+N more" box key in byKey (proctree.js:140,144,157). Use a
   separate namespace (e.g. a Map per type, or a \u0000 prefix).
7. LOW: the activity sort comparator (~464) is not transitive with mixed null/number times. Sort nulls last,
   deterministically (then by id).
8. LOW: a repeated part index starts a new exec and replaces groups[g], so out-of-order late parts join the wrong exec.
   - Within a group, keep per-exec part sets.
   - A repeated index starts a new exec only if the earlier exec is complete, or the time gap is > proctree window.
   - Otherwise ignore the duplicate and count it.
Add a harness or parity test for each of 3-8. Then re-run parity (it was 418/0), m15.sh (it was 60/0, with the 3
alert checks from task 28) and m13.sh (it was 62/0).
Done when: all three are green, with counts reported, and no innerHTML.
