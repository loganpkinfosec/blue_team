# M16-P crew-3 — process tree polish (2 items, from Fro's review of your live screenshot 2)
Standing rules: docs/briefs/m16-common.md (files only; the SIEM is live and serves web/ from disk, so your edits are
live on save — keep each save consistent; do not restart anything). Files: web/proctree.js, web/style.css (+ app.js only
if needed), your harness.
1. Initial view: today it opens at 100% with the leftmost ancestor cut off and the right half empty. Open "fitted"
   when the whole tree fits at >= 60% zoom; otherwise 100% centred on the focus node, with the focus fully visible and
   at least its parent card visible. Same on resize of the dialog only if the user has not panned/zoomed yet.
2. Details panel, PROCESS section: for the focus node of an execve, comm/exe are the values at the exec CALL (the old
   image: comm "bash", exe /usr/bin/bash for a curl exec), but the title says curl. Label those rows "comm (at exec
   call)" / "exe (at exec call)" when they come from the chain node of the exec's own caller, and show the post-exec
   image from the started line's "exe" as "exe (after exec)" when present. Keep schema-driven field names (no kp
   hard-coding beyond what the schema gives: node.name/node.image vs exec.result_detail "exe" is not in the schema —
   if you need a schema key for the post-exec exe, tell me instead of hard-coding, and label-only for now).
Verify: m15.sh + m16.sh + m13.sh green (add checks for both items), then the live tree #tree/6b23fcdc41d3804bb98dc586
and #tree/6b23fc7341d3804bb98dc54c with screenshots to /dev/shm/fro_crew/crew-3-m16b/ (p1-*.png). Zero emails, create nothing.
