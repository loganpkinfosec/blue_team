# M16-B crew-3 — live UI at https://gaia:8080
Read docs/briefs/m16b-common.md, then PLAN.md M16 (D71) and M15 (D70). Your Marionette harness, pointed at the live
site (accept the self-signed cert as your memory notes say).
1. Login via the UI with the admin key (fed from the file into the browser without printing it).
2. Create webhook "m16b-crew3-custom" with a fresh custom token (paste the FULL https URI form) → result dialog shows
   the same URI; list shows the "custom" tag. Then try the same URI again → 409 message; a weak token → inline reason
   before any request is sent. Then "m16b-crew3-generated" with the field blank → generated URI, no tag.
3. Process tree: crew-1 is replaying the kp fixtures into a webhook named "m16b-crew1-kp" in parallel. Poll (≤20 min)
   until that webhook has ≥60 events, then open Data → an execve row → the process tree modal; check it renders
   (nodes, icons, details panel, activity tabs, banners for 03_legacy_nohost "Host unknown"), from all four entry
   points that exist live (Data row, drill-down; alert detail only if an alert exists — do not create one).
   Screenshot each to /dev/shm/fro_crew/crew-3-m16b/.
4. Re-run m13.sh / m15.sh / m16.sh against the mock to confirm nothing regressed.
Debrief per common rules + screenshot paths.
