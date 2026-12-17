# M17-V crew-2 — phase 2: FRESH target (Fro ran target-down + target-up at ~13:46; systemd running, same SSH port/key)
Standing rules: docs/briefs/m17-common.md. Target has NO python3-apt.
1. Exactly the README path a user follows: lint, syntax, --check on the fresh host (must pass with the python3-apt
   warning, rc 0), full run, 2nd run changed=0, --check changed=0.
2. Probes 10/10 + leak scan (whole run incl. the first, secret-generating run at -v) = 0 hits.
3. Real source-change upgrade: make a scratch COPY of the repo under /dev/shm/fro_crew/crew-2-m17/src-copy (exclude
   deploy/siemd.conf, smtp.secret, certs/, run/, server/build/ — never copy secrets), add one harmless comment line to
   server/src/main.c in the copy, run with -e siem_src=<copy> → rebuild + restart (new PIDs), probes ok, next run
   changed=0. Remove the copy afterwards.
4. Keep the target up. Debrief each step PASS/FAIL with evidence.
