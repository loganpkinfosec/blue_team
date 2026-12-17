# M17-T crew-2 — target is up; run the end-to-end test
Standing rules: docs/briefs/m17-common.md. Fro ran target-up.sh at ~12:56: m17-target is up, systemd "running", SSH on
127.0.0.1:42932. deploy/ansible is complete: crew-3 (site.yml, inventory example, group_vars, README, siem_files,
siem_secrets, siem_stack) and crew-1 (siem_deps, siem_build, siem_services incl. the new restart-after-abort tasks,
siem_verify). Use the CURRENT repo copy (re-copy if you staged an old one).
Run your smoke.yml, then run.sh: ansible-lint, --syntax-check, --check on the fresh target, full run, 2nd run
(target changed=0). Then crew-1's restart test: `touch {{siem_root}}/deploy/siemd.conf` in the target → rerun → both units
restarted (new PIDs) → rerun → changed=0. Then in-target probes over SSH (sudo with the become password is fine INSIDE
the target): curl --cacert <generated gaia.crt> https://gaia:8080/ = 200; systemctl is-active siemd siem-collector; API
login with the generated key read inside the target (never print it) → GET /api/webhooks = 200 []; POST a small JSON to
a webhook you create there → 202 and it is listed; grep every log you saved for the generated admin key and Mongo
passwords (read inside the target, compare there; print only the hit count) = 0.
You may NOT run sudo or docker on THIS host; if you need the container restarted or removed, ask me in the debrief.
If something fails: record task name + role + error, keep going where possible, and do not edit deploy/ansible
(Fro routes fixes). Keep the target up at the end. Debrief per your brief (each step PASS/FAIL with evidence).
