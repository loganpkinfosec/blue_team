# M17-A crew-2 — Ansible test harness (no deploy/ansible edits)
Read docs/briefs/m17-common.md, then PLAN.md "M17". You own only /dev/shm/fro_crew/crew-2-m17/** (or the scratch dir
of your choice under /dev/shm/fro_crew) — nothing in the repo. You MAY use `sudo -n docker` for YOUR test containers
only (name them m17-target*, label them; never touch siem-*, mysql_dev-*). The user approved this test 2026-12-17.
1. Python venv with ansible-core + ansible-lint (pip, pinned versions; record them).
2. Target: a Debian 13 (debian:trixie) image with systemd as PID 1, openssh-server, sudo, a user "deploy" with a sudo
   PASSWORD (not NOPASSWD) and your SSH key; privileged (needed for Docker-in-Docker + systemd), on its OWN bridge
   network (never --network host — the target's nginx binds :8080 and mongo :27017 inside it). Publish only SSH to
   127.0.0.1:<random high port>.
3. Inventory + vault for the test (vault password in a 0600 file in your dir), exactly the way the README will tell
   the user (follow crew-3's deploy/ansible/README.md once it exists).
4. When crew-1 and crew-3 have finished (poll for deploy/ansible/site.yml and all 7 roles, up to 30 min; meanwhile
   build and smoke-test your target), run: ansible-lint, --syntax-check, --check (expect some skips), full run, 2nd run
   (record changed count, target 0), then inside the target: curl https://gaia:8080/ with the generated cert = 200,
   systemctl is-active siemd siem-collector, an API login with the generated key read INSIDE the target (never print it)
   and GET /api/webhooks = 200 [] , and grep the full ansible output for any secret value (admin key, mongo pass) = 0 hits.
5. Do not tear down at the end (Fro may want to look); report the container name and how to remove it.
Debrief: versions, each step PASS/FAIL with evidence, every failure with the task name and role (so Fro can route it).
