# M19 — enforce start at boot + one manual start/stop handle (crew-1)

User request 2026-12-17: "within the SIEM (deploy/ansible) enforce it to automatically start on startup; how do I start it manually?"

## Current state (Fro's read)
- siemd/siem-collector units: enabled, WantedBy=multi-user.target, Restart=on-failure, Wants/After docker.
- docker.service enabled (siem_deps); siem-firewall.service enabled (siem_firewall, when siem_firewall_enabled).
- mongo/nginx: only `restart: unless-stopped` in compose. GAP: after a `docker compose stop` / `docker stop`, they do
  NOT come back at boot, and nothing in systemd starts them. Daemons only Want docker, not the containers.
- GAP: Restart=on-failure leaves a daemon down after a clean exit / plain kill.
- GAP: no single handle to start/stop the whole SIEM; siem_verify does not check enablement.

## Objective (design decided; deviate only with a reason in the debrief)
1. NEW unit `siem-stack.service` (template in roles/siem_services): Type=oneshot, RemainAfterExit=yes,
   Wants+After=docker.service (Wants, not Requires: same reason as the daemons, docker.io upgrades),
   After=siem-firewall.service when the firewall is enabled. ExecStart = the same compose command siem_stack uses
   (`up --detach --wait --wait-timeout 300 mongo nginx`, chdir/WorkingDirectory {{siem_root}}/deploy, absolute
   docker path). ExecStop = compose `stop nginx mongo`. Generous TimeoutStartSec. Runs as root (needs docker socket);
   keep it minimal and hardened where it does not break docker CLI.
2. NEW `siem.target`: Wants= siem-stack.service siemd.service siem-collector.service (+ siem-firewall.service when
   enabled); WantedBy=multi-user.target. Enabled.
3. Daemon units: add Wants+After=siem-stack.service, PartOf=siem.target; WantedBy=siem.target.
   siem-stack: PartOf=siem.target, WantedBy=siem.target. Restart=always for both daemons (keep StartLimit*; the
   ExecStartPre --check still guards a bad conf). Existing installs have multi-user.target.wants symlinks for the
   daemons: make enablement converge (reenable or remove old links) and stay idempotent (2nd run changed=0).
4. Order in the play: siem_stack still brings the containers up during the run (nginx force-recreate logic stays
   there); the new unit must not fight it (e.g. starting siem-stack after siem_stack ran is a no-op `up`).
   Stopping siem.target must stop daemons + containers; starting it must bring everything back.
5. siem_verify: assert `systemctl is-enabled` = enabled for docker.service, siem.target, siem-stack.service, siemd,
   siem-collector (+ siem-firewall when enabled); and siem.target active.
6. README.md (deploy/ansible): new section "Start, stop and boot" with exact commands:
   `sudo systemctl start|stop|restart siem.target`, `systemctl status siem.target siem-stack siemd siem-collector`,
   `systemctl list-dependencies siem.target`, `journalctl -u siemd -u siem-collector -u siem-stack`,
   `sudo systemctl reset-failed` after StartLimit hit, and that re-running the playbook also (re)starts it.
   State plainly: what starts at boot, and that `systemctl stop siem.target` survives until next boot only
   (unless `disable`d). Keep README style (short, plain).

## Files you own
deploy/ansible/roles/siem_services/** (new templates ok), roles/siem_verify/**, README.md section above, site.yml
only if needed. Read-only: roles/siem_stack (crew-3's) — if it must change, tell me, don't edit.
Do NOT touch inventory.siem.yml (user's file, real host) and do NOT run anything against its host.

## Verify (definition of done)
- ansible-playbook --syntax-check, ansible-lint (if available in the harness venv) 0 findings; systemd-analyze verify
  on rendered units.
- Real run on the disposable target m17-target (ssh 127.0.0.1:42932, harness /dev/shm/fro_crew/crew-2-m17:
  env.sh, inventory.ini, group_vars, pb). Fro is bringing it up now; wait for it (ssh succeeds) before running.
  Run 1 full, run 2 changed=0. Then `systemctl stop siem.target` → daemons+containers down; `start` → all up, probes ok.
- Reboot test needs docker on the host: you cannot do it. In the debrief give Fro exact post-boot checks; Fro will
  `docker restart m17-target` twice (once normal, once after `systemctl stop siem.target` + `docker stop siem-mongo`
  inside the target) and run them / hand them back to you.
- Debrief: files changed, design deviations, run results (ok/changed counts), the README section text verbatim.

## Harness (added by Fro after dispatch): TARGET IS UP (m17-target, ssh 127.0.0.1:42932)
- playbook: `source /dev/shm/fro_crew/crew-2-m17/env.sh && cd $A && $PB site.yml` (from repo; nginx feed stays off — fine)
- root shell on target: `/dev/shm/fro_crew/crew-2-m17/tssh.sh SCRIPTFILE`
- fresh target: first run pulls images + full build (~6 min).
