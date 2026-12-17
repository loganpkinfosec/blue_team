# M17-A crew-3 — site.yml, inventory, group_vars, README, roles siem_files, siem_secrets, siem_stack
Read docs/briefs/m17-common.md, then PLAN.md "M17". Files you own: deploy/ansible/{site.yml,inventory.example.ini,
ansible.cfg,README.md,group_vars/**} and deploy/ansible/roles/{siem_files,siem_secrets,siem_stack}/**. crew-1 writes
siem_deps/siem_build/siem_services/siem_verify in parallel (handler name "restart siem services" is theirs).
- site.yml + group_vars/siem/main.yml (PLAN variables) + vault.yml.example (ansible_become_password) + inventory
  example + ansible.cfg. README: prerequisites on the controller, copying the inventory, creating/encrypting the vault,
  the run command, what gets installed where, where the admin key is (path only; read with sudo), how to set
  nginx_log_uri later, how to re-run/upgrade, and that clients must resolve gaia (DNS or hosts).
- siem_files: build a tarball on the controller (delegate_to localhost, become false) of exactly the program files in
  PLAN (exclude every secret/run/build path; assert after packing that no excluded path is inside), unarchive into
  {{siem_root}} root-owned, keep a checksum stamp so an unchanged tree is changed=0; set a fact or notify so the build
  and the restart handler run only on change (agree names with crew-1 via your debrief).
- siem_secrets: read scripts/setup_secrets.sh, scripts/gen_cert.sh, scripts/mongo_up.sh, deploy/mongo-init/01-init.js
  (do NOT read deploy/siemd.conf values). Generate on the target only if absent: siemd.conf (mode 0600 siem; notify off;
  base_url https://{{siem_hostname}}:{{siem_front_port}}; nginx_log_uri from the var), Mongo credentials (whatever
  compose/mongo-init need, 0600), gaia cert+key (key 0600 siem, SAN DNS:{{siem_hostname}}). no_log everywhere a value
  appears. deploy/run 0700 siem, deploy/run/nginxlog 0711 siem. A 2nd run must not regenerate anything.
- siem_stack: docker compose (v2) up -d mongo, wait healthy, then nginx (profile proxy), then
  `docker exec siem-nginx nginx -t`; idempotent (no recreate when nothing changed; recreate nginx when nginx.conf or
  certs changed — single-file bind mount needs recreate, not reload).
