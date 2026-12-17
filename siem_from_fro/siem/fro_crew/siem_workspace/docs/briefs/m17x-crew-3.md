# M17-X crew-3 — README: variable-precedence trap (crew-2 found it live)
Standing rules: docs/briefs/m17-common.md. File: deploy/ansible/README.md only.
crew-2: with an inventory OUTSIDE deploy/ansible, values in a group_vars/ beside that inventory (incl. the vault's
siem_nginx_log_uri) silently LOSE to deploy/ansible/group_vars/siem/main.yml (playbook group_vars beat inventory
group_vars). The run is rc 0 and the setting is ignored. Add a short, prominent note where the vault/inventory steps
are: keep vault.yml in deploy/ansible/group_vars/siem/ (as documented), or override with `-e @file` / `--extra-vars`;
explain why in one sentence. Also add the "turn the feed off / change the token" steps (set the var empty → rerun;
new token → rerun; the old nginx webhook stays, delete it in the UI if wanted). Keep the README accurate to the roles.
