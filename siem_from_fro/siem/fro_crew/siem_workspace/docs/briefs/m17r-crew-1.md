# M17-R crew-1 — review crew-3's Ansible files (READ ONLY)
Standing rules: docs/briefs/m17-common.md. Review deploy/ansible/{site.yml,ansible.cfg,inventory.example.ini,README.md,
group_vars/**} and roles/{siem_files,siem_secrets,siem_stack}/** against PLAN.md M17. Look for: any secret that can
reach Ansible output, logs, the controller, or the tarball (no_log gaps, debug, register+fail_msg, diff mode
`--diff` leaking template content!); modes/owners vs PLAN; idempotency breakers; the tarball include/exclude (could
deploy/siemd.conf, certs, run/, smtp.secret, .env ever be packed?); regeneration that could lock the user out of an
existing Mongo volume; compose recreate logic; /etc/hosts edit safety; README correctness (commands work as written,
vault steps). Rank HIGH/MED/LOW with file:line + concrete failure. crew-2 is running the real test now; do not touch
its files.
