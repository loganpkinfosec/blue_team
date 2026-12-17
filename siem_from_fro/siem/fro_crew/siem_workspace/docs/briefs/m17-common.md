# M17 standing rules (all crew). Read this, then PLAN.md section "M17" (binding spec), then your own brief.
- The LIVE SIEM on this host stays untouched: do NOT start/stop/restart siemd, siem-collector, siem-nginx, siem-mongo;
  do not run scripts/siem.sh; do not touch mysql_dev-db-1. No sudo/docker except crew-2's throwaway test container.
- Never read or print secrets: deploy/siemd.conf values, deploy/smtp.secret (never open), deploy/certs/gaia.key,
  tokens (≤6 chars). The playbook must GENERATE its own on the target; never copy ours.
- ZERO emails: the deployed config has notify off; no test may send mail.
- Edit only the files your brief lists. Need a change elsewhere (other roles, PLAN.md variables)? Say so in your
  debrief. Commit/push nothing.
- Ansible: ansible.builtin modules only; YAML 2-space; FQCN module names; `no_log: true` on any task that handles a
  secret; idempotent (2nd run changed=0); `changed_when`/`creates` for commands; no shell when a module fits.
- Target is Debian 13 (trixie). Do not assume anything about this dev host's paths (/home/user) on the target.
- Debrief: files, variables used/added, what you verified (with numbers), what is NOT done, open questions.
