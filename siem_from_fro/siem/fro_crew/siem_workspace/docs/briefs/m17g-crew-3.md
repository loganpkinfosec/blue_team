# M17-G crew-3 — fixes in your files (from crew-1's review + crew-2's test + crew-3's own LOW 3/5)
Standing rules: docs/briefs/m17-common.md. Files: deploy/ansible/{site.yml,ansible.cfg,inventory.example.ini,README.md,
group_vars/**}, roles/{siem_files,siem_secrets,siem_stack}/**, deploy/.gitignore.
crew-2's real run on Debian 13 PASSED. Fix, keep it green:
1. MED (crew-1 #1) patch nginx.conf (port/name) right after unarchive, so no window resets it to defaults.
2. MED (crew-1 #2) prune every shipped tree (web/, scripts/, deploy/nginx, deploy/mongo-init, docs/, server/*) of files
   not in the new tarball; never touch deploy/siemd.conf, certs/, run/, .env, smtp.secret.
3. LOW (crew-1 #3) check the certificate/hostname BEFORE rewriting base_url.
4. LOW (crew-1 #4) `check_mode: false` on read-only probes (F:3, S:51) so --check refuses where the real run would;
   tolerate missing docker in check mode.
5. LOW (crew-1 #5) gaia.crt missing but key present → stop (as for other half pairs), as README promises.
6. LOW (crew-1 #6 + crew-3 #3/#5) site.yml asserts: siem_root normalised (no //, no trailing /) and not under /home,
   /root, /tmp, /var/tmp, /run; ansible_architecture == x86_64 (-fcf-protection) with a clear message.
7. LOW (crew-1 #7) /etc/hosts: manage one marked line (e.g. blockinfile with a marker) so a rename replaces it; backup.
8. LOW (crew-1 #8/#10) README: drop the obsolete manual-restart note (restart-after-abort exists); prefer
   `ansible-vault create`; add the prerequisite "python3 and python3-apt on the target for --check" ; deploy/.gitignore:
   smtp.secret, ansible/inventory.ini, ansible/group_vars/siem/vault.yml.
9. LOW (crew-1 #9) assert notify_default_to is set when siem_notify_enabled is true.
Verify locally (your stub method, ansible-lint 0, syntax ok); crew-2 re-runs the real target after both of you finish.
