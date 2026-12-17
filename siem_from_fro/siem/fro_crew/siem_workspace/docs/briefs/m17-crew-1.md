# M17-A crew-1 — roles siem_deps, siem_build, siem_services, siem_verify
Read docs/briefs/m17-common.md, then PLAN.md "M17" (D73, variables, target layout). Files you own:
deploy/ansible/roles/{siem_deps,siem_build,siem_services,siem_verify}/** only. crew-3 writes site.yml, group_vars,
inventory, README and the other roles in parallel; use the PLAN variable names exactly.
- siem_deps: apt (update_cache with cache_valid_time) — gcc/build-essential, make, libssl-dev, openssl, curl,
  ca-certificates, docker packages (verify the trixie names: docker.io and docker-compose v2 or the compose plugin;
  check with `apt-cache policy` here — read-only), rsync not needed. Create {{siem_group}} + {{siem_user}} (system,
  /usr/sbin/nologin, home {{siem_root}}, create_home false, not in docker group). Enable+start docker.
- siem_build: run `make -C server all` and `make -C server verify-hardening` in {{siem_root}} as an unprivileged user
  (become_user: {{siem_user}} needs write to server/build — create {{siem_root}}/server/build owned by siem, or build
  as a dedicated build step; your call, explain). Rebuild only when sources changed (e.g. a stamp of the source tree
  checksum, or listen to a "siem sources changed" handler/fact from siem_files — coordinate via a fact name you
  propose in the debrief; default: compare `make -q` result). Fail the play if verify-hardening fails. Notify
  "restart siem services" when binaries change.
- siem_services: templates siemd.service + siem-collector.service per PLAN (hardening directives; verify each with
  `systemd-analyze verify` here on a temp copy and report `systemd-analyze security` scores if possible), daemon-reload,
  enable+start collector then siemd. Handler "restart siem services": restart collector, then siemd. ExecStartPre
  --check. Read server/src/main.c for signals/--check behaviour and scripts/siem.sh for the start order.
- siem_verify: `siemd -c deploy/siemd.conf --check` (as siem, cwd {{siem_root}}), units active, wait (retries) for
  https://{{siem_hostname}}:{{siem_front_port}}/ = 200 with ca_path = the generated gaia.crt (uri module,
  validate_certs true), and print the admin key's FILE PATH (never the key) + the URL.
Verify: ansible-lint/syntax will be run by crew-2; you can `python3 -I -c 'import yaml…'`-check your YAML parses.
