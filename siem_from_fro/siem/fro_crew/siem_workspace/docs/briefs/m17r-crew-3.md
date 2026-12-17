# M17-R crew-3 — review crew-1's Ansible roles (READ ONLY)
Standing rules: docs/briefs/m17-common.md. Review deploy/ansible/roles/{siem_deps,siem_build,siem_services,siem_verify}/**
against PLAN.md M17. Look for: apt/docker package choices on trixie (docker-ce coexistence), the siem user (no shell,
no docker group), build as unprivileged user + install root-owned (could siem replace a binary root runs?), rebuild
trigger correctness, verify-hardening actually gating, the unit template (sandboxing that would break siemd: paths it
must write — deploy/run, the db socket, schema reload; ProtectHome vs siem_root; IPAddressDeny vs Mongo 127.0.0.1;
RestrictAddressFamilies incl. AF_UNIX for nginxlog), restart-after-abort tasks (false restarts each run?), siem_verify
leaking the admin key (it must print the path only; check `--diff`/`-v` too). Rank HIGH/MED/LOW with file:line +
concrete failure. crew-2 is running the real test now; do not touch its files.
