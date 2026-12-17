# M17-G crew-1 — fixes in your roles (from crew-3's review + crew-2's test)
Standing rules: docs/briefs/m17-common.md. Files: roles/{siem_deps,siem_build,siem_services,siem_verify}/** only.
crew-2's real run on Debian 13 PASSED (70 ok/29 changed, 2nd run 0, restart test ok, leak scan 0). Fix, keep that green:
1. MED (crew-3 #1) build as a SEPARATE system user (e.g. siem-build: nologin, no groups, not siem); root installs from a
   build dir siem cannot write; copy without following symlinks (verify the source is a regular file owned by
   siem-build, or install via `install -m 0755` from a path you stat first). The daemons' uid must never own anything
   root later executes or copies.
2. MED (crew-3 #2) siem_verify must prove the DB works: POST to /hook/<random well-formed 43-char token> through
   https://{{siem_hostname}}:{{siem_front_port}} and expect 404 (503 = DB down → fail with a clear message). Keep UI 200.
3. LOW (crew-3 #4) docker coexistence: if containerd.io or docker-ce (Docker's repo) is present, do not install
   docker.io; require the compose v2 plugin and fail early with a clear message if missing.
4. LOW (crew-3 #6) record the sha256 of each installed binary at build; if bin/<x> no longer matches, rebuild+reinstall.
5. crew-2 FAIL: `--check` on a fresh host dies in "Install build and runtime packages" (python3-apt missing). In check
   mode only, skip apt tasks with a clear warning when python3-apt is absent (do NOT install anything in check mode).
crew-3 owns README/site.yml (it adds the prerequisite note and the arch/path asserts). Verify with crew-2's venv
(ansible-lint 0, syntax ok) and your local tests; crew-2 re-runs the real target after both of you finish.
