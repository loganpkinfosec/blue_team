# M17-U crew-2 — phase 1: UPGRADE test on the existing m17-target (current repo copy)
Standing rules: docs/briefs/m17-common.md. crew-1 + crew-3 finished M17-G (separate siem-build user, DB probe in verify,
docker coexistence, binary checksums, check-mode without python3-apt; nginx patch after unarchive, prune all trees,
cert check first, asserts, marked /etc/hosts block, README, new var siem_notify_default_to).
On the EXISTING target (deployed with the old roles):
1. lint + syntax; --check (expect changes reported, rc 0); full run (= upgrade; expect one rebuild+restart);
   2nd run changed=0; --check changed=0.
2. Confirm: secrets unchanged (compare sha256 of siemd.conf/.env/gaia.key before/after INSIDE the target, print only
   equal/different); siem-build uid != siem uid; bin/ root-owned; /etc/hosts has the marked block once.
3. DB probe: inside the target `docker stop siem-mongo` → run siem_verify only (--tags if available, else full run) →
   must FAIL with "cannot use MongoDB (HTTP 503 ...)"; `docker start siem-mongo` → run → PASS, changed=0 after.
4. Re-run the probes (UI 200, login, webhook create/POST/list/delete) and the leak scan over all new logs.
Then STOP and debrief (phase 2 = fresh target: Fro runs target-down/up; you keep the Dockerfile WITHOUT python3-apt so
the check-mode skip path is exercised).
