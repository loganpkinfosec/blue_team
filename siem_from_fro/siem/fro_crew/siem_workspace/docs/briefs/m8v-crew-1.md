# M8-V (crew-1): live post-deploy verification — read-only on code
Context: Fro restarted siemd (pid 119922) + siem-collector (pid 119955) at ~13:0x with the M7-C (lingering close) + M8 (rules→sources, alerts by rule name) build. nginx + Mongo untouched. 0 rules existed, so migration was a no-op.
Do (against https://gaia, the live stack):
1. `tests/e2e.sh` (includes M8 cases). Report pass/fail per case.
2. `server/build/ws_client --abuse` via https://gaia/hook/... on a fresh websocket-transport webhook: expect 11/11 (oversize must now close 1009 THROUGH nginx — M7-V failure fixed by M7-C).
3. Token hygiene: grep deploy/run/siemd.log and collector.log for any full 43-char token of the webhooks you created (expect none; ≤6-char prefixes OK).
Constraints: do NOT edit source, do NOT restart daemons, no docker (you have none). Never print admin_key or full tokens in your debrief. Delete every webhook you create when done; report their ObjectIds (their events stay — purge is a separate user decision).
Done = debrief with the 3 results + skipped/risk lines per CREW_STYLE.md.
