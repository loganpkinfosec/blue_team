# M16-B crew-1 — live API: custom URI + process tree data
Read docs/briefs/m16b-common.md, then PLAN.md M16 (D71) and M15 (D69). All through https://gaia:8080.
1. D71 live: POST /api/webhooks with a fresh good token (openssl recipe) → 201, url == https://gaia:8080/hook/<token>
   (or base_url form), token_source user in GET list. Same token again → 409 token_taken. Bad tokens: 42 chars,
   bad last char, 43×'A' → 400 with reason format/encoding/weak. Blank token → generated (token_source generated).
2. POST a JSON event to the custom-token URI through nginx → 202; it appears in GET /api/events for that webhook.
   Then check nginx's container log is NOT needed (no docker) — instead confirm with Fro in the debrief.
3. Process tree data: create a websocket-transport webhook "m16b-crew1-kp" with category endpoint, then run
   tests/replay_kp.sh for real (read it first; it may be dry-run only — run it live against the wss URL, or write a
   throw-away sender under /dev/shm/fro_crew/crew-1-m16b/ that sends the tests/fixtures/linux_kp/*.jsonl lines over
   WebSocket, one message per line). Confirm all 64 lines stored, event JSON has "schema":"linux-kp".
4. GET /api/proctree?event=<id of a part-0 execve from 01_host_a_tree> → 200; check nodes/ancestors/siblings/
   descendants/activity match the fixture README's expectations; host-scoped (02_host_b not mixed in); 03_legacy_nohost
   gives host_scoped:false; 06_seq_reset does not merge the two seq runs wrongly. Also 404 for an unknown id, 400 for
   a malformed id, 422 for a non-tree event.
Debrief per common rules + the event id of a good tree root for crew-3 (Fro relays it).
