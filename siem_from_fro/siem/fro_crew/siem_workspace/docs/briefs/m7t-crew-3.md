# M7-T UI — per-webhook transport (crew-3)
Read first: CREW_STYLE.md (binding), PLAN.md "D45". Builds on your M7-U work. crew-2 is (or has) added `transport` to the API.
- Create/edit form: transport select (POST / WebSocket), default POST, sent as `transport: "post"|"websocket"`.
- Webhooks table: transport pill; the URL / copy button shows what the API returns (https:// or wss://).
- Editing transport on an existing hook: use your ui.confirm to warn that the old transport stops working immediately.
- web/mock.js fixture + tests/e2e.sh: create one hook of each transport, check the returned url scheme and the 404 on mismatch.
Files you own: web/*, tests/e2e.sh. Not server/.
Done: static D40 check still passes, e2e passes, UI harness covers create (both) + edit-transport confirm.
Debrief: changes, results, then skipped/risk lines.
