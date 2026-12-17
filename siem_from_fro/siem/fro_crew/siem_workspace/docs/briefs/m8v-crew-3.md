# M8-V (crew-3): live UI click-through — read-only on code
Context: Fro deployed M7-C + M8 to the live stack (https://gaia) at ~13:0x. crew-1 is running e2e/ws checks in parallel — create your own test webhooks with a "m8v-ui-" name prefix and touch only those.
Use the Marionette harness (see your memory / ui-harness notes; firefox + openssl only). Verify on the LIVE site:
1. Delete confirmations use the in-app <dialog> (no window.confirm/alert/prompt): webhook delete, rule delete, alert-group delete; cancel really cancels, confirm really deletes.
2. Webhook create: transport select (POST / WebSocket); the shown URL is https://gaia/hook/… for POST and wss://gaia/hook/… for WS. Transport not editable afterwards.
3. Rule create/edit: sources picker (pick individual webhooks; "category" acts as a pick-helper that selects that category's webhooks); ≥1 source required.
4. Alerts view groups by alert type = rule NAME; "delete matching" for a group removes only that rule's alerts. (Generate a hit by POSTing to your m8v webhook with a matching term.)
Constraints: no source edits, no daemon restarts. Don't print admin_key or full tokens. Delete your m8v-ui-* webhooks/rules at the end.
Done = debrief: pass/fail per item, screenshots paths if any (scratch only), skipped/risk lines per CREW_STYLE.md.
