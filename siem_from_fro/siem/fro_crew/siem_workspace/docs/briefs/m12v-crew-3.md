# M12-V (crew-3) — live UI smoke after the M12 + M10-R2 deploy

Deployed 2026-12-15: siemd 945618 / collector 945650. Server-side batching changed the ingest path; the 30-day
archive TTL is now live ("converted"). web/ itself is unchanged since M11.

## Do (Marionette harness, live https://gaia; see memory/notes on cert-page gotchas)
1. Log in, create a webhook (POST transport) and a rule scoped to it, POST 3 events via curl that hit the rule,
   and confirm the alerts and their group appear in the UI (counts right).
2. Close one alert via the dialog (analyst, a disposition and reasoning), then check the Archive tab: the row shows,
   the retention text says 30 days, and "Deleted on" = closed_at + 30 days (local tz).
3. IOC chips: Copy works for at least an IP and a hostname (clipboard or fallback path), and the aria-live
   announcement fires.
4. Rule edit: rename the rule, and the open group shows the new name.
5. No console errors. Clean up the webhook and rule you created (the closed alert stays and expires via TTL).

## Files you own
Your test harness files only (scratch, or tests/ui_* if you already have them). Do NOT edit web/ or server/:
report bugs with repro steps.

## Constraints
Never print admin_key or full tokens (≤6 chars). Don't restart the daemons.

## Done = debrief with
a pass/fail count per step, and any defect with its repro.
