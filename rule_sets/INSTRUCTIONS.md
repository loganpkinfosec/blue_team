# r7_telemetry.py — Rapid7 InsightIDR telemetry client

Single-file Python CLI **and** importable library for pulling data out of
**Rapid7 InsightIDR** via its REST APIs: logs, events, volume stats, detection
rules, custom log alerts, investigations, and alerts (with full evidences).

## Setup

```bash
pip install requests
export R7_API_KEY=...        # Insight platform API key (org or user key)
export R7_REGION=us3         # optional, default us3
chmod +x src/r7_telemetry.py
```

The key is read from the environment only — never pass it on the command line.
Alert/event data contains PII; exports are written mode `0600`.

### Endpoints used (both region-scoped)
- `https://{region}.rest.logs.insight.rapid7.com` — Log Search: logs, events, volume, tags/custom alerts
- `https://{region}.api.insight.rapid7.com` — platform: detection rules, investigations, Alert Triage

Auth is the `x-api-key` header on a shared session.

## Commands

```bash
./src/r7_telemetry.py logs                    # list logs + log sets and their IDs
./src/r7_telemetry.py events  <log> [-q LEQL] [--hours N | --minutes N] [--lag MIN]
./src/r7_telemetry.py volume  <log> [--hours N] [--slices N] [-q where(...)] [--lag MIN]
./src/r7_telemetry.py rules   [--set DR] [--active] [--grep TEXT] [--leql] [--json] [--refresh]
./src/r7_telemetry.py investigations [--days N] [--status OPEN] [--priority HIGH] [--grep T] [--json]
./src/r7_telemetry.py alerts  [--days N | --all] [--status OPEN] [--priority HIGH] [--grep T] [--json]
./src/r7_telemetry.py alerts-export OUT.jsonl [--days N | --all] [--workers 8] [--no-details]
```

`<log>` is a log **ID** or an **exact** log name (e.g. `"DNS Query"`); `resolve_log`
matches either. Run `logs` first to find names/IDs.

### What each does
- **logs** — enumerate every log with its ID and parent log set(s).
- **events** — raw events as JSON lines. `-q` is an LEQL filter (`where(result=FAILED)`);
  omit it for all events. The `message` field is JSON-decoded when possible.
- **volume** — event counts per time slice (a `calculate(count) timeslice(N)` stat query).
  Prints `YYYY-MM-DD HH:MM  <count>` per slice.
- **rules** — all detection rules (Rapid7 ABA/`DR` + custom) **and** custom Log Search
  alerts (`LOG`), normalized into one shape. Cached 6h at `~/.cache/r7_rules.json`
  (`--refresh` to ignore). `--leql` prints each rule's condition; `--json` dumps rows.
- **investigations** — all history by default; server-side `--status`/`--priority`,
  client-side `--grep` on title. Ends with a summary breakdown on stderr.
- **alerts** — Alert Triage API, newest first. `--days` (default 30) or `--all` for full
  history. `--status`/`--priority`/`--grep` filter client-side.
- **alerts-export** — every alert + evidences (raw triggering events) + actors to JSONL.
  Threaded (`--workers`), **resumable**, `--no-details` for metadata only.

## Library use

```python
from r7_telemetry import R7LogSearch   # with rule_sets/src on sys.path
r7 = R7LogSearch()                                   # reads R7_API_KEY / R7_REGION
for ev in r7.events(r7.resolve_log("DNS Query"), hours=1):
    ...
series = r7.volume(r7.resolve_log("DNS Query"), hours=24, slices=24)
rules  = r7.detection_rules()                        # generator
alerts = r7.alerts(days=7)                           # generator, newest first
full   = r7.alert_details(next(alerts))              # add evidences + actors
```

## Behavior that matters (API quirks this tool handles for you)

- **Retries** — `_req` does 6 tries with exponential backoff and honors `Retry-After`
  on 429 / 5xx.
- **Async queries** — Log Search returns `202` while a query runs; the client polls the
  `Self` link until complete, then follows `Next` links to page results.
- **Ingest lag** — events index ~6 min late. Use `--lag N` to end the window N minutes
  ago so you don't miss trailing events near "now".
- **Stat queries reject `per_page`** — `volume` omits it (the API errors otherwise).
- **Alert Triage 100-result ceiling** — full alert objects are served only for the first
  100 results of a search. `_alert_window` **recursively bisects** any window with >100
  alerts until each slice fits one page (warns if >100 land in a single second).
- **7-month window cap** — `alerts()` walks history backward in 180-day chunks; with
  `--all` it stops after 2 consecutive empty chunks.
- **Detection rules paging** — `/idr/v1/rules` uses an opaque `position` cursor, size 100.

## alerts-export resume semantics

Appends JSON lines and skips any `rrn` already in the file, so an interrupted or
rate-limited/401'd run **continues where it stopped** — just re-run with the same
output path. Per-alert detail failures are recorded on the alert as `_details_error`
rather than aborting the run. Progress and a final summary print to stderr.

```bash
./src/r7_telemetry.py alerts-export exports/alerts_all.jsonl --all --workers 8
# interrupted? re-run the exact same line to resume.
```

## Troubleshooting

- `set R7_API_KEY` — the env var is unset.
- `HTTP 401: Could not authenticate user/session` — key expired/revoked or the session
  dropped mid-run. Rotate the key, re-export, and re-run `alerts-export` to resume.
- `no log named/ID '...'` — run `logs` to get exact names/IDs.
- Empty results near "now" — raise `--lag` to account for ingest delay.

> Note: `src/test_api.py` hits the VM (`/vm/v4/`) API with a **hardcoded
> API key**. Rotate/remove it and scrub it from git history before sharing this repo.
