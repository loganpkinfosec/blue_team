# siem

A small, source-agnostic, self-hosted SIEM. Any system that can make an HTTPS
POST with JSON can be a log source. The SIEM has no built-in knowledge of any
particular product or log format. Events are stored in MongoDB, and a web console
lets an engineer:

- create webhook endpoints (name + description, each with its own bearer token),
- search logs by date/time range and keywords,
- write alert rules (regex and/or a MongoDB aggregation pipeline) with criticality, description, MITRE ATT&CK
  tactics/techniques and a recommended action,
- review, expand and acknowledge alerts.

Alerts are e-mailed with **swaks** to `loganpkinfosec@gmail.com` from
`siem@loganklein.tech`; both can be changed in `.env`.

```
server/      FastAPI app (API, ingest, rule engine, e-mail) + static GUI
mongo/       app + read-only rule accounts, created on first MongoDB start
```

Shippers and forwarders for specific products live with the systems that
produce the data, not in this repo. From the SIEM's side, each one is just a
client of a webhook.

No IAM yet: anyone who can reach the console can use it. Keep port 8443 on a
trusted network, or bind it to one interface with `SIEM_BIND`.

## Run

```sh
./gen-env.sh                        # .env with random MongoDB passwords
$EDITOR .env                        # SIEM_PUBLIC_URL, SIEM_TLS_SANS, SMTP_*
sudo docker compose up -d --build
sudo docker compose logs siem       # prints the certificate SHA-256 fingerprint
```

Open `https://<host>:8443/`. The certificate is self-signed. It is generated on
first start with the SANs `localhost`, `siem`, `127.0.0.1` and anything in
`SIEM_TLS_SANS` (for example `IP:192.168.1.10,DNS:siem.lan`), and is kept in the
`siem-certs` volume. Download it from the Webhooks tab or `GET /api/tls/cert` and
give it to clients as their CA file. To issue a new one, delete the volume.

### Migrating from MySQL

Earlier versions stored everything in MySQL. To move an existing install:

```sh
# 1. add MONGO_ROOT_PASSWORD, MONGO_PASSWORD and MONGO_RO_PASSWORD to .env
#    (three different values, e.g. from `openssl rand -hex 24`); keep MYSQL_PASSWORD for step 3
# 2. start MongoDB and the new app; the old mysql container keeps running
sudo docker compose up -d --build
# 3. copy webhooks (tokens keep working), logs, rules, alerts and saved queries
sudo docker compose run --rm --user root --env-from-file .env --entrypoint sh siem -c \
    "pip install -q pymysql cryptography && python3 -m app.migrate_mysql"
# 4. once the console looks right, remove the old database
sudo docker compose up -d --remove-orphans && sudo docker volume rm siem_mysql-data && sudo rm -r mysql
```

The copy refuses to run if MongoDB already holds data, so do step 3 before
sending new events. SQL rules cannot be translated: they arrive **disabled**,
with the old SQL in their description, and need a pipeline written by hand.

## Ingest API

```
POST /ingest/<slug>
Authorization: Bearer <token>
Content-Type: application/json

{"message": "...", ...}            one event, or
[{...}, {...}]                     a batch
```

| Response | Meaning |
|---|---|
| `202` | `{"accepted": n, "first_id": …, "last_id": …}` |
| `400` | not JSON, not an object or array of objects, NaN/Infinity, nested too deep for MongoDB (a rejected batch stores nothing) |
| `401` | missing or wrong token (unknown slugs get the same answer) |
| `403` | webhook disabled |
| `413` | request body larger than `SIEM_MAX_BODY_BYTES` (default 1 MiB per POST, single event or batch) |
| `415` | Content-Type is not `application/json` |

HTTPS only: plain HTTP is not served. There is no rate limiting. Tokens are
stored as SHA-256 hashes and shown once, at creation or rotation.

### Sending data

Any HTTP client works. The console shows ready-to-paste curl and Python snippets
when a webhook is created.

```sh
curl --cacert siem.crt -X POST https://<host>:8443/ingest/<slug> \
  -H 'Authorization: Bearer <token>' -H 'Content-Type: application/json' \
  -d '[{"@timestamp": "2026-09-23T16:30:01Z", "user": "admin", "action": "login_failed", "src_ip": "10.0.0.66"}]'
```

```python
requests.post(url, json=events, headers={"Authorization": f"Bearer {token}"}, verify="siem.crt")
```

### Per-source settings

Each webhook can optionally set two fields in the console (the create form, or
**Edit**) so that different sources display well without any source-specific code:

| Setting | Effect |
|---|---|
| **Timestamp field** | Dotted path to the event's own time (ISO 8601 with any fractional precision, or epoch s/ms/µs), e.g. `event.created`. If it is unset or can't be parsed, the SIEM tries `@timestamp`, `timestamp`, `event_time`, `eventTime`, `time` and `ts`, then falls back to the receive time. |
| **Log summary template** | One-line text for the Logs tab's Event column, e.g. `{user} {action} from {src_ip}`. `{dotted.path}` is replaced with the event's value. If unset, `message` / `msg` / `summary` / `event` / `log` is shown, else the compact JSON. |

The payload is always stored unchanged. These settings only affect the event time and the display.

## Searching logs

The Logs tab takes a time range (quick ranges or custom from/to, entered in local
time and converted to UTC), an optional webhook, and keywords:

```
admin  "failed login"  -10.0.0.5
```

All terms must match. Quoted text is an exact phrase and `-term` excludes a
term. Matching is a case-insensitive substring over the source IP and the event
JSON as it was received, in compact form (`"action":"login_failed"`, no spaces).
Field predicates (`action=login_failed`, `bytes>1000`, `message CONTAINS "x"`)
are listed in `API.md`. `=` ignores case and matches a number stored as a number
or as text; `>`/`<` with a number compare numeric fields only. Click a row for the full event. **Live** refreshes the first page every 5
seconds.

The **Severity** column (`severity` in the API) is the highest criticality of
the alerts that real-time detection rules raised on that event. It is never
read from the event itself, so a `severity` field sent by a source is just
another field. Events no rule alerted on have no severity; pipeline rules alert
on a set of events and do not mark individual ones.

Table columns can be resized by dragging the right edge of a header (or focus
the edge and use the arrow keys); double-click the edge to reset that table.
Widths are remembered in the browser.

## Alert rules

| Rule has | Runs | Fires when |
|---|---|---|
| regex only | on every ingested event (real time) | the regex matches the event |
| pipeline only | every `interval_seconds` | the pipeline returns ≥ `threshold` documents |
| pipeline + regex | every `interval_seconds` | ≥ `threshold` returned documents match the regex |

- **Regex:** Python `regex` syntax. Add `(?i)` for case-insensitive matching.
  Each evaluation has a 250 ms timeout, which guards against ReDoS. By default
  the regex runs against the whole event JSON. Set **Apply regex to field** to a
  dotted path (`user.name`, `tags.0`) to match one field instead.
  For pipeline results the path starts at the returned document.
- **Pipeline:** a MongoDB aggregation pipeline, written as a JSON array of
  stages, run on the `logs` collection. A log document has `_id`, `webhook_id`,
  `ts` (event time), `received_at`, `source_ip` and `payload` (the event). It
  runs as the MongoDB account `siem_ro`, which can only read `logs` and `alerts`
  (`$lookup` works on those two) and cannot write. `$out`, `$merge` and
  server-side JavaScript (`$where`, `$function`, `$accumulator`) are refused. It
  has a 10 s execution limit and returns at most 10 000 documents. The SIEM
  puts a `$match` in front of it, so it only sees logs **received** in the run's
  time range, from the rule's collector if it has one. It needs no time filter
  of its own. The strings `":since"` and `":until"` are replaced with that range
  (as dates), and `":webhook_id"` with the rule's scope. Don't filter `ts` on
  `":since"`: an event that arrives late has an older `ts` and would be skipped.

  ```json
  [{"$match": {"payload.action": "login_failed"}},
   {"$group": {"_id": "$payload.src_ip", "n": {"$sum": 1}}},
   {"$match": {"n": {"$gte": 10}}}]
  ```
- **Mode** (pipeline rules):
  - **Stream** (default): each run reads only the logs received since the
    previous run, so every log is read by exactly one run.
  - **Window**: each run reads the last `window_seconds` (at least
    `interval_seconds`), for limits such as "10 failures per IP in 5 minutes".
    Each returned row is a group, keyed by its `_id`. A group alerts once, then
    stays quiet for `window_seconds`, so an ongoing attack alerts once per window
    instead of once per run. New groups still alert right away.
- **Time ranges are gap-free.** Runs cover back-to-back ranges aligned to
  `interval_seconds` (a 300 s rule checks 10:00–10:05, 10:05–10:10, …). A range
  is checked `SIEM_RULE_LAG_SECONDS` (default 10) after it ends, so logs still
  being stored are included, and the end of the last checked range is saved as
  the rule's `watermark`. A run that fails keeps the watermark and is retried
  after a minute. After downtime, missed ranges are checked in order.
  Re-enabling or restoring a rule starts it from now. Each range alerts at most
  once, even if it is re-run after a crash. Hover over **Last run** to see how
  far a rule has checked. If storing a batch takes over half the lag, the
  server logs a warning: raise `SIEM_RULE_LAG_SECONDS`.
- **Examples:** the rule editor shows example regexes built from the newest
  event of the rule's scope (its real field names and values); click one to
  fill in the regex.
- **Category, disable, archive:** a rule has an optional free-text category
  (the Rules tab filters by it), an Enabled switch, and can be archived.
  Disabled and archived rules never run; archived rules are listed under
  **Show: Archived rules** and can be restored.
- **Test** in the rule editor dry-runs the rule without alerting or sending mail.
  For a pipeline it reads the last `interval_seconds` up to now (`window_seconds`
  in window mode), including logs still inside the lag; for regex it uses the 1000
  most recent logs.
- **Cooldown:** every match creates an alert, but a rule sends at most one
  e-mail per `email_cooldown_seconds`. Alerts inside the cooldown are marked
  `suppressed`.

## E-mail

Each alert e-mail contains the rule, criticality, MITRE tactics and techniques,
the description, the summary, the recommended action and the matched data. The
e-mail status of each alert (`sent`, `failed`, `suppressed` or `disabled`),
along with the swaks output, is shown on the Alerts tab. **Send test e-mail**
checks the whole path.

| Variable | Default | |
|---|---|---|
| `ALERT_EMAIL_TO` | `loganpkinfosec@gmail.com` | |
| `ALERT_EMAIL_FROM` | `siem@loganklein.tech` | |
| `SMTP_SERVER` | *(empty)* | empty = connect straight to the recipient's MX on port 25 |
| `SMTP_PORT` | swaks default (465 with `tls`) | e.g. `587` with `starttls` |
| `SMTP_TLS` | `tls` | `tls` (implicit TLS, default), `starttls` (required STARTTLS), `optional`, `none` |
| `SMTP_USER` / `SMTP_PASSWORD` | | SMTP AUTH (the password reaches swaks by env var, not argv) |
| `SMTP_HELO` | container hostname | |

### Injection hardening

swaks is the only external command the SIEM runs, and nothing passed to it is
trusted, including `.env`:

- swaks runs from `/usr/bin/swaks` with an argument list and `shell=False`.
  Every option is one `--option=value` token.
- **Configuration is validated, not stripped.** Addresses, server, HELO, user,
  port, timeout and TLS mode must match strict allowlists. Values that start
  with `-` are rejected, because swaks re-parses even `--helo=--pipe=cmd` as its
  `--pipe` transport. If a value fails, the send is refused and the alert shows
  `refused: <VARIABLE> is not allowed`.
- **Content is stripped.** The subject and every body line keep only letters,
  digits, space and `. , : = _ / @ + -`. Shell metacharacters, quotes,
  backslashes, CR/LF and other control characters, and swaks `%TOKEN%` syntax
  are removed. Matched data is sent as `dotted.path = value` lines, so it stays
  readable after stripping. The full JSON is always in the console.
- swaks gets a minimal environment. The inherited environment is not passed on,
  so a stray `SWAKS_OPT_*` has no effect. `--config` turns off `~/.swaksrc`.
  The SMTP password travels only in `SWAKS_OPT_auth_password`, never in argv,
  and is rejected if it contains control characters.
- Tests: `sudo docker compose run --rm -v ./server/tests:/app/tests --entrypoint python3 siem -m unittest -v tests.test_mailer tests.test_search`

TLS is on by default. Direct-to-MX delivery (no `SMTP_SERVER`) needs
`SMTP_TLS=starttls`, because MX servers on port 25 only offer STARTTLS. It also
needs outbound port 25, which most ISPs and clouds block.
Gmail also needs the sending IP to pass SPF for `loganklein.tech` (currently
`v=spf1 ip4:50.172.137.158 ~all`). In most setups, point `SMTP_SERVER` at a relay
or submission server that is authorised to send for `loganklein.tech`.

## Code conventions

- **No leading underscores in names.** Functions, classes, constants and module
  variables are named plainly (`parse_ts`, not `_parse_ts`), including helpers
  used only inside one module.
- **No custom exception classes for validation errors.** Raise `ValueError` with
  a clear message, and catch `ValueError` at the API boundary to return a 400.
- **Keep strings single-line.** Don't embed `\n` or `\r` in strings. Anything
  stored, logged or shown in the console (swaks output, errors, summaries) is
  flattened to one line. The only exception is the alert e-mail body. It is
  built as a list of lines, and `mailer.body_bytes()` joins them in one place.
- **No hard-coded logger names.** Get a logger with `config.logger(__name__)`.
  The prefix comes from `SIEM_LOG_NAME`, and the level from `SIEM_LOG_LEVEL`.
- **Shell scripts use `set -eu` without `pipefail`,** because `pipefail` makes
  runtime issues harder to identify.
- **Configuration comes from environment variables,** read in `server/app/config.py`.
- **Never trust input to external commands, including configuration.** Validate
  each value against an allowlist, pass options as single `--option=value`
  tokens with `shell=False`, give the child a minimal environment, and strip
  free text down to a safe character set (see `mailer.py`).

## Limits and next steps

- No authentication on the console or the management API (IAM is out of scope for now).
- Keyword and field search scan documents with a regex. The time range and
  webhook filters use indexes, so keep ranges tight on large collections. There
  is no retention yet.
- MongoDB runs as a single node, so there are no multi-document transactions. A
  rejected ingest batch is removed again, but a crash mid-request can leave a
  collector's event counter behind the stored logs.
- Dates are stored with millisecond precision.
- The app runs as a single uvicorn worker, because the pipeline rule scheduler
  runs in-process.
