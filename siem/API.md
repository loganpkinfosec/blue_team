# SIEM API — the short version

Base URL: `https://<host>:8443`
Everything under `/api/*` is read/write for the console. `/ingest/*` is where logs come in.
Write requests must be `Content-Type: application/json`.

---

## Send logs in

| Route | Does |
|---|---|
| `POST /ingest/{slug}` | Drop events into a collector. Needs `Authorization: Bearer <token>`. Body = one JSON event or an array. Returns how many were accepted. |

---

## Search logs (the Logs tab)

| Route | Does |
|---|---|
| `GET /api/logs` | The search. Filter by time, sources, and a query. Returns rows + total + how long it took. |
| `GET /api/logs/histogram` | Same filters → event counts per time bucket (the bar timeline). |
| `GET /api/analysis` | Group + count/sum/etc. The Analysis tab. Needs a `groupby(...)` in the query. |
| `GET /api/logs/{id}` | One event, full payload. |

**Common params** (all optional): `start`, `end` (ISO 8601), `q` (query), `webhook_id` (repeat for several), `sort=newest|oldest`, `limit`, `offset`.

**Query language** — put this in `q`:
```
action="login_failed"                         field equals
message CONTAINS "timeout"                     substring
bytes>1000      status!="200"                  compare / not-equal
a="x" AND (b="y" OR b="z")                      AND / OR / NOT / ( )
admin "failed login" -10.0.0.5                 plain text; "quote" a phrase, - excludes
where(action="login_failed")                   optional where(...) wrapper
groupby(user) calculate(sum:bytes)             only for /api/analysis
```

---

## Collectors (Data Collectors tab)

| Route | Does |
|---|---|
| `GET /api/webhooks` | List collectors + their ingest URLs. |
| `POST /api/webhooks` | Make one. **Token is shown once** in the response — save it. |
| `PATCH /api/webhooks/{id}` | Rename, enable/disable, edit parse settings. |
| `POST /api/webhooks/{id}/rotate` | New token (old one dies). |
| `DELETE /api/webhooks/{id}` | Delete. Fails (409) if it has logs — disable it instead. |

---

## Saved queries

| Route | Does |
|---|---|
| `GET /api/saved-queries` | List them. |
| `POST /api/saved-queries` | Save one (`name`, `query`, `time_range`, `sources`). |
| `DELETE /api/saved-queries/{id}` | Delete one. |

---

## Detection rules (Rules tab)

| Route | Does |
|---|---|
| `GET /api/rules` | List rules. |
| `POST /api/rules` | Create a rule (`regex` and/or `pipeline`, a MongoDB aggregation pipeline as JSON text). |
| `PUT /api/rules/{id}` | Update a rule (send the whole rule). `enabled: false` disables it, `archived: true` archives it, `category` is a free-text group. Disabled and archived rules never run. |
| `DELETE /api/rules/{id}` | Delete a rule. |
| `POST /api/rules/test` | Dry-run a rule. Never fires an alert or email. |

---

## Alerts (Alerts tab)

| Route | Does |
|---|---|
| `GET /api/alerts` | List alerts. Filter by `status=open\|acknowledged\|all`, `criticality`, `rule_id`. |
| `POST /api/alerts/{id}/ack` | Acknowledge (or un-ack with `{"acknowledged": false}`). |
| `POST /api/email/test` | Send a test email to confirm SMTP works. |

---

## Housekeeping

| Route | Does |
|---|---|
| `GET /` | The web console. |
| `GET /healthz` | Up? → `{"ok": true}`. |
| `GET /api/meta` | Dropdown data: MITRE tactics, criticalities, email config. |
| `GET /api/stats` | The top-bar numbers (logs 24h, open alerts, etc.). |
| `GET /api/tls/cert` | Download the server cert (`siem.crt`). |

---

**Errors:** `400` bad query/input · `401` bad token · `403` disabled collector ·
`404` not found · `409` conflict (e.g. delete a collector with logs) · `413` body too big · `415` not JSON.
