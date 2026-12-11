"""Alert rules.

A rule has a regex, a MongoDB aggregation pipeline, or both:

  regex only        real time: checked against every event as it is ingested.
  pipeline only     scheduled every `interval_seconds`; fires when the pipeline
                    returns at least `threshold` documents.
  pipeline + regex  scheduled; the regex filters the documents the pipeline
                    returned, and the rule fires when at least `threshold` match.

A pipeline is a JSON array of stages run on the `logs` collection as the
find-only MongoDB account, with a server-side time limit.

Scheduled rules select logs by `received_at`, which this server stamps at
ingest, and never by the event's own `ts`, so a log that arrives late is still
checked. Each run checks one window [start, end) aligned to `interval_seconds`,
and stores `end` as the rule's `watermark` only after the run succeeds:

  - each window starts where the last one ended, so no log is skipped or
    checked twice, however late the scheduler wakes up;
  - a window is checked RULE_LAG_SECONDS after it ends, so inserts that were
    still in flight at its end are included;
  - a failed run keeps the watermark, and the same window is retried;
  - after downtime, missed windows are checked in order.

`mode` decides what a run reads:
  stream   the logs received in its window, so each log is seen by one run.
  window   the `window_seconds` up to the window's end, for limits such as
           "10 failures per IP in 5 minutes". Each returned row is a group,
           keyed by its `_id`. A group alerts once, then stays quiet for
           `window_seconds`.

The engine puts a $match on `received_at` (and the rule's webhook) in front of
every pipeline. These strings are also replaced wherever they appear as a value:
  ":since"       start of what the run reads, a date
  ":until"       end of what the run reads, a date
  ":webhook_id"  the rule's webhook scope, or null

A scheduled alert has a `dedup_key` (rule + window end) with a unique index,
so a window retried after a crash cannot alert twice.
"""

import hashlib
import json
import re
import threading
import time
from datetime import datetime, timedelta

import regex
from pymongo.errors import DuplicateKeyError

from . import config, db, mailer, mitre

log = config.logger(__name__)

CRITICALITIES = ("informational", "low", "medium", "high", "critical")
MODES = ("stream", "window")
LAG = timedelta(seconds=config.RULE_LAG_SECONDS)
CATCHUP_SECONDS = 30            # longest a scheduler tick keeps working through missed windows
RETRY_AFTER = timedelta(seconds=60)
EPOCH = datetime(1970, 1, 1)
MS = timedelta(milliseconds=1)
REGEX_TIMEOUT = 0.25            # seconds per regex evaluation (ReDoS guard)
SAMPLE_ROWS = 25
SAMPLE_BYTES = 64 * 1024
# Stages/operators that write, or run server-side JavaScript. The find-only
# account and --noscripting refuse them too; this gives a clear error up front.
FORBIDDEN = {"$out", "$merge", "$function", "$accumulator", "$where"}
FIELD_PATH = re.compile(r"^[\w@$-]+(\.[\w@$-]+)*$")
ACTIVE = {"enabled": True, "archived": {"$ne": True}}       # rules that run; older documents have no `archived`


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def int_field(data, key, default, lo, hi):
    value = data.get(key, default)
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{key} must be an integer") from None
    if not lo <= value <= hi:
        raise ValueError(f"{key} must be between {lo} and {hi}")
    return value


def text_field(data, key, limit=None):
    value = data.get(key) or ""
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    value = value.strip()
    if limit and len(value) > limit:
        raise ValueError(f"{key} is longer than {limit} characters")
    return value


def compile_regex(pattern):
    try:
        return regex.compile(pattern)
    except regex.error as exc:
        raise ValueError(f"regex does not compile: {exc}") from None


def operators(node):
    """Every `$name` key used anywhere in a pipeline."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key.startswith("$"):
                yield key
            yield from operators(value)
    elif isinstance(node, list):
        for item in node:
            yield from operators(item)


def parse_pipeline(source):
    try:
        pipeline = json.loads(source)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"pipeline is not valid JSON: {exc}") from None
    if not isinstance(pipeline, list) or not pipeline:
        raise ValueError("pipeline must be a non-empty JSON array of stages")
    for stage in pipeline:
        if not isinstance(stage, dict) or len(stage) != 1 or not next(iter(stage)).startswith("$"):
            raise ValueError('each pipeline stage must be an object with one $stage key, e.g. {"$match": {...}}')
    bad = sorted(FORBIDDEN.intersection(operators(pipeline)))
    if bad:
        raise ValueError(f"not allowed in a rule pipeline: {', '.join(bad)}")
    return pipeline


def validate(data):
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    rule = {
        "name": text_field(data, "name", 128),
        "description": text_field(data, "description"),
        "recommended_action": text_field(data, "recommended_action"),
        "criticality": text_field(data, "criticality").lower(),
        "regex": text_field(data, "regex") or None,
        "regex_field": text_field(data, "regex_field", 255) or None,
        "pipeline": text_field(data, "pipeline") or None,
        "category": text_field(data, "category", 64),
        "archived": bool(data.get("archived", False)),      # archived rules never run
    }
    if not rule["name"]:
        raise ValueError("name is required")
    if rule["criticality"] not in CRITICALITIES:
        raise ValueError(f"criticality must be one of {', '.join(CRITICALITIES)}")

    tactics = data.get("mitre_tactics") or []
    techniques = data.get("mitre_techniques") or []
    if isinstance(techniques, str):
        techniques = [t for t in re.split(r"[\s,]+", techniques) if t]
    if not isinstance(tactics, list) or not isinstance(techniques, list):
        raise ValueError("mitre_tactics and mitre_techniques must be lists")
    tactics = [str(t).upper() for t in tactics]
    techniques = [str(t).upper() for t in techniques]
    bad = [t for t in tactics if t not in mitre.TACTIC_IDS]
    if bad:
        raise ValueError(f"unknown MITRE tactic(s): {', '.join(bad)}")
    bad = [t for t in techniques if not mitre.TECHNIQUE_RE.match(t)]
    if bad:
        raise ValueError(f"MITRE techniques must look like T1071 or T1071.004: {', '.join(bad)}")
    rule["mitre_tactics"] = sorted(set(tactics), key=[t for t, _ in mitre.TACTICS].index)
    rule["mitre_techniques"] = sorted(set(techniques))

    if not rule["regex"] and not rule["pipeline"]:
        raise ValueError("a rule needs a regex, a pipeline, or both")
    if rule["regex"]:
        compile_regex(rule["regex"])
    if rule["regex_field"] and not FIELD_PATH.match(rule["regex_field"]):
        raise ValueError("regex_field must be a dotted path such as user.name or tags.0")
    if rule["pipeline"]:
        parse_pipeline(rule["pipeline"])

    webhook_id = data.get("webhook_id")
    rule["webhook_id"] = int(webhook_id) if webhook_id not in (None, "", 0, "0") else None
    rule["interval_seconds"] = int_field(data, "interval_seconds", 300, 10, 7 * 86400)
    rule["mode"] = text_field(data, "mode").lower() or "stream"
    if rule["mode"] not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    rule["window_seconds"] = int_field(data, "window_seconds", 300, 10, 7 * 86400)
    if rule["mode"] == "window" and rule["window_seconds"] < rule["interval_seconds"]:
        raise ValueError("window_seconds must be at least interval_seconds, "
                         "or logs received between runs are never read")
    rule["threshold"] = int_field(data, "threshold", 1, 1, 10_000_000)
    rule["email_cooldown_seconds"] = int_field(data, "email_cooldown_seconds", 300, 0, 7 * 86400)
    rule["email_enabled"] = bool(data.get("email_enabled", True))
    rule["enabled"] = bool(data.get("enabled", True))
    return rule


# ---------------------------------------------------------------------------
# Matching helpers
# ---------------------------------------------------------------------------

def extract(obj, path):
    """Follow a dotted path through dicts/lists; JSON strings are decoded on the way."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, str) and cur[:1] in ("{", "["):
            try:
                cur = json.loads(cur)
            except ValueError:
                return None
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
        if cur is None:
            return None
    return cur


def as_text(value):
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, default=str)


def regex_search(pattern, subject):
    """Return the match, or None. A timeout counts as no match."""
    try:
        return pattern.search(subject, timeout=REGEX_TIMEOUT)
    except TimeoutError:
        log.warning("regex %r timed out", pattern.pattern[:100])
        return None


def row_text(row, field):
    if field:
        return as_text(extract(row, field))
    return "\t".join(as_text(v) or "" for v in row.values())


def worst(criticalities):
    """The highest of some criticalities, or None."""
    return max(criticalities, key=CRITICALITIES.index, default=None)


def bounded(sample):
    """The sample itself, or a truncated preview when it is too large to keep."""
    s = json.dumps(sample, ensure_ascii=False, default=str)
    return sample if len(s) <= SAMPLE_BYTES else {"truncated": True, "preview": s[:SAMPLE_BYTES]}


# ---------------------------------------------------------------------------
# Alert creation
# ---------------------------------------------------------------------------

def create_alert(rule, trigger_type, summary, sample, match_count=1, log_id=None, webhook_id=None,
                 dedup_key=None):
    """Store an alert and queue its e-mail. With a `dedup_key` that an alert already
    has (a window retried after a crash), nothing happens and None is returned."""
    if dedup_key and db.rw.alerts.find_one({"dedup_key": dedup_key}, {"_id": 1}):
        return None
    now = db.utcnow()
    if not rule["email_enabled"]:
        status = "disabled"
    else:
        # Claim the e-mail slot atomically so concurrent matches send one mail.
        cutoff = now - timedelta(seconds=rule["email_cooldown_seconds"])
        claimed = db.rw.alert_rules.update_one(
            {"_id": rule["id"], "$or": [{"last_emailed_at": None}, {"last_emailed_at": {"$lte": cutoff}}]},
            {"$set": {"last_emailed_at": now}},
        ).modified_count
        status = "pending" if claimed else "suppressed"
    alert = {
        "rule_id": rule["id"],
        "rule_name": rule["name"],          # snapshot, survives rule edits/deletes
        "criticality": rule["criticality"],
        "mitre_tactics": rule["mitre_tactics"],
        "mitre_techniques": rule["mitre_techniques"],
        "triggered_at": now,
        "trigger_type": trigger_type,
        "webhook_id": webhook_id,
        "log_id": log_id,
        "match_count": match_count,
        "summary": summary,
        "sample": bounded(sample),
        "email_status": status,
        "email_detail": None,
        "acknowledged": False,
        "acknowledged_at": None,
    }
    if dedup_key:
        alert["dedup_key"] = dedup_key
    alert["id"] = db.next_id("alerts")
    try:
        db.rw.alerts.insert_one({"_id": alert["id"], **{k: v for k, v in alert.items() if k != "id"}})
    except DuplicateKeyError:
        if not dedup_key:
            raise
        return None                     # another run stored this window's alert first
    log.info("ALERT %s [%s] %s: %s (email %s)", alert["id"], rule["criticality"],
             rule["name"], summary, status)
    if status == "pending":
        mailer.submit_alert(alert, rule)
    return alert


# ---------------------------------------------------------------------------
# Real-time regex rules
# ---------------------------------------------------------------------------

class RuleCache:
    lock = threading.Lock()
    loaded_at = None
    rules = []


def invalidate():
    with RuleCache.lock:
        RuleCache.loaded_at = None


def load_rules(flt=None):
    """Rule documents with `_id` as `id`. Dates stay datetimes; the API layer converts them."""
    return [{"id": r.pop("_id"), "category": "", "archived": False, **r} for r in db.rw.alert_rules.find(flt or {}).sort("_id", 1)]


def realtime_rules():
    now = db.utcnow()
    with RuleCache.lock:
        if RuleCache.loaded_at is None or now - RuleCache.loaded_at > timedelta(seconds=30):
            compiled = []
            for rule in load_rules({**ACTIVE, "regex": {"$ne": None}, "pipeline": None}):
                try:
                    compiled.append((rule, compile_regex(rule["regex"])))
                except ValueError as exc:
                    log.warning("rule %s skipped: %s", rule["id"], exc)
            RuleCache.rules, RuleCache.loaded_at = compiled, now
        return RuleCache.rules


def evaluate_realtime(webhook_id, stored):
    """`stored` is a list of (log_id, event, payload_json_text)."""
    for rule, pattern in realtime_rules():
        if rule["webhook_id"] and rule["webhook_id"] != webhook_id:
            continue
        for log_id, event, payload in stored:
            subject = as_text(extract(event, rule["regex_field"])) if rule["regex_field"] else payload
            if subject is None:
                continue
            m = regex_search(pattern, subject)
            if m:
                where = f" in {rule['regex_field']}" if rule["regex_field"] else ""
                create_alert(rule, "regex", f"regex matched {m.group(0)[:200]!r}{where} (log {log_id})",
                             event, log_id=log_id, webhook_id=webhook_id)


def test_regex(rule, limit=1000):
    """Dry-run a regex rule against the most recent logs. Never alerts."""
    pattern = compile_regex(rule["regex"])
    flt = {"webhook_id": rule["webhook_id"]} if rule.get("webhook_id") else {}
    recent = list(db.rw.logs.find(flt).sort("_id", -1).limit(limit))
    matches = []
    for row in recent:
        if rule.get("regex_field"):
            subject = as_text(extract(row["payload"], rule["regex_field"]))
        else:
            subject = row["text"].partition(" ")[2]      # the event JSON exactly as real time saw it
        m = subject is not None and regex_search(pattern, subject)
        if m:
            matches.append({"log_id": row["_id"], "ts": db.iso(row["ts"]), "match": m.group(0)[:200],
                            "payload": db.plain(row["payload"])})
    return {
        "mode": "regex (real time)",
        "scanned_logs": len(recent),
        "match_count": len(matches),
        "would_fire": bool(matches),
        "matches": matches[:SAMPLE_ROWS],
    }


# ---------------------------------------------------------------------------
# Scheduled pipeline rules
# ---------------------------------------------------------------------------

def fill(node, values):
    """Replace placeholder strings (":since", ...) anywhere in a pipeline."""
    if isinstance(node, dict):
        return {k: fill(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [fill(v, values) for v in node]
    return values.get(node, node) if isinstance(node, str) else node


def floor_time(t, step):
    """`t` rounded down to a whole multiple of `step` since the epoch."""
    size = step // MS
    return EPOCH + (t - EPOCH) // MS // size * size * MS


def next_window(rule, now):
    """(start, end) of the rule's oldest unchecked window, or None until one has closed."""
    step = timedelta(seconds=rule["interval_seconds"])
    closed = floor_time(now - LAG, step)                 # newest end whose inserts have all landed
    start = rule.get("watermark") or closed - step       # a new rule starts at the last closed window
    end = min(closed, floor_time(start, step) + step)
    return (start, end) if end > start else None


def reads(rule, start, end):
    """The received_at range [since, until) a run over [start, end) reads."""
    if rule.get("mode") == "window":
        return end - timedelta(seconds=rule["window_seconds"]), end
    return start, end


def execute(rule, since, until):
    """Run the rule's pipeline (+ optional regex filter) on the logs received in [since, until).

    Returns (executed pipeline, rows fetched, rows matched)."""
    scope = {"received_at": {"$gte": since, "$lt": until}}
    if rule.get("webhook_id"):
        scope["webhook_id"] = rule["webhook_id"]
    pipeline = [{"$match": scope}, *fill(parse_pipeline(rule["pipeline"]),
                {":since": since, ":until": until, ":webhook_id": rule.get("webhook_id")})]
    pipeline.append({"$limit": config.RULE_MAX_ROWS})
    fetched = [db.plain(d) for d in db.ro.logs.aggregate(pipeline, maxTimeMS=config.RULE_TIMEOUT_MS)]

    if rule.get("regex"):
        pattern = compile_regex(rule["regex"])
        matched = [r for r in fetched
                   if (t := row_text(r, rule.get("regex_field"))) is not None
                   and regex_search(pattern, t)]
    else:
        matched = fetched
    return pipeline, fetched, matched


def run_query(rule, since, until):
    """Dry-run report of what the rule reads and whether it would fire."""
    pipeline, fetched, matched = execute(rule, since, until)
    return {
        "mode": f"{'pipeline + regex' if rule.get('regex') else 'pipeline'}, {rule.get('mode') or 'stream'}",
        "window": {"since": db.iso(since), "until": db.iso(until)},
        "executed_pipeline": db.plain(pipeline),
        "columns": list(fetched[0]) if fetched else [],
        "rows_returned": len(fetched),
        "match_count": len(matched),
        "threshold": rule["threshold"],
        "would_fire": len(matched) >= rule["threshold"],
        "rows": matched[:SAMPLE_ROWS],
    }


def test_rule(rule):
    if rule.get("pipeline"):
        end = db.utcnow()               # a dry run also shows logs still inside the lag
        return run_query(rule, *reads(rule, end - timedelta(seconds=rule["interval_seconds"]), end))
    return test_regex(rule)


def claim_group(rule, row, end):
    """True if a window rule's group may alert in the run ending at `end`: it has not
    alerted in the last `window_seconds`, or this same run claimed it before a crash."""
    group = row["_id"] if "_id" in row else row
    digest = hashlib.sha256(json.dumps(group, sort_keys=True, default=str).encode()).hexdigest()[:32]
    key = f"{rule['id']}|{digest}"
    try:
        db.rw.alert_claims.update_one(
            {"_id": key, "until": {"$lte": end}},
            {"$set": {"run_end": end, "until": end + timedelta(seconds=rule["window_seconds"])}},
            upsert=True)
        return True
    except DuplicateKeyError:           # held by an earlier run, until window_seconds after it
        held = db.rw.alert_claims.find_one({"_id": key}, {"run_end": 1})
        return bool(held) and held.get("run_end") == end


def alert_on(rule, end, since, until, fetched, matched):
    window = {"since": db.iso(since), "until": db.iso(until)}
    if rule.get("mode") == "window":
        matched = [row for row in matched if claim_group(rule, row, end)]
        if not matched:
            return                      # every group already alerted within window_seconds
        summary = (f"window rule: {len(matched)} new group(s) in the {rule['window_seconds']}s "
                   f"received before {window['until']}")
    else:
        summary = (f"{'pipeline + regex' if rule.get('regex') else 'pipeline'} rule: "
                   f"{len(matched)} matching row(s) (threshold {rule['threshold']}) "
                   f"received between {window['since']} and {window['until']}")
    create_alert(rule, "pipeline", summary,
                 {"window": window, "columns": list(fetched[0]) if fetched else [],
                  "rows": matched[:SAMPLE_ROWS]},
                 match_count=len(matched), webhook_id=rule.get("webhook_id"),
                 dedup_key=f"{rule['id']}|{db.iso(end)}")


def run_rule(rule, now):
    """Check the rule's oldest unchecked window. True if another closed window is waiting."""
    window = next_window(rule, now)
    if window is None:
        return False
    if rule.get("last_error") and rule.get("last_run_at") and now < rule["last_run_at"] + RETRY_AFTER:
        return False                    # failed recently: retry the same window a little later
    start, end = window
    since, until = reads(rule, start, end)
    try:
        _, fetched, matched = execute(rule, since, until)
        if len(matched) >= rule["threshold"]:
            alert_on(rule, end, since, until, fetched, matched)
    except Exception as exc:  # noqa: BLE001 - a bad pipeline must not kill the scheduler
        error = f"{type(exc).__name__}: {exc}"
        log.warning("rule %s (%s) failed on %s..%s, will retry: %s",
                    rule["id"], rule["name"], db.iso(start), db.iso(end), error)
        db.rw.alert_rules.update_one({"_id": rule["id"]}, {"$set": {"last_run_at": now, "last_error": error}})
        rule.update(last_run_at=now, last_error=error)
        return False
    # Only now does the window count as checked: a crash before this line re-runs it.
    db.rw.alert_rules.update_one({"_id": rule["id"]},
                                 {"$set": {"watermark": end, "last_run_at": now, "last_error": None}})
    rule.update(watermark=end, last_run_at=now, last_error=None)
    return next_window(rule, now) is not None


def run_due_rules():
    """Check every closed window, one per rule per pass, so a rule catching up after
    downtime does not hold the others back. Whatever is left waits for the next tick."""
    deadline = time.monotonic() + CATCHUP_SECONDS
    due = load_rules({**ACTIVE, "pipeline": {"$ne": None}})
    while due and time.monotonic() < deadline:
        now = db.utcnow()
        due = [rule for rule in due if run_rule(rule, now)]


def scheduler(stop):
    log.info("pipeline rule scheduler started (tick %ss, lag %ss)",
             config.SCHEDULER_TICK_SECONDS, config.RULE_LAG_SECONDS)
    while not stop.wait(config.SCHEDULER_TICK_SECONDS):
        try:
            run_due_rules()
        except Exception:  # noqa: BLE001
            log.exception("scheduler tick failed")
