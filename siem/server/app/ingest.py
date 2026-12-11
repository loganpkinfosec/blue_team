"""Webhook authentication and event storage."""

import datetime as dt
import hashlib
import hmac
import json
import re
import secrets

from bson.errors import BSONError
from pymongo.errors import BulkWriteError, OperationFailure

from . import config, db, rules

log = config.logger(__name__)

# Payload keys checked, in order, for the event's own timestamp when the webhook
# has no timestamp_field configured.
TS_KEYS = ("@timestamp", "timestamp", "event_time", "eventTime", "time", "ts")
FRACTION = re.compile(r"(\.\d{6})\d+")
NUMERIC = re.compile(r"^\d+(\.\d+)?$")


def new_token():
    return secrets.token_urlsafe(32)


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate(slug, authorization):
    """Return the webhook document for a valid `Bearer <token>`, else None.

    Unknown slug and wrong token are indistinguishable to the caller.
    """
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    row = db.rw.webhooks.find_one({"slug": slug})
    expected = row["token_hash"] if row else hash_token(secrets.token_hex(16))
    if not hmac.compare_digest(hash_token(token), expected) or row is None:
        return None
    return row


def reject_constant(name):
    raise ValueError(f"invalid JSON constant {name}")


def parse_int(digits):
    """Integers beyond 64 bits become floats, the widest number MongoDB stores."""
    value = int(digits)
    return value if -2**63 <= value < 2**63 else float(value)


def parse_body(body):
    """Body must be one JSON object or a non-empty array of objects."""
    try:
        data = json.loads(body, parse_constant=reject_constant, parse_int=parse_int)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from None
    events = data if isinstance(data, list) else [data]
    if not events:
        raise ValueError("empty array")
    for i, ev in enumerate(events):
        if not isinstance(ev, dict):
            raise ValueError(f"event {i} is {type(ev).__name__}, expected a JSON object")
    return events


def parse_ts(value):
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)):
            x = float(value)
            if x > 1e14:        # microseconds
                x /= 1e6
            elif x > 1e11:      # milliseconds
                x /= 1e3
            parsed = dt.datetime.fromtimestamp(x, dt.timezone.utc)
        elif isinstance(value, str):
            s = value.strip()
            if NUMERIC.match(s):
                return parse_ts(float(s))
            s = FRACTION.sub(r"\1", s)                 # nanoseconds -> microseconds
            if s[-1:] in ("Z", "z"):
                s = s[:-1] + "+00:00"
            parsed = dt.datetime.fromisoformat(s)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
        else:
            return None
    except (ValueError, OverflowError, OSError, IndexError):
        return None
    parsed = parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return parsed if 1970 <= parsed.year <= 9999 else None


def event_time(event, fallback, field=None):
    if field:
        parsed = parse_ts(rules.extract(event, field))
        if parsed:
            return parsed
    for key in TS_KEYS:
        if key in event:
            parsed = parse_ts(event[key])
            if parsed:
                return parsed
    return fallback


def store(webhook, events, source_ip):
    """Insert events in one round trip, then run real-time regex rules on them.

    Raises ValueError if MongoDB cannot hold an event; nothing is kept in that case.
    """
    last = db.next_id("logs", len(events))
    ids = range(last - len(events) + 1, last + 1)
    payloads = [json.dumps(ev, separators=(",", ":"), ensure_ascii=False) for ev in events]
    # Stamped just before the insert: scheduled rules wait RULE_LAG_SECONDS past a
    # window's end before reading it, so stamp-to-commit has to stay under that.
    now = db.utcnow()
    try:
        db.rw.logs.insert_many([{
            "_id": log_id,
            "webhook_id": webhook["_id"],
            "ts": event_time(ev, now, webhook.get("timestamp_field")),
            "received_at": now,
            "source_ip": source_ip,
            "payload": ev,
            "text": f"{source_ip} {payload}",       # what keyword search and regex tests scan
        } for log_id, ev, payload in zip(ids, events, payloads)])
    except (BSONError, OperationFailure, OverflowError, RecursionError, UnicodeError) as exc:
        too_deep = getattr(exc, "code", None) == 15
        if isinstance(exc, OperationFailure) and not isinstance(exc, BulkWriteError) and not too_deep:
            raise                   # e.g. not authorised: the server's problem, not the event's
        db.rw.logs.delete_many({"_id": {"$in": list(ids)}})     # no transactions: undo a partial batch
        raise ValueError(f"event could not be stored: {str(exc)[:300]}") from None
    took = (db.utcnow() - now).total_seconds()
    if took > config.RULE_LAG_SECONDS / 2:
        log.warning("storing logs %s-%s took %.1fs; scheduled rules miss logs whose insert takes "
                    "longer than SIEM_RULE_LAG_SECONDS (%ss)", ids[0], ids[-1], took, config.RULE_LAG_SECONDS)
    db.rw.webhooks.update_one({"_id": webhook["_id"]},
                              {"$inc": {"event_count": len(events)}, "$set": {"last_event_at": now}})
    try:
        rules.evaluate_realtime(webhook["_id"], list(zip(ids, events, payloads)))
    except Exception:  # noqa: BLE001 - the events are stored; a rule failure must not make the sender retry
        log.exception("real-time rules failed for logs %s-%s", ids[0], ids[-1])
    return list(ids)
