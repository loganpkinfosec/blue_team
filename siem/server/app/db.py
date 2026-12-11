"""MongoDB handles and small document helpers.

`rw` is the application account. `ro` is the find-only account that pipeline
alert rules execute under; it can read `logs` and `alerts` and nothing else.

Documents use integer `_id`s from the `counters` collection, so the API keeps
plain numeric ids. Dates are naive UTC, with MongoDB's millisecond precision.
"""

import datetime as dt
import time

from pymongo import MongoClient, ReturnDocument

from . import config

log = config.logger(__name__)


def connect(user, password):
    client = MongoClient(
        host=config.MONGO_HOST,
        port=config.MONGO_PORT,
        username=user,
        password=password,
        authSource=config.MONGO_DATABASE,
        serverSelectionTimeoutMS=5000,
    )
    return client[config.MONGO_DATABASE]


rw = connect(config.MONGO_USER, config.MONGO_PASSWORD)
ro = connect(config.MONGO_RO_USER, config.MONGO_RO_PASSWORD)


def wait_for_db(timeout=180):
    deadline = time.monotonic() + timeout
    while True:
        try:
            rw.command("ping")
            return
        except Exception as exc:  # noqa: BLE001 - any failure means "not ready yet"
            if time.monotonic() > deadline:
                raise
            log.info("waiting for MongoDB: %s", exc)
            time.sleep(3)


def ensure_indexes():
    """Idempotent; runs on every start. Each index serves a filter + sort the app issues."""
    rw.webhooks.create_index("slug", unique=True)
    rw.logs.create_index([("ts", 1), ("_id", 1)])                       # search, newest/oldest
    rw.logs.create_index([("webhook_id", 1), ("ts", 1), ("_id", 1)])    # search scoped to sources
    rw.logs.create_index("received_at")                                 # 24 h counter, scheduled rules
    rw.logs.create_index([("webhook_id", 1), ("received_at", 1)])       # scheduled rules scoped to a source
    rw.alerts.create_index([("triggered_at", -1), ("_id", -1)])
    # One alert per scheduled rule window, even if the window is run again after a crash.
    rw.alerts.create_index("dedup_key", unique=True, partialFilterExpression={"dedup_key": {"$exists": True}})
    # Window-rule groups that alerted recently; MongoDB drops them an hour after they lapse.
    rw.alert_claims.create_index("until", expireAfterSeconds=3600)
    rw.alerts.create_index([("acknowledged", 1), ("triggered_at", -1), ("_id", -1)])
    rw.alerts.create_index("rule_id")
    rw.alerts.create_index("log_id")                                    # severity of a log


def next_id(name, count=1):
    """Reserve `count` sequential integer ids for a collection. Returns the last one."""
    return rw.counters.find_one_and_update(
        {"_id": name}, {"$inc": {"seq": count}}, upsert=True, return_document=ReturnDocument.AFTER
    )["seq"]


def utcnow():
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    return now.replace(microsecond=now.microsecond // 1000 * 1000)     # what MongoDB can store


def iso(value):
    """Naive-UTC datetime -> ISO 8601 with Z."""
    if value is None:
        return None
    return value.isoformat(timespec="microseconds") + "Z"


def plain(value):
    """Make a MongoDB value JSON-serialisable."""
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, dt.datetime):
        return iso(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)               # ObjectId, Decimal128, Binary, ...


def doc(found):
    """MongoDB document -> API object: `_id` becomes `id`."""
    out = plain(found)
    out["id"] = out.pop("_id")
    return out
