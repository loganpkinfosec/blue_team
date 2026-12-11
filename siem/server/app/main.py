"""SIEM HTTP API, ingest endpoints and GUI."""

import logging
import re
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, OperationFailure

from . import config, db, ingest, mailer, mitre, rules, search

logging.basicConfig(level=config.LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = config.logger(__name__)
STATIC = Path(__file__).parent / "static"
JSON_METHODS = {"POST", "PUT", "PATCH"}


@asynccontextmanager
async def lifespan(app_instance):
    await run_in_threadpool(db.wait_for_db)
    await run_in_threadpool(db.ensure_indexes)
    stop = threading.Event()
    worker = threading.Thread(target=rules.scheduler, args=(stop,), name="rule-scheduler", daemon=True)
    worker.start()
    yield
    stop.set()


app = FastAPI(title="SIEM", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def json_only_and_headers(request: Request, call_next):
    if request.method in JSON_METHODS:
        ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return JSONResponse({"detail": "Content-Type must be application/json"}, status_code=415)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def base_url(request):
    return config.PUBLIC_URL or str(request.base_url).rstrip("/")


def parse_dt(value, name):
    if not value:
        return None
    parsed = ingest.parse_ts(value)
    if parsed is None:
        raise HTTPException(400, f"{name} is not a valid ISO 8601 date/time")
    return parsed


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

@app.post("/ingest/{slug}", status_code=202)
async def ingest_events(slug: str, request: Request):
    webhook = await run_in_threadpool(ingest.authenticate, slug, request.headers.get("authorization"))
    if webhook is None:
        raise HTTPException(401, "invalid or missing bearer token", headers={"WWW-Authenticate": "Bearer"})
    if not webhook["enabled"]:
        raise HTTPException(403, "webhook is disabled")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > config.MAX_BODY_BYTES:
        raise HTTPException(413, f"body larger than {config.MAX_BODY_BYTES} bytes")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > config.MAX_BODY_BYTES:
            raise HTTPException(413, f"body larger than {config.MAX_BODY_BYTES} bytes")
    try:
        events = ingest.parse_body(bytes(body))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    source_ip = request.client.host if request.client else "unknown"
    try:
        ids = await run_in_threadpool(ingest.store, webhook, events, source_ip)
    except ValueError as exc:  # e.g. nested deeper than MongoDB allows
        log.warning("ingest to %s rejected: %s", slug, exc)
        raise HTTPException(400, "event could not be stored (check nesting depth / encoding)") from None
    return {"accepted": len(ids), "first_id": ids[0], "last_id": ids[-1]}


# ---------------------------------------------------------------------------
# Meta / stats / health
# ---------------------------------------------------------------------------

@app.get("/healthz")
def healthz():
    db.rw.command("ping")
    return {"ok": True}


@app.get("/api/meta")
def meta():
    return {
        "tactics": [{"id": t, "name": n} for t, n in mitre.TACTICS],
        "criticalities": rules.CRITICALITIES,
        "email_to": config.ALERT_EMAIL_TO,
        "email_from": config.ALERT_EMAIL_FROM,
        "smtp_server": config.SMTP_SERVER or "direct to recipient MX",
    }


@app.get("/api/stats")
def stats():
    total = next(db.rw.webhooks.aggregate([{"$group": {"_id": None, "n": {"$sum": "$event_count"}}}]), {"n": 0})
    return {
        "logs_24h": db.rw.logs.count_documents({"received_at": {"$gte": db.utcnow() - timedelta(days=1)}}),
        "logs_total": total["n"],
        "webhooks": db.rw.webhooks.count_documents({}),
        "rules_enabled": db.rw.alert_rules.count_documents(rules.ACTIVE),
        "alerts_open": db.rw.alerts.count_documents({"acknowledged": False}),
        "alerts_open_high": db.rw.alerts.count_documents(
            {"acknowledged": False, "criticality": {"$in": ["high", "critical"]}}),
    }


@app.get("/api/tls/cert", response_class=PlainTextResponse)
def tls_cert():
    try:
        pem = Path(config.TLS_CERT_FILE).read_text()
    except OSError:
        raise HTTPException(404, "certificate file not found") from None
    return PlainTextResponse(pem, media_type="application/x-pem-file",
                             headers={"Content-Disposition": 'attachment; filename="siem.crt"'})


# ---------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------

NO_SECRET = {"token_hash": 0}       # never leaves the database


def source_settings(data):
    """Optional per-webhook parsing settings present in `data`, validated."""
    out = {}
    if "timestamp_field" in data:
        field = str(data["timestamp_field"] or "").strip() or None
        if field and (len(field) > 255 or not rules.FIELD_PATH.match(field)):
            raise HTTPException(400, "timestamp_field must be a dotted path such as event.created")
        out["timestamp_field"] = field
    if "summary_template" in data:
        template = str(data["summary_template"] or "").strip() or None
        if template and len(template) > 512:
            raise HTTPException(400, "summary_template is longer than 512 characters")
        out["summary_template"] = template
    return out


def slugify(name):
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48]
    return slug or "webhook"


def webhook_out(found, request):
    out = db.doc(found)
    out["ingest_url"] = f"{base_url(request)}/ingest/{out['slug']}"
    return out


def fetch_webhook(webhook_id):
    found = db.rw.webhooks.find_one({"_id": webhook_id}, NO_SECRET)
    if not found:
        raise HTTPException(404, "webhook not found")
    return found


def change_webhook(webhook_id, sets):
    found = db.rw.webhooks.find_one_and_update(
        {"_id": webhook_id}, {"$set": sets}, projection=NO_SECRET, return_document=ReturnDocument.AFTER
    ) if sets else fetch_webhook(webhook_id)
    if not found:
        raise HTTPException(404, "webhook not found")
    return found


@app.get("/api/webhooks")
def list_webhooks(request: Request):
    found = sorted(db.rw.webhooks.find({}, NO_SECRET), key=lambda w: w["name"].lower())
    return [webhook_out(w, request) for w in found]


@app.post("/api/webhooks", status_code=201)
def create_webhook(request: Request, data: dict = Body(...)):
    name = str(data.get("name") or "").strip()
    description = str(data.get("description") or "").strip()
    if not name or len(name) > 128:
        raise HTTPException(400, "name is required (max 128 characters)")
    token = ingest.new_token()
    webhook = {
        "_id": db.next_id("webhooks"), "name": name, "description": description,
        "timestamp_field": None, "summary_template": None, **source_settings(data),
        "token_hash": ingest.hash_token(token), "token_hint": token[-4:],     # only the hash is stored
        "enabled": True, "created_at": db.utcnow(), "event_count": 0, "last_event_at": None,
    }
    base = slugify(name)
    for attempt in range(20):
        webhook["slug"] = base if attempt == 0 else f"{base}-{secrets.token_hex(3)}"
        try:
            db.rw.webhooks.insert_one(webhook)
            break
        except DuplicateKeyError:
            continue
    else:
        raise HTTPException(409, "could not allocate a unique slug")
    out = webhook_out(fetch_webhook(webhook["_id"]), request)
    out["token"] = token          # shown once
    return out


@app.patch("/api/webhooks/{webhook_id}")
def update_webhook(webhook_id: int, request: Request, data: dict = Body(...)):
    sets = source_settings(data)
    if "name" in data:
        sets["name"] = str(data["name"] or "").strip()
        if not sets["name"] or len(sets["name"]) > 128:
            raise HTTPException(400, "name is required (max 128 characters)")
    if "description" in data:
        sets["description"] = str(data["description"] or "").strip()
    if "enabled" in data:
        sets["enabled"] = bool(data["enabled"])
    return webhook_out(change_webhook(webhook_id, sets), request)


@app.post("/api/webhooks/{webhook_id}/rotate")
def rotate_webhook_token(webhook_id: int, request: Request, data: dict = Body(default={})):
    token = ingest.new_token()
    found = change_webhook(webhook_id, {"token_hash": ingest.hash_token(token), "token_hint": token[-4:]})
    out = webhook_out(found, request)
    out["token"] = token
    return out


@app.delete("/api/webhooks/{webhook_id}", status_code=204)
def delete_webhook(webhook_id: int):
    found = fetch_webhook(webhook_id)
    if db.rw.logs.find_one({"webhook_id": webhook_id}, {"_id": 1}):
        raise HTTPException(409, f"'{found['name']}' has stored logs; disable it instead of deleting")
    db.rw.webhooks.delete_one({"_id": webhook_id})
    db.rw.alert_rules.update_many({"webhook_id": webhook_id}, {"$set": {"webhook_id": None}})
    rules.invalidate()


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

BAD_QUERY = (ValueError, OperationFailure)      # a query MongoDB rejects is the author's to fix


def bad_query(exc):
    return HTTPException(400, str(exc))


@app.get("/api/logs")
def list_logs(
    start: str | None = None,
    end: str | None = None,
    q: str | None = None,
    webhook_id: list[int] | None = Query(None),
    sort: str = Query("newest", pattern="^(newest|oldest)$"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    try:
        return search.search_logs(parse_dt(start, "start"), parse_dt(end, "end"),
                                  q, webhook_id, limit, offset, sort)
    except BAD_QUERY as exc:
        raise bad_query(exc) from None


@app.get("/api/logs/histogram")
def logs_histogram(
    start: str | None = None,
    end: str | None = None,
    q: str | None = None,
    webhook_id: list[int] | None = Query(None),
    buckets: int = Query(48, ge=1, le=200),
):
    try:
        return search.histogram(parse_dt(start, "start"), parse_dt(end, "end"), q, webhook_id, buckets)
    except BAD_QUERY as exc:
        raise bad_query(exc) from None


@app.get("/api/analysis")
def logs_analysis(
    start: str | None = None,
    end: str | None = None,
    q: str | None = None,
    webhook_id: list[int] | None = Query(None),
    limit: int = Query(200, ge=1, le=1000),
):
    try:
        return search.analysis(parse_dt(start, "start"), parse_dt(end, "end"), q, webhook_id, limit)
    except BAD_QUERY as exc:
        raise bad_query(exc) from None


@app.get("/api/logs/{log_id}")
def get_log(log_id: int):
    found = search.get_log(log_id)
    if not found:
        raise HTTPException(404, "log not found")
    return found


# ---------------------------------------------------------------------------
# Saved queries
# ---------------------------------------------------------------------------

@app.get("/api/saved-queries")
def list_saved_queries():
    return sorted((db.doc(s) for s in db.rw.saved_queries.find()), key=lambda s: s["name"].lower())


@app.post("/api/saved-queries", status_code=201)
def create_saved_query(data: dict = Body(...)):
    name = str(data.get("name") or "").strip()
    if not name or len(name) > 128:
        raise HTTPException(400, "name is required (max 128 characters)")
    sources = data.get("sources") or []
    if not isinstance(sources, list) or not all(isinstance(s, int) for s in sources):
        raise HTTPException(400, "sources must be a list of webhook ids")
    saved = {"_id": db.next_id("saved_queries"), "name": name, "query": str(data.get("query") or ""),
             "time_range": str(data.get("time_range") or "")[:64], "sources": sources,
             "created_at": db.utcnow()}
    db.rw.saved_queries.insert_one(saved)
    return db.doc(saved)


@app.delete("/api/saved-queries/{saved_id}", status_code=204)
def delete_saved_query(saved_id: int):
    if not db.rw.saved_queries.delete_one({"_id": saved_id}).deleted_count:
        raise HTTPException(404, "saved query not found")


# ---------------------------------------------------------------------------
# Alert rules
# ---------------------------------------------------------------------------

def validated_rule(data):
    try:
        rule = rules.validate(data)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if rule["webhook_id"]:
        fetch_webhook(rule["webhook_id"])
    return rule


def fetch_rule(rule_id):
    found = rules.load_rules({"_id": rule_id})
    if not found:
        raise HTTPException(404, "rule not found")
    return db.plain(found[0])


@app.get("/api/rules")
def list_rules():
    return db.plain(rules.load_rules())


@app.post("/api/rules", status_code=201)
def create_rule(data: dict = Body(...)):
    rule = validated_rule(data)
    now = db.utcnow()
    new_id = db.next_id("alert_rules")
    db.rw.alert_rules.insert_one({"_id": new_id, **rule, "last_run_at": None, "last_error": None,
                                  "last_emailed_at": None, "created_at": now, "updated_at": now})
    rules.invalidate()
    return fetch_rule(new_id)


@app.put("/api/rules/{rule_id}")
def update_rule(rule_id: int, data: dict = Body(...)):
    old = fetch_rule(rule_id)
    rule = validated_rule(data)
    changes = {**rule, "last_error": None, "updated_at": db.utcnow()}
    if rule["enabled"] and not rule["archived"] and not (old["enabled"] and not old["archived"]):
        changes["watermark"] = None     # switched back on: check from now, not from when it was switched off
    db.rw.alert_rules.update_one({"_id": rule_id}, {"$set": changes})
    rules.invalidate()
    return fetch_rule(rule_id)


@app.delete("/api/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int):
    if not db.rw.alert_rules.delete_one({"_id": rule_id}).deleted_count:
        raise HTTPException(404, "rule not found")
    rules.invalidate()


@app.post("/api/rules/test")
def test_rule(data: dict = Body(...)):
    """Dry run of an (unsaved) rule definition. Never creates alerts or sends e-mail."""
    rule = validated_rule(data)
    try:
        return rules.test_rule(rule)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - surface pipeline errors to the rule author
        raise HTTPException(400, f"{type(exc).__name__}: {exc}") from None


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

@app.get("/api/alerts")
def list_alerts(
    criticality: str | None = None,
    status: str = Query("open", pattern="^(open|acknowledged|all)$"),
    rule_id: int | None = None,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    flt = {}
    if criticality:
        flt["criticality"] = criticality
    if status != "all":
        flt["acknowledged"] = status == "acknowledged"
    if rule_id:
        flt["rule_id"] = rule_id
    found = [db.doc(a) for a in db.rw.alerts.find(flt)
             .sort([("triggered_at", -1), ("_id", -1)]).skip(offset).limit(limit)]
    # Description and recommended action come from the live rule, if it still exists.
    live = {r["_id"]: r for r in db.rw.alert_rules.find(
        {"_id": {"$in": [a["rule_id"] for a in found]}}, {"description": 1, "recommended_action": 1})}
    names = search.webhook_names()
    for a in found:
        rule = live.get(a["rule_id"], {})
        a["description"] = rule.get("description")
        a["recommended_action"] = rule.get("recommended_action")
        a["webhook"] = names.get(a["webhook_id"])
    return found


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, data: dict = Body(default={})):
    ack = bool(data.get("acknowledged", True))
    changed = db.rw.alerts.update_one(
        {"_id": alert_id}, {"$set": {"acknowledged": ack, "acknowledged_at": db.utcnow() if ack else None}})
    if not changed.matched_count:
        raise HTTPException(404, "alert not found")
    return {"id": alert_id, "acknowledged": ack}


@app.post("/api/email/test")
def email_test(data: dict = Body(default={})):
    ok, detail = mailer.send_test()
    return {"ok": ok, "to": config.ALERT_EMAIL_TO, "from": config.ALERT_EMAIL_FROM, "detail": detail}


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error: %s", exc)
    return JSONResponse({"detail": "internal error",
                         "at": datetime.now(timezone.utc).isoformat()}, status_code=500)
