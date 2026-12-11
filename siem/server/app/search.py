"""Log search and analytics.

Query language (a pragmatic subset of LEQL):
  - Free text:            admin  "failed login"  -10.0.0.5
  - Field predicates:     action=login_failed   src_ip!=10.0.0.5
                          message CONTAINS "timeout"   bytes>1000
  - Booleans / grouping:  action="x" AND (src_ip="a" OR src_ip="b")  NOT disabled
  - Optional wrapper:     where( ... )
  - Analytics (Analysis): where(...) groupby(action, src_ip) calculate(count)
                          calculate(unique:user) | sum/average/min/max:bytes

The query is parsed into a MongoDB filter document. Field names are dotted
paths into the event (action, source_json.ts), validated against
rules.FIELD_PATH. Values only ever appear as operands (regex-escaped where they
are patterns), never as keys or operators.
"""

import datetime as dt
import math
import re
import time

from pymongo import ASCENDING, DESCENDING

from . import db
from .rules import FIELD_PATH, worst

COUNT_CAP = 10000
NUMERIC = re.compile(r"^-?\d+(\.\d+)?$")
RESERVED = {"AND", "OR", "NOT", "CONTAINS"}
COMPARE = {">": "$gt", "<": "$lt", ">=": "$gte", "<=": "$lte"}

TOKEN_RE = re.compile(
    r"""\s+
      | (?P<lp>\()
      | (?P<rp>\))
      | (?P<op>>=|<=|!=|=|>|<|:)
      | "(?P<dq>[^"]*)"
      | '(?P<sq>[^']*)'
      | (?P<word>[^\s()"'=<>!:]+)
    """,
    re.X,
)


def contains(term):
    """Case-insensitive substring match."""
    return {"$regex": re.escape(term), "$options": "i"}


def tokenize(s):
    toks, pos = [], 0
    for m in TOKEN_RE.finditer(s):
        if m.start() != pos:
            raise ValueError(f"unexpected character {s[pos]!r}")
        pos = m.end()
        kind = m.lastgroup
        if kind == "lp":
            toks.append(("LP", "("))
        elif kind == "rp":
            toks.append(("RP", ")"))
        elif kind == "op":
            toks.append(("OP", m.group("op")))
        elif kind in ("dq", "sq"):
            toks.append(("STR", m.group(kind)))
        elif kind == "word":
            toks.append(("WORD", m.group("word")))
        # whitespace: skip
    if pos != len(s):
        raise ValueError(f"unexpected character {s[pos]!r}")
    return toks


class Parser:
    """Recursive-descent parser -> MongoDB filter document."""

    def __init__(self, toks):
        self.toks = toks
        self.i = 0
        self.terms = []     # positive match strings, for result highlighting

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def at(self, offset=0):
        j = self.i + offset
        return self.toks[j] if j < len(self.toks) else (None, None)

    def kw(self):
        k, v = self.peek()
        return v.upper() if k == "WORD" and v.upper() in RESERVED else None

    def parse(self):
        if not self.toks:
            return {}
        flt = self.parse_or()
        if self.i != len(self.toks):
            raise ValueError(f"unexpected token {self.peek()[1]!r}")
        return flt

    def parse_or(self):
        left = self.parse_and()
        while self.kw() == "OR":
            self.i += 1
            left = {"$or": [left, self.parse_and()]}
        return left

    def parse_and(self):
        left = self.parse_not()
        while True:
            w = self.kw()
            if w == "AND":
                self.i += 1
                left = {"$and": [left, self.parse_not()]}
                continue
            if w is None and self.peek()[0] in ("LP", "STR", "WORD"):
                left = {"$and": [left, self.parse_not()]}     # implicit AND
                continue
            break
        return left

    def parse_not(self):
        if self.kw() == "NOT":
            self.i += 1
            return {"$nor": [self.parse_not()]}
        return self.parse_atom()

    def parse_atom(self):
        k, v = self.peek()
        if k == "LP":
            self.i += 1
            inner = self.parse_or()
            if self.peek()[0] != "RP":
                raise ValueError("missing closing )")
            self.i += 1
            return inner
        if k == "STR":
            self.i += 1
            return self.keyword(False, v)
        if k == "WORD":
            nk, nv = self.at(1)
            if nk == "OP":
                self.i += 2
                return self.predicate(v, nv, self.value())
            if nk == "WORD" and nv.upper() == "CONTAINS":
                self.i += 2
                return self.predicate(v, "CONTAINS", self.value())
            self.i += 1
            neg = v.startswith("-") and len(v) > 1
            return self.keyword(neg, v[1:] if neg else v)
        raise ValueError("expected a search term")

    def value(self):
        k, v = self.peek()
        if k not in ("STR", "WORD"):
            raise ValueError("expected a value after the operator")
        self.i += 1
        return v

    def keyword(self, neg, term):
        clause = {"text": contains(term)}
        if neg:
            return {"$nor": [clause]}
        self.terms.append(term)
        return clause

    def predicate(self, field, op, value):
        if not FIELD_PATH.match(field):
            raise ValueError(f"invalid field name {field!r}")
        key = "payload." + field
        if op in ("=", ":", "!="):
            # action=x matches the string in any case; status=200 also matches the number.
            same = [{key: {"$regex": f"^{re.escape(value)}$", "$options": "i"}}]
            if NUMERIC.match(value):
                same.append({key: float(value)})
            elif value.lower() in ("true", "false"):
                same.append({key: value.lower() == "true"})
            if op == "!=":
                return {"$nor": same}
            self.terms.append(value)
            return {"$or": same}
        if op == "CONTAINS":
            self.terms.append(value)
            return {key: contains(value)}
        if op in COMPARE:
            return {key: {COMPARE[op]: float(value) if NUMERIC.match(value) else value}}
        raise ValueError(f"unknown operator {op!r}")


def extract_call(name, q):
    m = re.search(name + r"\s*\(([^)]*)\)", q, re.I)
    if not m:
        return None, q
    return m.group(1).strip(), (q[:m.start()] + q[m.end():])


def parse_query(q):
    q = (q or "").strip()
    raw_gb, q = extract_call("groupby", q)
    calc, q = extract_call("calculate", q)
    groupby = [f.strip() for f in (raw_gb or "").split(",") if f.strip()]
    q = q.strip()
    wrap = re.fullmatch(r"where\s*\((.*)\)", q, re.I | re.S)
    if wrap:
        q = wrap.group(1).strip()
    parser = Parser(tokenize(q))
    return {"filter": parser.parse(), "terms": parser.terms, "groupby": groupby, "calc": calc}


def build_filter(start, end, webhook_ids, parsed):
    flt = dict(parsed["filter"])        # its keys never collide with ts / webhook_id
    if start or end:
        flt["ts"] = {op: value for op, value in (("$gte", start), ("$lte", end)) if value}
    if webhook_ids:
        flt["webhook_id"] = {"$in": webhook_ids}
    return flt


def webhook_names():
    return {w["_id"]: w["name"] for w in db.rw.webhooks.find({}, {"name": 1})}


def severities(log_ids):
    """Log id -> highest criticality of the alerts rules raised on that log.

    Severity is decided by detection rules only, never by a field of the event.
    """
    hits = {}
    for a in db.rw.alerts.find({"log_id": {"$in": log_ids}}, {"log_id": 1, "criticality": 1}):
        hits.setdefault(a["log_id"], []).append(a["criticality"])
    return {log_id: worst(found) for log_id, found in hits.items()}


def log_out(found, names, severity):
    out = db.doc(found)
    out.pop("text", None)
    out["webhook"] = names.get(found["webhook_id"])
    out["severity"] = severity.get(found["_id"])
    return out


def search_logs(start=None, end=None, q=None, webhook_ids=None,
                limit=100, offset=0, sort="newest"):
    parsed = parse_query(q)
    flt = build_filter(start, end, webhook_ids, parsed)
    order = ASCENDING if sort == "oldest" else DESCENDING

    t0 = time.perf_counter()
    found = list(db.rw.logs.find(flt, {"text": 0})
                 .sort([("ts", order), ("_id", order)]).skip(offset).limit(limit))
    total = db.rw.logs.count_documents(flt, limit=COUNT_CAP + 1)
    names, severity = webhook_names(), severities([d["_id"] for d in found])
    elapsed = round((time.perf_counter() - t0) * 1000, 1)

    return {
        "total": min(total, COUNT_CAP),
        "total_capped": total > COUNT_CAP,
        "offset": offset,
        "limit": limit,
        "sort": sort,
        "elapsed_ms": elapsed,
        "terms": [{"negate": False, "term": t} for t in parsed["terms"]],
        "logs": [log_out(d, names, severity) for d in found],
    }


def histogram(start=None, end=None, q=None, webhook_ids=None, buckets=48):
    parsed = parse_query(q)
    if start is None or end is None:
        flt = build_filter(start, end, webhook_ids, parsed)
        for order in (ASCENDING, DESCENDING):       # oldest, then newest matching event
            edge = db.rw.logs.find_one(flt, {"ts": 1}, sort=[("ts", order)])
            if edge is None:
                return {"start": None, "end": None, "bucket_seconds": 0, "total": 0, "buckets": []}
            if order == ASCENDING:
                start = start or edge["ts"]
            else:
                end = end or edge["ts"]

    span = (end - start).total_seconds() or 1.0
    bsec = max(1.0, span / buckets)
    nbuckets = max(1, math.ceil(span / bsec))
    index = {"$floor": {"$divide": [{"$subtract": ["$ts", start]}, bsec * 1000]}}
    res = db.rw.logs.aggregate([
        {"$match": build_filter(start, end, webhook_ids, parsed)},
        # an event exactly at `end` belongs to the last bucket
        {"$group": {"_id": {"$min": [index, nbuckets - 1]}, "n": {"$sum": 1}}},
    ])
    counts = {int(r["_id"]): r["n"] for r in res}
    out = [{"t": db.iso(start + dt.timedelta(seconds=bsec * i)), "n": counts.get(i, 0)}
           for i in range(nbuckets)]
    return {"start": db.iso(start), "end": db.iso(end), "bucket_seconds": bsec,
            "total": sum(counts.values()), "buckets": out}


def calc_spec(calc):
    """Return (accumulator_or_None_for_unique, field_or_None, func_name)."""
    calc = (calc or "count").strip()
    name, sep, field = calc.partition(":")
    name, field = name.strip().lower(), field.strip()
    if not sep:
        if name != "count":
            raise ValueError(f"calculate({name}) needs a field, e.g. {name}:bytes")
        return {"$sum": 1}, None, "count"
    if not FIELD_PATH.match(field):
        raise ValueError(f"invalid field in calculate(): {field!r}")
    if name in ("unique", "count_unique"):
        return None, field, name
    ops = {"sum": "$sum", "average": "$avg", "avg": "$avg", "min": "$min", "max": "$max"}
    if name not in ops:
        raise ValueError(f"unknown function {name!r} in calculate()")
    # numeric strings count as numbers; anything else is ignored
    number = {"$convert": {"input": f"$payload.{field}", "to": "double", "onError": None, "onNull": None}}
    return {ops[name]: number}, field, name


def analysis(start=None, end=None, q=None, webhook_ids=None, limit=200):
    parsed = parse_query(q)
    groupby = parsed["groupby"]
    if not groupby:
        raise ValueError("Analysis needs groupby(field). Example: groupby(action) calculate(count)")
    for f in groupby:
        if not FIELD_PATH.match(f):
            raise ValueError(f"invalid groupby field {f!r}")
    accumulator, field, func = calc_spec(parsed["calc"])

    keys = {f"k{i}": f"$payload.{f}" for i, f in enumerate(groupby)}
    pipeline = [{"$match": build_filter(start, end, webhook_ids, parsed)}]
    if accumulator:
        pipeline.append({"$group": {"_id": keys, "value": accumulator}})
    else:
        # distinct values: one group per (keys, value), then count the groups per keys
        absent = {"$in": [{"$type": "$_id.u"}, ["missing", "null"]]}
        pipeline += [
            {"$group": {"_id": {**keys, "u": f"$payload.{field}"}}},
            {"$group": {"_id": {k: f"$_id.{k}" for k in keys},
                        "value": {"$sum": {"$cond": [absent, 0, 1]}}}},
        ]
    pipeline += [{"$sort": {"value": -1}}, {"$limit": min(limit, 1000)}]

    res = db.rw.logs.aggregate(pipeline, allowDiskUse=True)
    rows = [{"keys": {f: db.plain(r["_id"].get(f"k{i}")) for i, f in enumerate(groupby)},
             "value": db.plain(r["value"])} for r in res]
    return {"groupby": groupby, "calc": {"func": func, "field": field}, "rows": rows}


def get_log(log_id):
    found = db.rw.logs.find_one({"_id": log_id}, {"text": 0})
    return log_out(found, webhook_names(), severities([log_id])) if found else None
