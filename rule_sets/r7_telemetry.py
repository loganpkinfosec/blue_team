#!/usr/bin/env python3
"""Fetch telemetry from Rapid7 InsightIDR Log Search (REST API).

Usage:
    export R7_API_KEY=...          # Insight platform API key (org or user key)
    export R7_REGION=us3           # optional, default us3

    ./r7_telemetry.py logs                                   # list log sets / logs and their IDs
    ./r7_telemetry.py events  <log> [-q LEQL] [--hours N | --minutes N] [--lag MIN]  # raw events as JSON lines
    ./r7_telemetry.py volume  <log> [--hours N] [--slices N] # event counts per time slice
    ./r7_telemetry.py rules   [--set DR] [--active] [--grep TEXT] [--leql] [--json]
                              # enumerate detection rules (ABA/DR + custom) and custom log-search alerts

<log> is a log ID or an exact log name (e.g. "DNS Query").

Import use (for detectors):
    from r7_telemetry import R7LogSearch
    r7 = R7LogSearch()
    for ev in r7.events(r7.resolve_log("DNS Query"), hours=1): ...
    series = r7.volume(r7.resolve_log("DNS Query"), hours=24, slices=24)
"""
import argparse
import json
import os
import sys
import time

import requests


class R7LogSearch:
    def __init__(self, api_key=None, region=None, timeout=30):
        self.api_key = api_key or os.environ.get("R7_API_KEY")
        if not self.api_key:
            raise SystemExit("set R7_API_KEY")
        region = region or os.environ.get("R7_REGION", "us3")
        self.base = f"https://{region}.rest.logs.insight.rapid7.com"
        self.platform = f"https://{region}.api.insight.rapid7.com"
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers.update({"x-api-key": self.api_key, "Accept": "application/json"})

    # --- plumbing -----------------------------------------------------------
    def _get(self, url, params=None):
        for attempt in range(5):
            r = self.s.get(url, params=params, timeout=self.timeout)
            if r.status_code == 429:  # rate limited: honour Retry-After / back off
                time.sleep(int(r.headers.get("Retry-After", 2 ** attempt)))
                continue
            r.raise_for_status()
            return r
        r.raise_for_status()

    @staticmethod
    def _link(body, rel):
        for link in body.get("links", []):
            if link.get("rel", "").lower() == rel.lower():
                return link["href"]
        return None

    def _query_pages(self, url, params):
        """Run a query, following 202 'Self' polling and 'Next' pagination."""
        r = self._get(url, params)
        while True:
            body = r.json()
            if r.status_code == 202:  # still running server-side: poll
                time.sleep(1)
                r = self._get(self._link(body, "Self"))
                continue
            yield body
            nxt = self._link(body, "Next")
            if not nxt:
                return
            r = self._get(nxt)

    @staticmethod
    def _window(hours, lag_min=0):
        """Window of `hours` ending `lag_min` minutes ago (IDR indexes events a few minutes late)."""
        to_ms = int((time.time() - lag_min * 60) * 1000)
        return to_ms - int(hours * 3600 * 1000), to_ms

    # --- API ----------------------------------------------------------------
    def logs(self):
        return self._get(f"{self.base}/management/logs").json().get("logs", [])

    def resolve_log(self, name_or_id):
        logs = self.logs()
        for lg in logs:
            if name_or_id in (lg["id"], lg["name"]):
                return lg["id"]
        raise SystemExit(f"no log named/ID {name_or_id!r}; run `logs` to list them")

    def events(self, log_id, query=None, hours=1, per_page=500, lag_min=0):
        """query=None returns every event. LEQL rejects an empty `where()`."""
        frm, to = self._window(hours, lag_min)
        params = {"from": frm, "to": to, "per_page": per_page}
        if query:
            params["query"] = query
        for page in self._query_pages(f"{self.base}/query/logs/{log_id}", params):
            for ev in page.get("events", []):
                # message is a JSON string for most IDR logs; decode when possible
                try:
                    ev["message"] = json.loads(ev["message"])
                except (KeyError, TypeError, ValueError):
                    pass
                yield ev

    def volume(self, log_id, hours=24, slices=24, where="", lag_min=0):
        """Return [(slice_start_ms, count), ...]. `where` is an optional LEQL where(...) filter.
        Statistic queries must not send per_page (the API rejects pagination for them)."""
        frm, to = self._window(hours, lag_min)
        query = f"{where} calculate(count) timeslice({slices})".strip()
        params = {"query": query, "from": frm, "to": to}
        page = next(self._query_pages(f"{self.base}/query/logs/{log_id}", params))
        stats = page.get("statistics", {})
        series = stats.get("timeseries", {}).get("global_timeseries", [])
        step = stats.get("granularity") or (stats.get("to", to) - stats.get("from", frm)) // max(len(series), 1)
        start = stats.get("from", frm)
        return [(start + i * step, int(pt.get("count", 0))) for i, pt in enumerate(series)]

    # --- detection rule sets --------------------------------------------------
    def detection_rules(self, **filters):
        """All IDR detection rules (Rapid7 ABA/'DR' rule set and custom detection rules).
        /idr/v1/rules pages with an opaque `position` cursor, max size 100."""
        params = {"size": 100, **filters}
        while True:
            body = self._get(f"{self.platform}/idr/v1/rules", params).json()
            data = body.get("data", [])
            yield from data
            pos = body.get("position")
            if len(data) < params["size"] or not pos or pos == params.get("position"):
                return
            params["position"] = pos

    def log_alerts(self):
        """Custom Log Search alerts (tags of type 'Alert' / 'AlertNotify') with their LEQL and source logs."""
        tags = self._get(f"{self.base}/management/tags").json().get("tags", [])
        return [t for t in tags if t.get("type", "").startswith("Alert")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("logs")
    e = sub.add_parser("events")
    e.add_argument("log")
    e.add_argument("-q", "--query", default=None, help="LEQL, e.g. 'where(result=FAILED)'; omit for all events")
    e.add_argument("--hours", type=float, default=1)
    e.add_argument("--minutes", type=float, help="window length in minutes (overrides --hours)")
    e.add_argument("--lag", type=float, default=0, help="end the window this many minutes ago (ingest delay is ~6 min)")
    v = sub.add_parser("volume")
    v.add_argument("log")
    v.add_argument("--hours", type=float, default=24)
    v.add_argument("--slices", type=int, default=24)
    v.add_argument("--minutes", type=float, help="window length in minutes (overrides --hours)")
    v.add_argument("--lag", type=float, default=0, help="end the window this many minutes ago")
    v.add_argument("-q", "--where", default="", help="optional where(...) filter")
    r = sub.add_parser("rules", help="enumerate detection rules and custom log alerts")
    r.add_argument("--set", dest="rule_set", help="only this rule_set (e.g. DR); log alerts shown as LOG")
    r.add_argument("--active", action="store_true", help="only ACTIVE / enabled rules")
    r.add_argument("--grep", help="case-insensitive substring match on name/description/LEQL")
    r.add_argument("--leql", action="store_true", help="print each rule's LEQL condition")
    r.add_argument("--json", action="store_true", help="dump normalized rules as JSON lines")
    r.add_argument("--refresh", action="store_true", help=f"ignore the {CACHE_MAX_AGE // 3600}h cache at {RULES_CACHE}")
    a = ap.parse_args()
    if getattr(a, "minutes", None):
        a.hours = a.minutes / 60

    r7 = R7LogSearch()
    if a.cmd == "logs":
        for lg in sorted(r7.logs(), key=lambda x: x["name"]):
            sets = ",".join(s["name"] for s in lg.get("logsets_info", []))
            print(f"{lg['id']}  {lg['name']:<40} [{sets}]")
    elif a.cmd == "events":
        for ev in r7.events(r7.resolve_log(a.log), a.query, a.hours, lag_min=a.lag):
            print(json.dumps(ev))
    elif a.cmd == "volume":
        for ts, n in r7.volume(r7.resolve_log(a.log), a.hours, a.slices, a.where, lag_min=a.lag):
            print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(ts / 1000))}  {n}")
    elif a.cmd == "rules":
        rows = cached_rules(r7, a.refresh)
        if a.rule_set:
            rows = [x for x in rows if x["set"].upper() == a.rule_set.upper()]
        if a.active:
            rows = [x for x in rows if x["state"] in ("ACTIVE", "enabled") and x["action"] != "OFF"]
        if a.grep:
            g = a.grep.lower()
            rows = [x for x in rows if g in f"{x['name']} {x['description']} {x['leql']}".lower()]
        rows.sort(key=lambda x: (x["set"], x["threat"], x["name"]))
        if a.json:
            for x in rows:
                print(json.dumps(x))
            return
        for x in rows:
            print(f"{x['set']:<4} {x['state']:<9} {x['action']:<22} {x['threat'][:28]:<28} {x['name']}")
            if a.leql and x["leql"]:
                print("       " + x["leql"].replace("\n", "\n       "))
        by = {}
        for x in rows:
            by[(x["set"], x["state"])] = by.get((x["set"], x["state"]), 0) + 1
        print(f"\n{len(rows)} rules  " + "  ".join(f"{k[0]}/{k[1]}={n}" for k, n in sorted(by.items())), file=sys.stderr)


RULES_CACHE = os.path.expanduser("~/.cache/r7_rules.json")
CACHE_MAX_AGE = 6 * 3600  # full enumeration is ~thousands of rules at ~3.5s per 100


def cached_rules(r7, refresh=False):
    try:
        if not refresh and time.time() - os.path.getmtime(RULES_CACHE) < CACHE_MAX_AGE:
            with open(RULES_CACHE) as f:
                return json.load(f)
    except (OSError, ValueError):
        pass
    rows = []
    for i, x in enumerate(r7.detection_rules(), 1):
        rows.append(normalize_rule(x))
        if i % 500 == 0:
            print(f"  ...{i} detection rules", file=sys.stderr, flush=True)
    rows += [normalize_alert(x) for x in r7.log_alerts()]
    os.makedirs(os.path.dirname(RULES_CACHE), exist_ok=True)
    tmp = RULES_CACHE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(rows, f)
    os.replace(tmp, RULES_CACHE)
    return rows


def normalize_rule(x):
    rule = x.get("rule", {})
    return {
        "set": x.get("rule_set", "?"),
        "id": x.get("rrn"),
        "name": rule.get("name", ""),
        "description": rule.get("description") or "",
        "state": x.get("state", {}).get("value", "?"),
        "action": rule.get("rule_action", ""),
        "priority": rule.get("priority_level"),
        "threat": ", ".join(t["name"] for t in x.get("threats") or []),
        "event_types": x.get("event_types", []),
        "mitre": [t.get("code", t) if isinstance(t, dict) else t for t in rule.get("techniques") or []],
        "leql": (rule.get("condition") or {}).get("value", ""),
        "threshold": rule.get("threshold"),
        "detections": x.get("detection_count"),
        "last_detected": x.get("last_detected_date"),
        "exceptions": x.get("exception_count"),
    }


def normalize_alert(t):
    acts = t.get("actions") or []
    return {
        "set": "LOG",
        "id": t.get("id"),
        "name": t.get("name", ""),
        "description": t.get("description") or "",
        "state": "enabled" if any(a.get("enabled") for a in acts) else "disabled",
        "action": ",".join(sorted({tg.get("type", "") for a in acts for tg in a.get("targets") or []})) or t.get("type"),
        "priority": t.get("priority"),
        "threat": ", ".join(src.get("name", "") for src in t.get("sources") or []),  # source logs
        "event_types": [],
        "mitre": [],
        "leql": (t.get("leql") or {}).get("statement", ""),
        "threshold": [{k: a.get(k) for k in ("min_matches_count", "min_matches_period", "min_report_count", "min_report_period")} for a in acts],
        "detections": None,
        "last_detected": None,
        "exceptions": None,
    }


if __name__ == "__main__":
    try:
        main()
    except requests.HTTPError as err:
        sys.exit(f"HTTP {err.response.status_code}: {err.response.text[:300]}")
