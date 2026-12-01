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
    ./r7_telemetry.py investigations [--days N] [--status OPEN] [--priority HIGH] [--grep TEXT] [--json]
    ./r7_telemetry.py alerts  [--days N | --all] [--status OPEN] [--priority HIGH] [--grep TEXT] [--json]
    ./r7_telemetry.py alerts-export OUT.jsonl [--days N | --all] [--workers 8] [--no-details]
                              # every alert with full metadata + evidences (raw triggering events) + actors;
                              # resumable: re-run with the same OUT to continue where it stopped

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
import urllib.parse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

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
    def _req(self, method, url, params=None, body=None):
        for attempt in range(6):
            try:
                r = self.s.request(method, url, params=params, json=body, timeout=self.timeout)
            except (requests.ConnectionError, requests.Timeout):
                if attempt == 5:
                    raise
                time.sleep(2 ** attempt)
                continue
            if r.status_code == 429 or r.status_code >= 500:  # rate limited / transient: back off
                time.sleep(int(r.headers.get("Retry-After", 2 ** attempt)))
                continue
            r.raise_for_status()
            return r
        r.raise_for_status()

    def _get(self, url, params=None):
        return self._req("GET", url, params)

    def _post(self, url, body, params=None):
        return self._req("POST", url, params, body)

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

    # --- investigations & alerts ----------------------------------------------
    def investigations(self, days=None, statuses=None, priorities=None):
        """All investigations (v2). Without start_time the API silently returns only recent ones,
        so an explicit window is always sent. Max page size 100, `index` paging."""
        now = time.time()
        params = {
            "start_time": _iso(now - days * 86400) if days else "2015-01-01T00:00:00Z",
            "end_time": _iso(now + 86400),
            "size": 100,
            "index": 0,
        }
        if statuses:
            params["statuses"] = statuses.upper()
        if priorities:
            params["priorities"] = priorities.upper()
        while True:
            body = self._get(f"{self.platform}/idr/v2/investigations", params).json()
            yield from body.get("data", [])
            meta = body.get("metadata", {})
            if not body.get("data") or params["index"] + 1 >= meta.get("total_pages", 0):
                return
            params["index"] += 1

    def _alert_window(self, start, end, seen):
        """Alerts in [start, end), newest first. Full alert objects are only served for the first
        100 results of a search (index*size+size <= 100; deeper pages need rrns_only), so any window
        holding more than 100 alerts is bisected until each piece fits in one page."""
        body = {"search": {"start_time": _iso(start), "end_time": _iso(end)}}
        page = self._post(f"{self.platform}/idr/at/alerts/ops/search", body, {"size": 100, "index": 0}).json()
        total = page.get("metadata", {}).get("total_items", 0)
        if total > 100 and end - start > 1:
            mid = (start + end) // 2
            yield from self._alert_window(mid, end, seen)
            yield from self._alert_window(start, mid, seen)
            return
        if total > 100:
            print(f"  !! {total} alerts within one second at {_iso(start)}; only 100 retrievable", file=sys.stderr)
        for al in page.get("alerts", []):
            if al["rrn"] not in seen:
                seen.add(al["rrn"])
                yield al

    def alerts(self, days=30, all_history=False, window_days=180, progress=False):
        """All alerts via the Alert Triage search API, newest first. The API rejects windows > 7 months,
        so the range is walked backwards in `window_days` chunks; with all_history it stops after
        2 consecutive empty chunks."""
        seen, end, empties = set(), int(time.time()) + 3600, 0
        floor = 0 if all_history else int(time.time() - days * 86400)
        while end > floor and empties < 2:
            start = max(end - window_days * 86400, floor)
            got = 0
            for al in self._alert_window(start, end, seen):
                got += 1
                yield al
            if progress:
                print(f"  ...{_iso(start)[:10]} → {_iso(end)[:10]}: {got} alerts", file=sys.stderr, flush=True)
            empties = empties + 1 if got == 0 else 0
            end = start


    def _at_paged(self, url, key):
        """Collect every item of an Alert Triage list endpoint (index paging, size 100)."""
        out, index = [], 0
        while True:
            page = self._get(url, {"size": 100, "index": index}).json()
            out += page.get(key, [])
            if page.get("metadata", {}).get("is_last_index", True) or not page.get(key):
                return out
            index += 1

    def alert_details(self, alert):
        """Add the alert's evidences (raw triggering events, `data` JSON-decoded) and actors."""
        base = f"{self.platform}/idr/at/alerts/{urllib.parse.quote(alert['rrn'], safe='')}"
        evidences = self._at_paged(base + "/evidences", "evidences")
        for ev in evidences:
            if isinstance(ev.get("data"), str):
                try:
                    ev["data"] = json.loads(ev["data"])
                except ValueError:
                    pass
        alert["evidences"] = evidences
        alert["actors"] = self._at_paged(base + "/actors", "actors")
        return alert


def export_alerts(r7, out_path, days=30, all_history=False, workers=8, details=True):
    """Write every alert (+ details) as JSON lines to out_path. Appends and skips alerts already in
    the file, so an interrupted run can be resumed by re-running with the same path."""
    done = set()
    if os.path.exists(out_path):
        with open(out_path) as f:
            for line in f:
                try:
                    done.add(json.loads(line)["rrn"])
                except (ValueError, KeyError):
                    pass  # partial last line from an interrupted run
        print(f"resuming: {len(done)} alerts already in {out_path}", file=sys.stderr)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)  # alert data contains PII
    written = failed = 0
    t0 = time.time()

    def fetch(al):
        try:
            return r7.alert_details(al) if details else al
        except requests.RequestException as e:  # keep the alert, note what's missing
            al["_details_error"] = str(e)[:300]
            return al

    with os.fdopen(fd, "a") as out, ThreadPoolExecutor(max_workers=workers) as pool:
        pending = set()

        def drain(block_until):
            nonlocal pending, written, failed
            while len(pending) > block_until:
                finished, pending = wait(pending, return_when=FIRST_COMPLETED)
                for fut in finished:
                    al = fut.result()
                    failed += "_details_error" in al
                    out.write(json.dumps(al) + "\n")
                    written += 1
                    if written % 500 == 0:
                        out.flush()
                        print(f"  {written} written ({failed} detail errors), "
                              f"{written / (time.time() - t0):.1f}/s, at {al.get('alerted_at', '')[:10]}",
                              file=sys.stderr, flush=True)

        for al in r7.alerts(days=days, all_history=all_history, progress=True):
            if al["rrn"] in done:
                continue
            done.add(al["rrn"])
            pending.add(pool.submit(fetch, al))
            drain(workers * 4)
        drain(0)
    print(f"done: {written} new alerts written to {out_path} ({failed} with detail errors), "
          f"{len(done)} total, {time.time() - t0:.0f}s", file=sys.stderr)


def _iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _who(a):
    if isinstance(a, dict):
        return a.get("name") or a.get("email") or ""
    return str(a or "")


def _summary(rows, keys):
    from collections import Counter
    out = [f"\n{len(rows)} total"]
    for k in keys:
        out.append(f"  {k}: " + ", ".join(f"{v}={n}" for v, n in Counter(r.get(k) for r in rows).most_common(8)))
    print("\n".join(out), file=sys.stderr)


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
    i = sub.add_parser("investigations", help="enumerate investigations (all history by default)")
    i.add_argument("--days", type=float, help="only investigations created in the last N days")
    i.add_argument("--status", help="server-side filter, e.g. OPEN or OPEN,INVESTIGATING")
    i.add_argument("--priority", help="server-side filter, e.g. CRITICAL,HIGH")
    i.add_argument("--grep", help="case-insensitive substring match on title")
    i.add_argument("--json", action="store_true", help="raw investigation objects as JSON lines")
    al = sub.add_parser("alerts", help="enumerate alerts (Alert Triage API)")
    al.add_argument("--days", type=float, default=30, help="look back N days (default 30)")
    al.add_argument("--all", action="store_true", help="walk back through the full alert history")
    al.add_argument("--status", help="client-side filter, e.g. OPEN")
    al.add_argument("--priority", help="client-side filter, e.g. HIGH,CRITICAL")
    al.add_argument("--grep", help="case-insensitive substring match on title/type")
    al.add_argument("--json", action="store_true", help="raw alert objects as JSON lines")
    x = sub.add_parser("alerts-export", help="dump alerts + evidences + actors to a JSONL file (resumable)")
    x.add_argument("out", help="output .jsonl path (appended to / resumed if it exists)")
    x.add_argument("--days", type=float, default=30, help="look back N days (default 30)")
    x.add_argument("--all", action="store_true", help="the full alert history")
    x.add_argument("--workers", type=int, default=8, help="concurrent detail requests (default 8)")
    x.add_argument("--no-details", action="store_true", help="alert metadata only, skip evidences/actors")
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
    elif a.cmd == "investigations":
        rows = []
        for x in r7.investigations(a.days, a.status, a.priority):
            if a.grep and a.grep.lower() not in (x.get("title") or "").lower():
                continue
            rows.append(x)
            if a.json:
                print(json.dumps(x))
            else:
                print(f"{(x.get('created_time') or '')[:16]:<16} {x.get('status', ''):<13} {x.get('priority', ''):<8} "
                      f"{x.get('disposition', ''):<14} {_who(x.get('assignee'))[:18]:<18} {x.get('title', '')}")
        _summary(rows, ["status", "priority", "disposition", "source", "title"])
    elif a.cmd == "alerts-export":
        export_alerts(r7, a.out, days=a.days, all_history=a.all, workers=a.workers, details=not a.no_details)
    elif a.cmd == "alerts":
        st = {s.strip().upper() for s in a.status.split(",")} if a.status else None
        pr = {s.strip().upper() for s in a.priority.split(",")} if a.priority else None
        rows = []
        for x in r7.alerts(a.days, a.all, progress=True):
            if (st and x.get("status") not in st) or (pr and x.get("priority") not in pr):
                continue
            if a.grep and a.grep.lower() not in f"{x.get('title', '')} {x.get('type', '')}".lower():
                continue
            rows.append(x)
            if a.json:
                print(json.dumps(x))
            else:
                print(f"{(x.get('alerted_at') or '')[:16]:<16} {x.get('status', ''):<13} {x.get('priority', ''):<8} "
                      f"{x.get('disposition', ''):<14} {(x.get('external_source') or '')[:14]:<14} {x.get('title', '')}")
        _summary(rows, ["status", "priority", "disposition", "external_source", "type"])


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
