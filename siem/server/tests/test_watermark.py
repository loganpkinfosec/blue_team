"""Scheduled-rule windows: gap-free, lag-aware, crash-safe. No database needed.

    sudo docker compose run --rm -v ./server/tests:/app/tests --entrypoint python3 siem -m unittest -v tests.test_watermark
"""

import datetime as dt
import unittest
from unittest import mock

from pymongo.errors import DuplicateKeyError

from app import db, rules

T0 = dt.datetime(2026, 12, 11, 10, 0, 0)
S = dt.timedelta(seconds=1)
GROUP_BY_SRC = '[{"$group": {"_id": "$src", "n": {"$sum": 1}}}]'


# In-memory stand-ins for the few collection methods the scheduler uses.

class RuleDocs:
    def __init__(self):
        self.docs = {}

    def update_one(self, flt, update, upsert=False):
        self.docs.setdefault(flt["_id"], {}).update(update["$set"])


class Alerts:
    def __init__(self):
        self.docs = []

    def find_one(self, flt, projection=None):
        return next((a for a in self.docs if a.get("dedup_key") == flt["dedup_key"]), None)

    def insert_one(self, doc):
        if doc.get("dedup_key") and self.find_one({"dedup_key": doc["dedup_key"]}):
            raise DuplicateKeyError("dedup_key")
        self.docs.append(doc)


class Counters:
    def __init__(self):
        self.seq = 0

    def find_one_and_update(self, flt, update, **_):
        self.seq += update["$inc"]["seq"]
        return {"seq": self.seq}


class Claims:
    def __init__(self):
        self.docs = {}

    def update_one(self, flt, update, upsert=False):
        held = self.docs.get(flt["_id"])
        if held and held["until"] > flt["until"]["$lte"]:
            raise DuplicateKeyError("_id")      # the upsert's insert, when the filter missed an existing _id
        self.docs[flt["_id"]] = dict(update["$set"])

    def find_one(self, flt, projection=None):
        return self.docs.get(flt["_id"])


class Logs:
    """Applies the engine's leading $match, then a one-field $group if the pipeline has one."""

    def __init__(self):
        self.docs, self.reads, self.fail, self.last = [], [], 0, None

    def aggregate(self, pipeline, maxTimeMS=None):
        self.last = pipeline
        if self.fail:
            self.fail -= 1
            raise RuntimeError("simulated pipeline failure")
        scope = pipeline[0]["$match"]
        rows = [d for d in self.docs
                if scope["received_at"]["$gte"] <= d["received_at"] < scope["received_at"]["$lt"]
                and scope.get("webhook_id", d["webhook_id"]) == d["webhook_id"]]
        self.reads.extend(d["_id"] for d in rows)
        group = next((s["$group"] for s in pipeline if "$group" in s), None)
        if not group:
            return rows
        counts = {}
        for d in rows:
            counts[d[group["_id"][1:]]] = counts.get(d[group["_id"][1:]], 0) + 1
        return [{"_id": k, "n": n} for k, n in counts.items()]


class FakeDB:
    def __init__(self):
        self.alert_rules, self.alerts, self.counters = RuleDocs(), Alerts(), Counters()
        self.alert_claims, self.logs = Claims(), Logs()


class SchedulerCase(unittest.TestCase):
    def setUp(self):
        self.fake = FakeDB()
        for name in ("rw", "ro"):
            patcher = mock.patch.object(db, name, self.fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def rule(**changes):
        return {"id": 1, "name": "r", "criticality": "low", "mitre_tactics": [], "mitre_techniques": [],
                "email_enabled": False, "regex": None, "regex_field": None, "webhook_id": None,
                "pipeline": '[{"$match": {}}]', "interval_seconds": 60, "threshold": 1,
                "mode": "stream", "window_seconds": 300, "last_run_at": None, "last_error": None, **changes}

    def log(self, log_id, received_at, src="a", webhook_id=1):
        self.fake.logs.docs.append({"_id": log_id, "webhook_id": webhook_id, "received_at": received_at, "src": src})

    @staticmethod
    def catch_up(rule, now):
        while rules.run_rule(rule, now):
            pass

    def alert_ends(self):
        return [a["dedup_key"].split("|")[1] for a in self.fake.alerts.docs]


class WindowTests(SchedulerCase):
    def test_windows_are_aligned_and_close_only_after_the_lag(self):
        rule = self.rule()
        self.assertEqual(rules.next_window(rule, T0 + rules.LAG), (T0 - 60 * S, T0))
        self.assertEqual(rules.next_window(rule, T0 + rules.LAG - S), (T0 - 120 * S, T0 - 60 * S))
        rule["watermark"] = T0
        self.assertIsNone(rules.next_window(rule, T0 + 60 * S + rules.LAG - rules.MS))
        self.assertEqual(rules.next_window(rule, T0 + 60 * S + rules.LAG), (T0, T0 + 60 * S))
        rule["watermark"] = T0 + 7 * S                  # left over from a different interval
        self.assertEqual(rules.next_window(rule, T0 + 70 * S + rules.LAG), (T0 + 7 * S, T0 + 60 * S))

    def test_every_log_is_read_by_exactly_one_run_whatever_the_wake_up_times(self):
        rule = self.rule(watermark=T0)
        stamps = [T0 + n * 7 * S for n in range(90)]                        # every 7 s ...
        stamps += [T0 + n * 60 * S for n in range(11)]                      # ... on boundaries ...
        stamps += [T0 + n * 60 * S - rules.MS for n in range(1, 11)]        # ... and 1 ms before them
        for i, ts in enumerate(stamps):
            self.log(i, ts)
        now = T0
        while now < T0 + 600 * S + rules.LAG:                               # wake every 37 s, off-beat
            self.catch_up(rule, now)
            now += 37 * S
        self.catch_up(rule, T0 + 600 * S + rules.LAG)
        expected = sorted(i for i, ts in enumerate(stamps) if ts < T0 + 600 * S)
        self.assertEqual(sorted(self.fake.logs.reads), expected)            # none twice, none missed
        self.assertEqual(rule["watermark"], T0 + 600 * S)

    def test_downtime_is_caught_up_window_by_window(self):
        rule = self.rule(watermark=T0)
        for n in range(120):
            self.log(n, T0 + n * 30 * S)
        self.catch_up(rule, T0 + 3600 * S + rules.LAG)
        self.assertEqual(sorted(self.fake.logs.reads), list(range(120)))
        self.assertEqual(len(self.fake.alerts.docs), 60)                    # one per 60 s window
        self.assertEqual(len(set(self.alert_ends())), 60)
        self.assertEqual(rule["watermark"], T0 + 3600 * S)

    def test_engine_scopes_the_pipeline_and_fills_placeholders(self):
        rule = self.rule(watermark=T0, webhook_id=3,
                         pipeline='[{"$match": {"since": ":since", "until": ":until", "wh": ":webhook_id"}}]')
        self.log(1, T0 + S, webhook_id=3)
        self.log(2, T0 + S, webhook_id=4)
        rules.run_rule(rule, T0 + 60 * S + rules.LAG)
        first, second = self.fake.logs.last[:2]
        self.assertEqual(first, {"$match": {"received_at": {"$gte": T0, "$lt": T0 + 60 * S}, "webhook_id": 3}})
        self.assertEqual(second, {"$match": {"since": T0, "until": T0 + 60 * S, "wh": 3}})
        self.assertEqual(self.fake.logs.reads, [1])


class FailureTests(SchedulerCase):
    def test_a_failed_run_keeps_the_watermark_and_retries_the_same_window(self):
        rule = self.rule(watermark=T0)
        self.log(1, T0 + 30 * S)
        self.fake.logs.fail = 1
        now = T0 + 60 * S + rules.LAG
        self.assertFalse(rules.run_rule(rule, now))
        stored = self.fake.alert_rules.docs[1]
        self.assertEqual(stored["last_error"], "RuntimeError: simulated pipeline failure")
        self.assertNotIn("watermark", stored)
        self.assertFalse(rules.run_rule(rule, now + 30 * S))                # waits RETRY_AFTER
        self.assertEqual(self.fake.logs.reads, [])
        rules.run_rule(rule, now + rules.RETRY_AFTER)
        self.assertEqual((self.fake.logs.reads, len(self.fake.alerts.docs)), ([1], 1))
        self.assertEqual((stored["watermark"], stored["last_error"]), (T0 + 60 * S, None))

    def test_a_crash_after_alerting_does_not_alert_twice(self):
        rule = self.rule(watermark=T0)
        self.log(1, T0 + 30 * S)
        now = T0 + 60 * S + rules.LAG
        with mock.patch.object(self.fake.alert_rules, "update_one", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError):                        # dies before saving the watermark
                rules.run_rule(rule, now)
        self.assertEqual(len(self.fake.alerts.docs), 1)
        rules.run_rule(rule, now)                                           # same window again
        self.assertEqual(self.fake.logs.reads, [1, 1])
        self.assertEqual(len(self.fake.alerts.docs), 1)
        self.assertEqual(rule["watermark"], T0 + 60 * S)


class WindowModeTests(SchedulerCase):
    def test_a_group_alerts_once_per_window_and_new_groups_alert_at_once(self):
        rule = self.rule(watermark=T0, mode="window", window_seconds=300, pipeline=GROUP_BY_SRC)
        for n in range(90):
            self.log(n, T0 + n * 10 * S, src="a")                           # attacker a: nonstop
        self.log(100, T0 + 400 * S, src="b")                                # attacker b: one burst
        self.log(101, T0 + 410 * S, src="b")
        self.catch_up(rule, T0 + 900 * S + rules.LAG)
        fired = [(end, sorted(r["_id"] for r in a["sample"]["rows"]))
                 for end, a in zip(self.alert_ends(), self.fake.alerts.docs)]
        self.assertEqual(fired, [(db.iso(T0 + 60 * S), ["a"]), (db.iso(T0 + 360 * S), ["a"]),
                                 (db.iso(T0 + 420 * S), ["b"]), (db.iso(T0 + 660 * S), ["a"])])

    def test_a_crash_between_claim_and_alert_still_alerts_on_retry(self):
        rule = self.rule(watermark=T0, mode="window", window_seconds=300, pipeline=GROUP_BY_SRC)
        self.log(1, T0 + 30 * S, src="a")
        now = T0 + 60 * S + rules.LAG
        with mock.patch.object(self.fake.alerts, "insert_one", side_effect=ConnectionError):
            self.assertFalse(rules.run_rule(rule, now))                     # group claimed, alert not stored
        self.assertEqual(self.fake.alerts.docs, [])
        rules.run_rule(rule, now + rules.RETRY_AFTER)
        self.assertEqual([r["_id"] for r in self.fake.alerts.docs[0]["sample"]["rows"]], ["a"])


class ValidationTests(unittest.TestCase):
    def test_mode_and_window(self):
        base = {"name": "r", "criticality": "low", "pipeline": '[{"$match": {}}]'}
        self.assertEqual(rules.validate(base)["mode"], "stream")
        self.assertEqual(rules.validate({**base, "mode": "Window", "window_seconds": 600})["mode"], "window")
        for bad in ({"mode": "batch"}, {"mode": "window", "interval_seconds": 600, "window_seconds": 300}):
            with self.assertRaises(ValueError, msg=bad):
                rules.validate({**base, **bad})


if __name__ == "__main__":
    unittest.main()
