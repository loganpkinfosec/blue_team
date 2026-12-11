"""Query-language and rule-pipeline checks. No database needed.

    sudo docker compose run --rm -v ./server/tests:/app/tests --entrypoint python3 siem -m unittest -v tests.test_search
"""

import datetime as dt
import unittest

from app import rules, search


class QueryTests(unittest.TestCase):
    def flt(self, q):
        return search.parse_query(q)["filter"]

    def test_free_text_is_an_escaped_case_insensitive_substring(self):
        self.assertEqual(self.flt("10.0.0.5"), {"text": {"$regex": r"10\.0\.0\.5", "$options": "i"}})
        self.assertEqual(self.flt("-admin"), {"$nor": [{"text": {"$regex": "admin", "$options": "i"}}]})

    def test_equality_matches_string_and_number(self):
        self.assertEqual(self.flt("status=200"), {"$or": [
            {"payload.status": {"$regex": "^200$", "$options": "i"}}, {"payload.status": 200.0}]})
        self.assertEqual(self.flt('user.name!="a.b"'),
                         {"$nor": [{"payload.user.name": {"$regex": r"^a\.b$", "$options": "i"}}]})

    def test_booleans_grouping_and_where_wrapper(self):
        got = self.flt('where(a=x AND (b>5 OR NOT "c d"))')
        self.assertEqual(set(got), {"$and"})
        self.assertEqual(got["$and"][1], {"$or": [
            {"payload.b": {"$gt": 5.0}}, {"$nor": [{"text": {"$regex": "c\\ d", "$options": "i"}}]}]})

    def test_values_never_become_operators_or_keys(self):
        got = self.flt('a="$where" {"$gt":1}'.replace("{", "'{").replace("}", "}'"))
        self.assertEqual(got["$and"][0]["$or"][0], {"payload.a": {"$regex": r"^\$where$", "$options": "i"}})
        for bad in ("a.$where.b=1 x=", 'we"ird=1', "a..b=1"):
            with self.assertRaises(ValueError, msg=bad):
                self.flt(bad)

    def test_groupby_and_calculate_are_split_off(self):
        parsed = search.parse_query("where(a=1) groupby(user, src_ip) calculate(sum:bytes)")
        self.assertEqual(parsed["groupby"], ["user", "src_ip"])
        self.assertEqual(search.calc_spec(parsed["calc"])[1:], ("bytes", "sum"))
        with self.assertRaises(ValueError):
            search.calc_spec("sum")
        with self.assertRaises(ValueError):
            search.calc_spec("sum:a b")


class PipelineTests(unittest.TestCase):
    def test_shape_and_forbidden_operators(self):
        rules.parse_pipeline('[{"$match": {"payload.a": 1}}]')
        for bad in ("", "{}", "[]", "[1]", '[{"match": {}}]', '[{"$match": {}, "$limit": 1}]',
                    '[{"$out": "x"}]', '[{"$merge": {"into": "webhooks"}}]',
                    '[{"$match": {"$where": "sleep(1)"}}]',
                    '[{"$lookup": {"from": "logs", "pipeline": [{"$out": "x"}], "as": "y"}}]',
                    '[{"$addFields": {"x": {"$function": {"body": "", "args": [], "lang": "js"}}}}]'):
            with self.assertRaises(ValueError, msg=bad):
                rules.parse_pipeline(bad)

    def test_placeholders_are_filled_only_as_whole_values(self):
        since = dt.datetime(2026, 1, 1)
        got = rules.fill([{"$match": {"ts": {"$gte": ":since"}, "webhook_id": ":webhook_id", "m": "x :since"}}],
                         {":since": since, ":webhook_id": None})
        self.assertEqual(got, [{"$match": {"ts": {"$gte": since}, "webhook_id": None, "m": "x :since"}}])


class RuleTests(unittest.TestCase):
    def test_category_archive_and_worst_criticality(self):
        base = {"name": "r", "criticality": "low", "regex": "x"}
        self.assertEqual((rules.validate(base)["category"], rules.validate(base)["archived"]), ("", False))
        got = rules.validate({**base, "category": " Auth ", "archived": True})
        self.assertEqual((got["category"], got["archived"]), ("Auth", True))
        with self.assertRaises(ValueError):
            rules.validate({**base, "category": "x" * 65})
        self.assertEqual(rules.worst(["low", "critical", "medium"]), "critical")
        self.assertIsNone(rules.worst([]))


if __name__ == "__main__":
    unittest.main()
