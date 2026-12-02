#!/usr/bin/env python3
"""Case-type reports: Python 3 / PyMongo port of the mongosh queries.

Install:  pip install "pymongo[srv]"
Run:      python3 case_report.py
          python3 case_report.py --since 2026-01-01   # time window for query 2
"""
import argparse
from datetime import datetime, timezone

from pymongo import MongoClient

MONGODB_URI = "mongodb+srv://intake:7fwWBgttSygGeQ3p@production.jsqox.mongodb.net/?retryWrites=true&w=majority"

# Sent to the server in the connection handshake (shows up in logs/currentOp as appName).
APP_NAME = "python3"


def print_rows(title, rows, key_label, count_field):
    print(f"\n== {title} ==")
    if not rows:
        print("  (no results)")
        return
    width = max(len(str(r["_id"])) for r in rows)
    width = max(width, len(key_label))
    print(f"  {key_label:<{width}}  {count_field}")
    for r in rows:
        print(f"  {str(r['_id']):<{width}}  {r[count_field]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--since",
        help="Only count finalized cases with date_created >= this date (YYYY-MM-DD) in query 2",
    )
    args = parser.parse_args()

    client = MongoClient(MONGODB_URI, appname=APP_NAME)

    # ---- caseWorkflow ----
    case_wf = client["caseWorkflow"]

    # 1. Real case type names
    case_types = case_wf.finalized.distinct("caseType")
    print("== 1. Distinct caseType values in caseWorkflow.finalized ==")
    for ct in sorted(case_types, key=lambda v: (v is None, str(v))):
        print(f"  {ct!r}")

    # 2. VAWA vs everything else
    pipeline = []
    if args.since:
        since = datetime.strptime(args.since, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        pipeline.append({"$match": {"date_created": {"$gte": since}}})
    pipeline.append(
        {
            "$group": {
                "_id": {
                    "$cond": [
                        {
                            "$regexMatch": {
                                "input": {"$ifNull": ["$caseType", ""]},
                                "regex": "vawa",
                                "options": "i",
                            }
                        },
                        "VAWA",
                        "Other",
                    ]
                },
                "cases": {"$sum": 1},
            }
        }
    )
    title = "2. VAWA vs Other" + (f" (since {args.since})" if args.since else "")
    print_rows(title, list(case_wf.finalized.aggregate(pipeline)), "group", "cases")

    # 3. Full breakdown by case type
    rows = list(
        case_wf.finalized.aggregate(
            [
                {"$group": {"_id": "$caseType", "cases": {"$sum": 1}}},
                {"$sort": {"cases": -1}},
            ]
        )
    )
    print_rows("3. Finalized cases by caseType", rows, "caseType", "cases")

    # ---- meneses_db ----
    meneses = client["meneses_db"]

    # 4. Signed clients by case type
    rows = list(
        meneses.clients.aggregate(
            [
                {"$match": {"deletedAt": None}},
                {
                    "$lookup": {
                        "from": "case_types",
                        "localField": "caseTypeId",
                        "foreignField": "_id",
                        "as": "ct",
                    }
                },
                {
                    "$group": {
                        "_id": {
                            "$ifNull": [{"$arrayElemAt": ["$ct.name", 0]}, "(no case type)"]
                        },
                        "clients": {"$sum": 1},
                    }
                },
                {"$sort": {"clients": -1}},
            ]
        )
    )
    print_rows("4. Signed clients by case type (meneses_db)", rows, "case type", "clients")

    client.close()


if __name__ == "__main__":
    main()
