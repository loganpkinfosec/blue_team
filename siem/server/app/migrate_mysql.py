"""One-off copy of an existing MySQL SIEM database into MongoDB.

Needs PyMySQL, which the app itself no longer uses. See "Migrating from MySQL"
in the README. Refuses to run if MongoDB already holds data.

SQL rules cannot be translated. They are copied disabled, with the old SQL kept
in the description, and need their pipeline rewritten by hand.
"""

import json
import os

import pymysql

from . import db, ingest

# table -> JSON columns
TABLES = {
    "webhooks": (),
    "logs": ("payload",),
    "alert_rules": ("mitre_tactics", "mitre_techniques"),
    "alerts": ("mitre_tactics", "mitre_techniques", "sample"),
    "saved_queries": ("sources",),
}
BOOLEANS = ("enabled", "email_enabled", "acknowledged")
NEVER_MATCHES = '[{"$match": {"rewrite_me": true}}]'


def convert(table, row, json_columns):
    row["_id"] = row.pop("id")
    for column in json_columns:
        if isinstance(row[column], str):
            row[column] = json.loads(row[column], parse_int=ingest.parse_int)
    for column in BOOLEANS:
        if column in row:
            row[column] = bool(row[column])
    if table == "logs":
        payload = json.dumps(row["payload"], separators=(",", ":"), ensure_ascii=False)
        row["text"] = f"{row['source_ip']} {payload}"
    if table == "alert_rules":
        sql = row.pop("sql_query")
        row["pipeline"] = None
        if sql:
            row["pipeline"] = NEVER_MATCHES
            row["enabled"] = False
            row["description"] = f"{row['description']} [Migrated SQL rule, rewrite as a pipeline: {sql}]".strip()
    if table == "alerts" and row["trigger_type"] == "sql":
        row["trigger_type"] = "pipeline"
    return row


def main():
    conn = pymysql.connect(
        host=os.environ.get("MYSQL_HOST", "mysql"), user=os.environ.get("MYSQL_USER", "siem"),
        password=os.environ["MYSQL_PASSWORD"], database=os.environ.get("MYSQL_DATABASE", "siem"),
        charset="utf8mb4", init_command="SET time_zone = '+00:00'",
        cursorclass=pymysql.cursors.SSDictCursor,          # streams; logs may not fit in memory
    )
    for table in TABLES:
        if db.rw[table].estimated_document_count():
            raise SystemExit(f"MongoDB collection {table} is not empty; refusing to migrate into it")
    db.ensure_indexes()
    for table, json_columns in TABLES.items():
        copied = last = 0
        with conn.cursor() as cur:
            cur.execute(f"SELECT * FROM {table} ORDER BY id")
            while batch := cur.fetchmany(1000):
                docs = [convert(table, row, json_columns) for row in batch]
                db.rw[table].insert_many(docs)
                copied, last = copied + len(docs), docs[-1]["_id"]
        db.rw.counters.update_one({"_id": table}, {"$set": {"seq": last}}, upsert=True)
        print(f"{table}: {copied} copied")


if __name__ == "__main__":
    main()
