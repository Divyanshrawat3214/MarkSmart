"""One-way, non-destructive SQLite -> PostgreSQL data migration.

Usage:
  DATABASE_URL='postgresql://...' python migrate_sqlite_to_postgres.py
  DATABASE_URL='postgresql://...' python migrate_sqlite_to_postgres.py --source /path/to/marksmart.db --dry-run

The source SQLite file is never modified or deleted. Conflicting destination rows are
left unchanged; inspect counts and application behavior before switching production.
"""
import argparse
import os
import sqlite3
import sys

import psycopg2
from psycopg2 import sql
from database import init_database

TABLES = ("users", "students", "attendance", "feedback")


def migrate(source_path, dsn, dry_run=False):
    if not os.path.isfile(source_path):
        raise FileNotFoundError("SQLite source database does not exist")
    source = sqlite3.connect(f"file:{os.path.abspath(source_path)}?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    target = psycopg2.connect(dsn, connect_timeout=10)
    counts = {}
    try:
        with target:
            with target.cursor() as cursor:
                for table in TABLES:
                    rows = source.execute(f"SELECT * FROM {table}").fetchall()
                    columns = [item[0] for item in source.execute(f"SELECT * FROM {table} LIMIT 0").description]
                    counts[table] = len(rows)
                    if dry_run or not rows:
                        continue
                    statement = sql.SQL("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT DO NOTHING").format(
                        sql.Identifier(table),
                        sql.SQL(", ").join(map(sql.Identifier, columns)),
                        sql.SQL(", ").join(sql.Placeholder() for _ in columns),
                    )
                    cursor.executemany(statement.as_string(target), [tuple(row[column] for column in columns) for row in rows])
                if not dry_run:
                    for table in ("users", "attendance", "feedback"):
                        cursor.execute(
                            "SELECT setval(pg_get_serial_sequence(%s, 'id'), "
                            "COALESCE((SELECT MAX(id) FROM " + table + "), 1), "
                            "(SELECT MAX(id) IS NOT NULL FROM " + table + "))",
                            (table,),
                        )
        return counts
    finally:
        source.close()
        target.close()


def main():
    parser = argparse.ArgumentParser(description="Copy MarkSmart SQLite records to PostgreSQL without deleting source data.")
    parser.add_argument("--source", default=os.path.join(os.path.dirname(__file__), "data", "marksmart.db"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn.startswith(("postgres://", "postgresql://")):
        parser.error("Set DATABASE_URL to a PostgreSQL connection URL")
    try:
        if not args.dry_run:
            init_database()
        counts = migrate(args.source, dsn, args.dry_run)
        print(("Dry-run source row counts: " if args.dry_run else "Rows examined (conflicts skipped): ") + str(counts))
        print("Source SQLite database was not modified.")
    except Exception as exc:
        print("Migration failed: " + type(exc).__name__, file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
