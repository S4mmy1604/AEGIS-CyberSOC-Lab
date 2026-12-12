"""Read-only Phase 1 integrity, event-count and checkpoint verification."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .runtime import default_database


TABLES = ("events", "linux_events", "collector_batches", "linux_collector_batches")


def snapshot(database: Path) -> dict:
    with closing(sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.execute("BEGIN")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(TABLES).issubset(tables):
            raise ValueError("Required Windows/Linux event or collector checkpoint tables missing")
        integrity = [row[0] for row in connection.execute("PRAGMA integrity_check")]
        return {
            "database": str(Path(database).resolve()),
            "inspected_at_utc": datetime.now(timezone.utc).isoformat(),
            "integrity": integrity,
            "counts": {table: connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] for table in TABLES},
            "max_ids": {table: connection.execute("SELECT MAX(id) FROM " + table).fetchone()[0]
                        for table in ("events", "linux_events")},
            "duplicate_fingerprints": {table: connection.execute(
                "SELECT COUNT(*) FROM (SELECT fingerprint FROM " + table +
                " GROUP BY fingerprint HAVING COUNT(*) > 1)").fetchone()[0]
                for table in ("events", "linux_events")},
            "linux_categories": dict(connection.execute("SELECT category, COUNT(*) FROM linux_events GROUP BY category")),
        }


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--db", type=Path, default=default_database())
    args = cli.parse_args(argv)
    try:
        result = snapshot(args.db)
        print(json.dumps(result, indent=2))
        return 0 if result["integrity"] == ["ok"] else 1
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Read-only verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
