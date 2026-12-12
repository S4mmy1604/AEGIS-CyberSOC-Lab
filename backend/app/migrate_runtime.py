"""Verified SQLite backup/cutover tools; never replace an existing destination."""

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
import uuid
from contextlib import closing
from pathlib import Path


def inspect_database(connection: sqlite3.Connection) -> dict:
    integrity = [row[0] for row in connection.execute("PRAGMA integrity_check")]
    if integrity != ["ok"] or connection.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError(f"Database integrity verification failed: {integrity}")
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "events" not in tables:
        raise ValueError("Source has no events table")
    digest = hashlib.sha256()
    for statement in connection.iterdump():
        digest.update(statement.encode("utf-8"))
        digest.update(b"\n")
    return {
        "events": connection.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        "collector_checkpoints": (connection.execute("SELECT COUNT(*) FROM collector_batches").fetchone()[0]
                                  if "collector_batches" in tables else 0),
        "has_collector_table": "collector_batches" in tables,
        "logical_sha256": digest.hexdigest(), "integrity": "ok",
    }


def migrate_database(source: str | Path, destination: str | Path,
                     expected_events: int | None = None, timeout: float = 10.0) -> dict:
    """Hold a writer reservation, backup all committed data, verify, publish.

    Idle/read-only connections are supported; an active writer must release its
    transaction within timeout. A separate read connection uses SQLite backup,
    including committed WAL pages. Never manually copy/checkpoint/remove WAL.
    The original is not updated. Stop legacy writers before operational cutover;
    a writer can resume against the old path after this function returns.
    """
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if source == destination or (destination.exists() and os.path.samefile(source, destination)):
        raise ValueError("Source and destination must differ")
    if destination.exists():
        raise FileExistsError(f"Refusing to overwrite destination: {destination}")
    if not source.is_file():
        raise FileNotFoundError(f"Source database missing: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.with_name(destination.name + '.migration-' + uuid.uuid4().hex + '.tmp')
    with closing(sqlite3.connect(source.as_uri() + '?mode=rw', uri=True, timeout=timeout)) as guard:
        guard.execute("BEGIN IMMEDIATE")
        try:
            before = inspect_database(guard)
            if expected_events is not None and before["events"] != expected_events:
                raise ValueError(f"Expected {expected_events} events; source has {before['events']}")
            # Exclusive staging creation; no existing database is opened for output.
            with staging.open("xb"):
                pass
            with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True, timeout=timeout)) as reader:
                with closing(sqlite3.connect(staging)) as target:
                    deadline = time.monotonic() + timeout

                    def progress(status, remaining, total):
                        if time.monotonic() > deadline:
                            raise TimeoutError("SQLite backup timed out; staging retained, source unchanged")

                    reader.backup(target, pages=128, progress=progress, sleep=0.05)
                    # Final standalone image; this modifies only the new copy.
                    target.execute("PRAGMA journal_mode=DELETE")
                    copied = inspect_database(target)
                    if before != copied:
                        raise ValueError("Backup does not exactly match source, including checkpoint state")
            # Atomic publication with no-replace semantics (NTFS supports hard links).
            # Existing destination wins a race; it is never replaced.
            os.link(staging, destination)
            staging.unlink()  # Our own temporary copy only, never source/evidence.
            return dict(copied, source=str(source), destination=str(destination))
        finally:
            guard.rollback()


def verify_pair(source: str | Path, destination: str | Path) -> dict:
    """Read-only freshness check: stop both collectors before calling."""
    reports = []
    for path in (source, destination):
        with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as connection:
            connection.execute("BEGIN")
            reports.append(inspect_database(connection))
    if reports[0] != reports[1]:
        raise ValueError("Databases differ: do not cut over. Preserve both and reconcile changes first.")
    return dict(reports[0], identical=True)


def main(argv: list[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", type=Path, required=True)
    cli.add_argument("--destination", type=Path, required=True)
    cli.add_argument("--expected-events", type=int)
    cli.add_argument("--verify-only", action="store_true", help="Read-only comparison; no backup created")
    args = cli.parse_args(argv)
    try:
        report = (verify_pair(args.source, args.destination) if args.verify_only else
                  migrate_database(args.source, args.destination, args.expected_events))
        if args.expected_events is not None and report["events"] != args.expected_events:
            raise ValueError("Event count does not match expectation")
        print(json.dumps(report, indent=2))
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Migration failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
