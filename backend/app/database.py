"""Local SQLite storage. CLI: python -m backend.app.database --help.

Source mapping: EventId, Computer (optional), UtcTime (then TimeCreated),
Image, CommandLine, ParentImage, ProcessGuid, ProcessId, User, Message.
source_json retains the entire normalized record. Fingerprints include all
source keys except parser-generated Warnings, with canonical JSON key order.
No source files are written by this module.
"""

import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    event_id INTEGER NOT NULL CHECK (event_id = 1),
    computer TEXT,
    timestamp_utc TEXT,
    image TEXT,
    command_line TEXT,
    parent_image TEXT,
    process_guid TEXT,
    process_id INTEGER CHECK (process_id >= 0),
    username TEXT,
    original_message TEXT,
    ingested_at_utc TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    source_json TEXT NOT NULL
)
"""
TEXT_FIELDS = ("Computer", "UtcTime", "TimeCreated", "Image", "CommandLine",
               "ParentImage", "ProcessGuid", "User", "Message")


def initialize_database(connection: sqlite3.Connection) -> None:
    """Create the schema without deleting existing records."""
    with connection:
        connection.execute(SCHEMA)


def _prepare_event(event: object) -> tuple:
    if not isinstance(event, dict):
        raise ValueError("Each normalized event must be an object")
    if type(event.get("EventId")) is not int or event["EventId"] != 1:
        raise ValueError("EventId must be the integer 1")
    for field in TEXT_FIELDS:
        if event.get(field) is not None and not isinstance(event[field], str):
            raise ValueError(f"{field} must be a string or null")
    pid = event.get("ProcessId")
    if pid is not None and (type(pid) is not int or not 0 <= pid <= 2**63 - 1):
        raise ValueError("ProcessId must be a nonnegative SQLite integer or null")
    source_json = json.dumps(event, sort_keys=True, ensure_ascii=False, allow_nan=False,
                             separators=(",", ":"))
    stable_source = {key: value for key, value in event.items() if key != "Warnings"}
    canonical = json.dumps(stable_source, sort_keys=True, ensure_ascii=False,
                           allow_nan=False, separators=(",", ":"))
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return (event["EventId"], event.get("Computer"),
            event.get("UtcTime") or event.get("TimeCreated"), event.get("Image"),
            event.get("CommandLine"), event.get("ParentImage"), event.get("ProcessGuid"),
            pid, event.get("User"), event.get("Message"),
            datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            fingerprint, source_json)


def import_events(connection: sqlite3.Connection, events: object) -> dict[str, int]:
    """Import one normalized object or array atomically; invalid input rolls back.

    Use a connection with no pending transaction: this function owns the batch
    transaction. Duplicate records are ignored only on fingerprint conflicts.
    """
    if connection.in_transaction:
        raise ValueError("Import requires a connection with no pending transaction")
    if not isinstance(events, (list, dict)):
        raise ValueError("Normalized JSON must be an object or array")
    batch = events if isinstance(events, list) else [events]
    inserted = 0
    with connection:
        for index, event in enumerate(batch):
            try:
                values = _prepare_event(event)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Event at index {index}: {exc}") from exc
            cursor = connection.execute("""
                INSERT INTO events (
                    event_id, computer, timestamp_utc, image, command_line,
                    parent_image, process_guid, process_id, username,
                    original_message, ingested_at_utc, fingerprint, source_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO NOTHING
            """, values)
            inserted += cursor.rowcount
    return {"inserted": inserted, "duplicates": len(batch) - inserted}


def import_json(connection: sqlite3.Connection, input_path: str | Path) -> dict[str, int]:
    """Read normalized UTF-8 JSON without modifying the source file."""
    with Path(input_path).open(encoding="utf-8-sig") as source:
        return import_events(connection, json.load(source))


def backfill_computers(connection: sqlite3.Connection, events: object,
                       *, apply: bool = False) -> dict[str, int]:
    """Enrich legacy rows only on an exact match apart from Computer/Warnings.

    Preview by default. Never insert or delete records, or replace an existing
    identity. Ambiguity and fingerprint conflicts abort the entire operation.
    IDs, original messages and ingestion times remain unchanged.
    """
    if connection.in_transaction:
        raise ValueError("Backfill requires a connection with no pending transaction")
    if not isinstance(events, (dict, list)):
        raise ValueError("Normalized JSON must be an object or array")

    def match_key(event):
        return json.dumps({key: value for key, value in event.items()
                           if key not in ("Computer", "Warnings")},
                          sort_keys=True, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":"))

    identities = {}
    for event in events if isinstance(events, list) else [events]:
        _prepare_event(event)
        computer = event.get("Computer")
        if computer is None or not computer.strip():
            continue
        key = match_key(event)
        if key in identities and identities[key] != computer:
            raise ValueError("Ambiguous endpoint identities for the same legacy content")
        identities[key] = computer

    updated = 0
    # BEGIN IMMEDIATE makes selection and updates one consistent transaction.
    # Preview also takes a transaction, but performs no UPDATE statements.
    with connection:
        connection.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
        candidates = []
        seen = set()
        for row_id, computer, source_json in connection.execute(
                "SELECT id, computer, source_json FROM events"):
            source = json.loads(source_json)
            if computer is not None or source.get("Computer") is not None:
                continue
            key = match_key(source)
            if key not in identities:
                continue
            if key in seen:
                raise ValueError("Multiple legacy rows match the same endpoint source")
            seen.add(key)
            enriched = dict(source, Computer=identities[key])
            values = _prepare_event(enriched)
            fingerprint, enriched_json = values[-2:]
            conflict = connection.execute(
                "SELECT id FROM events WHERE fingerprint = ? AND id != ?",
                (fingerprint, row_id)).fetchone()
            if conflict:
                raise ValueError("Enriched event already exists; backfill would conflict")
            candidates.append((identities[key], fingerprint, enriched_json, row_id))
        if apply:
            connection.executemany("""UPDATE events
                SET computer = ?, fingerprint = ?, source_json = ? WHERE id = ?""", candidates)
            updated = len(candidates)
    return {"matched": len(candidates), "updated": updated}


def count_events(connection: sqlite3.Connection) -> int:
    return connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def recent_events(connection: sqlite3.Connection, limit: int = 10) -> list[dict]:
    """Return newest source timestamps first, with insertion ID breaking ties."""
    if type(limit) is not int or limit < 1:
        raise ValueError("Limit must be a positive integer")
    cursor = connection.execute(
        "SELECT * FROM events ORDER BY timestamp_utc DESC, id DESC LIMIT ?", (limit,))
    columns = [column[0] for column in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def main(argv: list[str] | None = None) -> int:
    from .runtime import default_database

    cli = argparse.ArgumentParser(description="AEGIS local SQLite event storage")
    cli.add_argument("--db", type=Path, default=default_database(),
                     help="Default: C:/AEGIS-Runtime/aegis.db; override explicitly for review stores")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create the events table")
    importer = commands.add_parser("import", help="Import normalized JSON atomically")
    importer.add_argument("input", type=Path, nargs="?",
                          default=Path("data/processed/sysmon_normalized.json"))
    backfill = commands.add_parser("backfill-computer", help="Preview endpoint enrichment of legacy rows")
    backfill.add_argument("input", type=Path, help="Reparsed normalized JSON with Computer")
    backfill.add_argument("--apply", action="store_true", help="Apply updates atomically; default is preview")
    commands.add_parser("count", help="Count stored events")
    recent = commands.add_parser("recent", help="List recent events as JSON")
    recent.add_argument("--limit", type=int, default=10)
    args = cli.parse_args(argv)
    try:
        if args.command in ("import", "backfill-computer") and args.db.resolve() == args.input.resolve():
            raise ValueError("Database and input paths must be different")
        if args.command in ("count", "recent", "backfill-computer") and not args.db.is_file():
            raise ValueError("Database does not exist; run init or import first")
        if args.command in ("init", "import"):
            args.db.parent.mkdir(parents=True, exist_ok=True)
        read_only = args.command in ("count", "recent")
        location = args.db.resolve().as_uri() + "?mode=ro" if read_only else args.db
        with closing(sqlite3.connect(location, uri=read_only)) as connection:
            if args.command in ("init", "import"):
                initialize_database(connection)
            if args.command == "init":
                print(f"Initialized {args.db}")
            elif args.command == "import":
                print(json.dumps(import_json(connection, args.input)))
            elif args.command == "count":
                print(count_events(connection))
            elif args.command == "backfill-computer":
                with args.input.open(encoding="utf-8-sig") as source:
                    print(json.dumps(backfill_computers(connection, json.load(source), apply=args.apply)))
            else:
                print(json.dumps(recent_events(connection, args.limit), indent=2))
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
