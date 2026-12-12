"""Additive journal storage, isolated from Windows events and checkpoints."""

import hashlib
import sqlite3
from datetime import datetime, timezone

from scripts.linux.journal_common import canonical, normalize_record


SCHEMA = """CREATE TABLE IF NOT EXISTS linux_events (
    id INTEGER PRIMARY KEY,
    event_source TEXT NOT NULL CHECK(event_source = 'linux_journal'),
    hostname TEXT, timestamp_utc TEXT, category TEXT NOT NULL, message TEXT,
    journal_cursor TEXT NOT NULL, machine_id TEXT, boot_id TEXT,
    systemd_unit TEXT, syslog_identifier TEXT,
    original_json TEXT NOT NULL, ingested_at_utc TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE
)"""
CHECKPOINT_SCHEMA = """CREATE TABLE IF NOT EXISTS linux_collector_batches (
    source_path TEXT NOT NULL, sha256 TEXT NOT NULL,
    processed_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY(source_path, sha256)
)"""


def initialize_linux_database(connection: sqlite3.Connection):
    with connection:
        connection.execute(SCHEMA)
        connection.execute(CHECKPOINT_SCHEMA)


def import_linux_events(connection: sqlite3.Connection, events: list[dict]):
    if connection.in_transaction:
        raise ValueError("Linux import requires no pending transaction")
    if not isinstance(events, list):
        raise ValueError("Expected a list of normalized Linux records")
    inserted = 0
    with connection:
        for event in events:
            if not isinstance(event, dict) or "original_json" not in event:
                raise ValueError("Expected normalized Linux event with original_json")
            normalized = normalize_record(event["original_json"])
            if event != normalized:
                raise ValueError("Normalized Linux event differs from its original source")
            source_json = canonical(normalized["original_json"])
            identity = [normalized[key] for key in
                        ("event_source", "machine_id", "hostname", "boot_id", "journal_cursor")]
            fingerprint = hashlib.sha256(canonical(identity).encode("utf-8")).hexdigest()
            existing = connection.execute(
                "SELECT original_json FROM linux_events WHERE fingerprint = ?", (fingerprint,)).fetchone()
            if existing:
                if existing[0] != source_json:
                    raise ValueError("Conflicting journal data for the same cursor/endpoint/boot")
                continue
            columns = ("event_source", "hostname", "timestamp_utc", "category", "message",
                       "journal_cursor", "machine_id", "boot_id", "systemd_unit", "syslog_identifier")
            connection.execute("""INSERT INTO linux_events (
                event_source, hostname, timestamp_utc, category, message, journal_cursor,
                machine_id, boot_id, systemd_unit, syslog_identifier, original_json,
                ingested_at_utc, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                tuple(normalized[key] for key in columns) + (source_json,
                datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), fingerprint))
            inserted += 1
    return {"inserted": inserted, "duplicates": len(events) - inserted}
