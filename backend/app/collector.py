"""Read-only file polling collector; run with python -m backend.app.collector."""

import argparse
import hashlib
import json
import logging
import math
import os
import sqlite3
import time
import warnings
from contextlib import closing
from pathlib import Path

from .database import import_events, initialize_database
from .parser import parse_events
from .runtime import default_database
from .instance_lock import collector_lock
from .linux_database import initialize_linux_database, import_linux_events
from scripts.linux.journal_common import parse_batch as parse_linux_batch


LOG = logging.getLogger(__name__)
CHECKPOINT_SCHEMA = """CREATE TABLE IF NOT EXISTS collector_batches (
    source_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    processed_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (source_path, sha256)
)"""


def initialize_collector(connection: sqlite3.Connection) -> None:
    initialize_database(connection)
    with connection:
        connection.execute(CHECKPOINT_SCHEMA)


def _signature(path: Path) -> tuple:
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def scan_once(connection: sqlite3.Connection, input_dir: Path,
              settle_seconds: float = 1.0, *, source: str = "windows") -> dict[str, int]:
    """Observe files twice, then parse a stable byte snapshot. Never write input.

    Checkpoints are saved only after successful import. A crash between event
    commit and checkpoint commit safely replays through event deduplication.
    Completion still requires the producer's .tmp -> .json rename protocol:
    finite stability checks cannot prove a paused writer has finished.
    """
    if not math.isfinite(settle_seconds) or settle_seconds < 0:
        raise ValueError("Settle seconds must be finite and nonnegative")
    if source not in ("windows", "linux"):
        raise ValueError("Unknown collector source")
    checkpoint_table = "collector_batches" if source == "windows" else "linux_collector_batches"
    input_dir = Path(input_dir)
    totals = dict(processed=0, inserted=0, duplicates=0, skipped=0, errors=0)
    candidates = []
    paths = list(input_dir.iterdir())
    if source == "linux":
        # Exporter reserves one new journal-* directory per batch. Do not recurse
        # into arbitrary folders/symlinks or change Windows scanning behavior.
        for directory in list(paths):
            if directory.name.startswith("journal-") and not directory.is_symlink() and directory.is_dir():
                try:
                    paths.extend(directory.iterdir())
                except OSError as exc:
                    LOG.error("Cannot inspect Linux batch directory %s; retry: %s", directory, exc)
                    totals["errors"] += 1
    for path in sorted(paths):
        try:
            if path.suffix.lower() == ".tmp":
                LOG.info("Skipped incomplete file %s", path)
                totals["skipped"] += 1
                continue
            if path.suffix.lower() != ".json":
                continue
            if path.is_symlink() or not path.is_file():
                LOG.info("Skipped non-regular file %s", path)
                totals["skipped"] += 1
                continue
            candidates.append((path, _signature(path)))
        except OSError as exc:
            LOG.error("Cannot inspect %s; retry next scan: %s", path, exc)
            totals["errors"] += 1
    if candidates:
        time.sleep(settle_seconds)
    for path, signature in candidates:
        try:
            if path.is_symlink() or _signature(path) != signature:
                LOG.info("Skipped changing file %s; retry next scan", path)
                totals["skipped"] += 1
                continue
            raw = path.read_bytes()
            if _signature(path) != signature or len(raw) != signature[2]:
                LOG.info("Skipped file changed during read %s; retry next scan", path)
                totals["skipped"] += 1
                continue
            digest = hashlib.sha256(raw).hexdigest()
            key = (str(path.resolve()), digest)
            if connection.execute(f"SELECT 1 FROM {checkpoint_table} WHERE source_path = ? AND sha256 = ?",
                                  key).fetchone():
                LOG.info("Skipped checkpointed file %s", path)
                totals["skipped"] += 1
                continue
            encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
            data = json.loads(raw.decode(encoding))
            with warnings.catch_warnings(record=True) as notices:
                warnings.simplefilter("always", RuntimeWarning)
                if source == "linux":
                    events = parse_linux_batch(data)
                else:
                    objects = data if isinstance(data, list) else [data]
                    if any(isinstance(item, dict) and ("__CURSOR" in item or
                           item.get("event_source") == "linux_journal") for item in objects):
                        raise ValueError("Linux journal data is not accepted in the Windows input directory")
                    events = parse_events(data)
            for notice in notices:
                LOG.warning("%s: %s", path, notice.message)
            for index, event in enumerate(events):
                event_warnings = event["Warnings"] if source == "windows" else event["warnings"]
                if event_warnings:
                    LOG.warning("%s event %s: %s", path, index, "; ".join(event_warnings))
            result = (import_events(connection, events) if source == "windows" else
                      import_linux_events(connection, events))
            with connection:
                connection.execute(f"INSERT INTO {checkpoint_table} (source_path, sha256) VALUES (?, ?) "
                                   "ON CONFLICT DO NOTHING", key)
            totals["processed"] += 1
            totals["inserted"] += result["inserted"]
            totals["duplicates"] += result["duplicates"]
            LOG.info("Processed " + source + " %s: events=%d inserted=%d duplicates=%d", path, len(events),
                     result["inserted"], result["duplicates"])
        except (OSError, ValueError, sqlite3.Error) as exc:
            LOG.error("Failed %s; source retained for retry: %s", path, exc)
            totals["errors"] += 1
    LOG.info("Scan complete: %s", totals)
    return totals


def main(argv: list[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description="Poll completed PowerShell Sysmon JSON batches on the host")
    cli.add_argument("--input-dir", type=Path, default=Path("C:/AEGIS-Transfer"))
    cli.add_argument("--linux-subdir", type=Path,
                     help="Opt-in journal subdirectory under --input-dir, e.g. kali")
    cli.add_argument("--db", type=Path, default=default_database(),
                     help="SQLite events/checkpoints (default: C:/AEGIS-Runtime/aegis.db)")
    cli.add_argument("--require-existing-db", action="store_true",
                     help="Fail rather than create a new store during production restart")
    cli.add_argument("--once", action="store_true", help="Scan once and exit")
    cli.add_argument("--interval", type=float, default=10.0, help="Seconds between scans (default: 10)")
    args = cli.parse_args(argv)
    if not math.isfinite(args.interval) or args.interval <= 0:
        cli.error("--interval must be finite and greater than zero")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        input_dir, db = args.input_dir.resolve(), args.db.resolve()
        if not input_dir.is_dir():
            raise ValueError(f"Input directory does not exist: {input_dir}")
        if db.is_relative_to(input_dir):
            raise ValueError("Database/checkpoints must be outside the incoming evidence directory")
        if args.require_existing_db and not db.is_file():
            raise ValueError(f"Required existing database is missing: {db}; refusing a new baseline")
        sources = [(input_dir, "windows")]
        if args.linux_subdir is not None:
            linux_dir = (input_dir / args.linux_subdir).resolve()
            if (args.linux_subdir.is_absolute() or linux_dir == input_dir or
                    not linux_dir.is_relative_to(input_dir) or not linux_dir.is_dir()):
                raise ValueError("--linux-subdir must be an existing subdirectory inside --input-dir")
            sources.append((linux_dir, "linux"))
        db.parent.mkdir(parents=True, exist_ok=True)
        LOG.info("PID=%s interval=%ss database/checkpoints=%s sources=%s", os.getpid(),
                 args.interval, db, [(source, str(path)) for path, source in sources])
        location = db.as_uri() + "?mode=rw" if args.require_existing_db else db
        with collector_lock(db) as lock, closing(sqlite3.connect(
                location, uri=args.require_existing_db, timeout=10)) as connection:
            LOG.info("Collector instance lock acquired: %s", lock)
            if args.require_existing_db:
                required = {"events", "collector_batches"}
                if args.linux_subdir is not None:
                    required.update(("linux_events", "linux_collector_batches"))
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not required.issubset(tables):
                    raise ValueError("Existing database lacks required event/checkpoint tables; "
                                     "refusing initialization during production restart")
                if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("Database quick_check failed; preserve database and investigate")
            initialize_collector(connection)
            if args.linux_subdir is not None:
                initialize_linux_database(connection)
            while True:
                errors = 0
                for directory, source in sources:
                    try:
                        totals = scan_once(connection, directory, source=source)
                        errors += totals["errors"]
                    except OSError as exc:
                        LOG.error("Cannot scan %s input directory; retry next scan: %s", source, exc)
                        errors += 1
                if args.once:
                    return 1 if errors else 0
                time.sleep(args.interval)
    except KeyboardInterrupt:
        LOG.info("Collector stopped by Ctrl+C; uncheckpointed files will retry next start")
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        LOG.error("Collector failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
