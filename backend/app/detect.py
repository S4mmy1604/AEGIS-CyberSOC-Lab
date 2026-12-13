"""Structured offline detection CLI; source databases are always opened read-only."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .detection import ENGINE_VERSION
from .detection.catalogue import ATTACK, RULES
from .detection.config import digest, load
from .detection.engine import run
from .detection.events import load_events
from .detection.models import timestamp


def _bound(value):
    if value is None:
        return None
    parsed = timestamp(value)
    if parsed is None:
        raise ValueError("Time bounds require ISO 8601 with explicit UTC offset or Z")
    return parsed


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    catalogue = commands.add_parser("rules", help="List rule metadata and effective tuning")
    catalogue.add_argument("--config", type=Path)
    execute = commands.add_parser("run", help="Read an explicit event store and emit JSON findings")
    execute.add_argument("--events-db", required=True, type=Path)
    execute.add_argument("--config", type=Path)
    execute.add_argument("--since")
    execute.add_argument("--until")
    execute.add_argument("--max-events", type=int, default=100000)
    args = cli.parse_args(argv)
    try:
        config = load(args.config)
        if args.command == "rules":
            print(json.dumps({"schema_version": 1, "engine_version": ENGINE_VERSION, "attack": ATTACK,
                              "rules": {key: dict(spec, tuning=config["rules"][key]) for key, spec in RULES.items()}}, indent=2))
            return 0
        events, source_stats, notices = load_events(args.events_db, since=_bound(args.since), until=_bound(args.until), max_events=args.max_events)
        if source_stats["invalid_rows"]:
            raise ValueError(f"Source integrity/format errors in {source_stats['invalid_rows']} rows: {notices[:5]}; no partial analysis")
        result = run(events, config, correlate=False)
        result["findings"] = [finding.to_dict() for finding in result["findings"]]
        result["statistics"]["source"] = source_stats
        result["config_sha256"] = digest(config)
        result["source_notices"] = notices
        print(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        print(json.dumps({"schema_version": 1, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
