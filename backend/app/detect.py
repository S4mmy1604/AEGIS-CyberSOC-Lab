"""Structured offline detection CLI; source databases are always opened read-only."""

import argparse
import json
import sys
from contextlib import nullcontext
from pathlib import Path

from .detection import ENGINE_VERSION
from .detection.catalogue import ATTACK, ATTACK_RELEASE, RULES
from .detection.config import digest, load
from .detection.engine import run
from .detection.events import load_events
from .detection.models import timestamp
from . import alert_store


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
    execute.add_argument("--alerts-db", type=Path, help="Explicit separate alert store; omit for read-only analysis")
    execute.add_argument("--no-correlation", action="store_true", help="Execute only Phase 2 base/sequence rules")
    execute.add_argument("--since")
    execute.add_argument("--until")
    execute.add_argument("--max-events", type=int, default=100000)
    args = cli.parse_args(argv)
    run_id = None
    try:
        config = load(args.config)
        if args.command == "rules":
            print(json.dumps({"schema_version": 1, "engine_version": ENGINE_VERSION, "attack_release": ATTACK_RELEASE, "attack": ATTACK,
                              "rules": {key: dict(spec, tuning=config["rules"][key]) for key, spec in RULES.items()}}, indent=2))
            return 0
        since, until = _bound(args.since), _bound(args.until)
        context = (alert_store.open_store(args.alerts_db, source=args.events_db, writable=True)
                   if args.alerts_db is not None else nullcontext(None))
        with context as store:
            run_id = (alert_store.start_run(store, args.events_db, config,
                      {"since": args.since, "until": args.until, "max_events": args.max_events, "correlate": not args.no_correlation})
                      if store is not None else None)
            source_stats = None
            try:
                events, source_stats, notices = load_events(args.events_db, since=since, until=until, max_events=args.max_events)
                if source_stats["invalid_rows"]:
                    raise ValueError(f"Source integrity/format errors in {source_stats['invalid_rows']} rows: {notices[:5]}; no partial analysis")
                result = run(events, config, correlate=not args.no_correlation)
                result["statistics"]["source"] = source_stats
                result["run_id"] = run_id
                if store is not None:
                    result["persistence"] = alert_store.complete_run(store, run_id, result["findings"], result["statistics"])
                result["findings"] = [finding.to_dict() for finding in result["findings"]]
            except BaseException as exc:
                # An interrupt/output error after an atomic commit must not turn
                # a completed execution into a failed or partially written one.
                status = store.execute("SELECT status FROM detection_runs WHERE id=?", (run_id,)).fetchone() if store is not None else None
                if status == ("running",):
                    alert_store.fail_run(store, run_id, type(exc).__name__ + ": " + str(exc),
                                         {"source": source_stats} if source_stats is not None else {})
                raise
        result["config_sha256"] = digest(config)
        result["source_notices"] = notices
        # JSON escapes preserve Unicode on Windows consoles/pipes with legacy encodings.
        print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
        return 0
    except KeyboardInterrupt:
        print(json.dumps({"schema_version": 1, "run_id": run_id, "error": "Detection interrupted; inspect execution history before rerunning"}), file=sys.stderr)
        return 130
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "run_id": run_id, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
