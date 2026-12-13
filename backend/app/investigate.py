"""Structured offline Phase 4 CLI: cases, read-only hunting, local IOCs, reports."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .detection.models import SEVERITIES
from .investigation import store, hunting, iocs, reporting
from .investigation.evidence import alert_snapshot


def _edit(parser):
    parser.add_argument("--actor", required=True)
    parser.add_argument("--note", required=True)
    parser.add_argument("--expected-version", type=int, required=True)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--db", type=Path, help="Explicit separate case/IOC store; unnecessary for hunt")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    create = commands.add_parser("create")
    for field in ("title", "owner", "actor"):
        create.add_argument("--" + field, required=True)
    create.add_argument("--severity", choices=SEVERITIES, default="Medium")
    create.add_argument("--priority", choices=store.PRIORITIES, default="P3")
    create.add_argument("--evidence-label", choices=store.LABELS, required=True)
    listing = commands.add_parser("list")
    for field in ("status", "owner", "severity", "classification"):
        listing.add_argument("--" + field)
    listing.add_argument("--limit", type=int, default=100); listing.add_argument("--offset", type=int, default=0)
    for name in ("get", "timeline", "update", "link-alert", "entry", "bookmark", "related", "report"):
        parser = commands.add_parser(name)
        parser.add_argument("case_id")
        if name in {"update", "link-alert", "entry", "bookmark"}:
            _edit(parser)
        if name == "update":
            for field in ("title", "owner", "severity", "priority", "status", "classification", "resolution"):
                parser.add_argument("--" + field)
        elif name == "link-alert":
            parser.add_argument("--alerts-db", type=Path, required=True)
            parser.add_argument("--alert-id", type=int, required=True)
        elif name == "entry":
            parser.add_argument("--kind", choices=store.ENTRY_KINDS, required=True)
            parser.add_argument("--body", required=True)
        elif name == "bookmark":
            parser.add_argument("--events-db", type=Path, required=True)
            parser.add_argument("--source", choices=("windows_sysmon", "linux_journal"), required=True)
            parser.add_argument("--fingerprint", required=True)
        elif name == "related":
            parser.add_argument("--alerts-db", type=Path, required=True)
            parser.add_argument("--min-reasons", type=int, default=1)
            parser.add_argument("--limit", type=int, default=100); parser.add_argument("--offset", type=int, default=0)
        elif name == "report":
            parser.add_argument("--output-dir", type=Path, required=True)
    hunt = commands.add_parser("hunt")
    hunt.add_argument("--events-db", type=Path, required=True)
    hunt.add_argument("--filters", type=Path, help="Local JSON object of search filters; explicit flags override")
    for field in ("source", "endpoint", "account", "ip", "process", "command-line", "hash", "fingerprint", "event-type", "since", "until"):
        hunt.add_argument("--" + field)
    for field in ("limit", "offset", "max-events"):
        hunt.add_argument("--" + field, type=int)
    importer = commands.add_parser("ioc-import")
    importer.add_argument("input", type=Path); importer.add_argument("--actor", required=True)
    listing_ioc = commands.add_parser("ioc-list")
    listing_ioc.add_argument("--kind"); listing_ioc.add_argument("--value"); listing_ioc.add_argument("--active-at")
    listing_ioc.add_argument("--min-confidence", type=int, default=0)
    listing_ioc.add_argument("--limit", type=int, default=100); listing_ioc.add_argument("--offset", type=int, default=0)
    matching = commands.add_parser("ioc-match")
    matching.add_argument("--events-db", type=Path, required=True); matching.add_argument("--as-of")
    matching.add_argument("--min-confidence", type=int, default=0)
    matching.add_argument("--limit", type=int, default=100); matching.add_argument("--offset", type=int, default=0)
    args = cli.parse_args(argv)
    if args.command != "hunt" and args.db is None:
        cli.error("--db must name a separate case store")
    try:
        if args.command == "hunt":
            values = {}
            if args.filters:
                values = json.loads(args.filters.read_text(encoding="utf-8-sig"))
                if not isinstance(values, dict):
                    raise ValueError("Hunt filter file must contain an object")
            allowed = {"source", "endpoint", "account", "ip", "process", "command_line", "hash", "fingerprint", "event_type", "since", "until", "limit", "offset", "max_events"}
            if set(values) - allowed:
                raise ValueError("Unknown hunt filter fields")
            values.update({key: value for key, value in vars(args).items() if key in allowed and value is not None})
            result = hunting.search(args.events_db, **values)
        else:
            snapshot = alert_snapshot(args.alerts_db, args.alert_id) if args.command == "link-alert" else None
            event = None
            if args.command == "bookmark":
                found = hunting.search(args.events_db, source=args.source, fingerprint=args.fingerprint, limit=2)
                if found["total"] != 1:
                    raise ValueError("Bookmark requires one exact verified source identity")
                event = found["events"][0].copy(); event.pop("event_type")
            writable = args.command in {"init", "create", "update", "link-alert", "entry", "bookmark", "ioc-import"}
            sources = [getattr(args, key) for key in ("events_db", "alerts_db", "input") if getattr(args, key, None) is not None]
            with store.open_store(args.db, writable=writable, create=args.command == "init", sources=sources) as connection:
                edit = {key: getattr(args, key) for key in ("expected_version", "actor", "note") if hasattr(args, key)}
                if args.command == "init":
                    result = {"schema_version": 1, "initialized": str(args.db.resolve())}
                elif args.command == "create":
                    result = store.create_case(connection, **{key: getattr(args, key) for key in ("title", "owner", "actor", "severity", "priority", "evidence_label")})
                elif args.command == "list":
                    result = {"schema_version": 1, "cases": store.list_cases(connection, **{key: getattr(args, key) for key in ("status", "owner", "severity", "classification", "limit", "offset")})}
                elif args.command == "get":
                    result = store.get_case(connection, args.case_id)
                elif args.command == "update":
                    changes = {key: getattr(args, key) for key in ("title", "owner", "severity", "priority", "status", "classification", "resolution") if getattr(args, key) is not None}
                    result = store.update_case(connection, args.case_id, changes, **edit)
                elif args.command == "link-alert":
                    result = store.link_alert(connection, args.case_id, snapshot, **edit)
                elif args.command == "entry":
                    result = store.add_entry(connection, args.case_id, args.kind, args.body, **edit)
                elif args.command == "bookmark":
                    result = store.bookmark(connection, args.case_id, event, args.events_db, **edit)
                elif args.command == "timeline":
                    result = reporting.timeline(store.get_case(connection, args.case_id))
                elif args.command == "related":
                    result = reporting.related_alerts(store.get_case(connection, args.case_id), args.alerts_db, min_reasons=args.min_reasons, limit=args.limit, offset=args.offset)
                elif args.command == "report":
                    result = reporting.export_report(connection, args.case_id, args.output_dir)
                elif args.command == "ioc-import":
                    data = json.loads(args.input.read_text(encoding="utf-8-sig"))
                    result = {"schema_version": 1, **iocs.import_iocs(connection, data, args.actor)}
                elif args.command == "ioc-list":
                    result = iocs.list_iocs(connection, kind=args.kind, value=args.value, active_at=args.active_at, min_confidence=args.min_confidence, limit=args.limit, offset=args.offset)
                else:
                    result = iocs.match(connection, args.events_db, as_of=args.as_of, min_confidence=args.min_confidence, limit=args.limit, offset=args.offset)
        print(json.dumps(result, ensure_ascii=True, allow_nan=False, indent=2))
        return 0
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        print(json.dumps({"schema_version": 1, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
