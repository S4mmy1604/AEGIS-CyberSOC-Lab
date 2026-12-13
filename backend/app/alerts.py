"""Structured local alert retrieval, execution history and audited lifecycle CLI."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from . import alert_store as store
from .detection.models import SEVERITIES


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--db", type=Path, required=True, help="Separate alerts SQLite path (never the runtime event DB)")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    search = commands.add_parser("list")
    search.add_argument("--severity", choices=SEVERITIES)
    search.add_argument("--status", choices=store.STATES)
    search.add_argument("--rule-id")
    search.add_argument("--hostname")
    search.add_argument("--account")
    search.add_argument("--source", choices=("windows_sysmon", "linux_journal"))
    search.add_argument("--since")
    search.add_argument("--until")
    search.add_argument("--query")
    search.add_argument("--limit", type=int, default=100)
    search.add_argument("--offset", type=int, default=0)
    get = commands.add_parser("get")
    get.add_argument("id", type=int)
    change = commands.add_parser("transition")
    change.add_argument("id", type=int)
    change.add_argument("--to", required=True, choices=store.STATES)
    change.add_argument("--actor", required=True)
    change.add_argument("--note", required=True)
    change.add_argument("--expected-version", required=True, type=int)
    runs = commands.add_parser("runs")
    runs.add_argument("--limit", type=int, default=20)
    execution = commands.add_parser("run")
    execution.add_argument("id")
    args = cli.parse_args(argv)
    try:
        if args.command != "init" and not args.db.is_file():
            raise ValueError("Alert database does not exist; initialize or run detection first")
        writable = args.command in {"init", "transition"}
        with store.open_store(args.db, writable=writable) as connection:
            if args.command == "init":
                result = {"schema_version": 1, "initialized": str(args.db.resolve())}
            elif args.command == "list":
                values = vars(args).copy()
                values.pop("db"); values.pop("command")
                result = {"schema_version": 1, "alerts": store.list_alerts(connection, **values)}
            elif args.command == "get":
                result = store.get_alert(connection, args.id)
            elif args.command == "transition":
                result = store.transition(connection, args.id, args.to, actor=args.actor, note=args.note,
                                          expected_version=args.expected_version)
            elif args.command == "runs":
                result = {"schema_version": 1, "runs": store.list_runs(connection, args.limit)}
            else:
                result = store.get_run(connection, args.id)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        print(json.dumps({"schema_version": 1, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
