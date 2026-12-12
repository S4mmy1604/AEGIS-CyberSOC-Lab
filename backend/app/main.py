"""Run with python -m backend.app.main INPUT.json OUTPUT.json."""

import argparse
import json
import sys
from pathlib import Path

if __package__:
    from .parser import load_events
else:
    from parser import load_events


def main(argv: list[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description="Parse PowerShell Sysmon Event ID 1 JSON")
    cli.add_argument("input", type=Path, help="PowerShell-exported JSON file")
    cli.add_argument("output", type=Path, help="Destination JSON array")
    args = cli.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            raise ValueError("Input and output paths must be different")
        events = load_events(args.input)
        args.output.write_text(json.dumps(events, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {len(events)} event(s) to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
