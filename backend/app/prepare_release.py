"""Stage a complete, hashed Linux script release; never replace deployed files."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


FILES = ("export-journal.py", "journal_common.py", "manage-journal.py")


def create_release(source: Path, destination: Path, commit: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Release requires a full Git source commit")
    contents = {name: (source / "scripts/linux" / name).read_bytes() for name in FILES}
    manifest = {"version": 1, "source_commit": commit,
                "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}}
    destination.mkdir(parents=True, exist_ok=False)
    for name, data in contents.items():
        with (destination / name).open("xb") as stream:
            stream.write(data)
    with (destination / "release.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return manifest


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--destination", required=True, type=Path,
                     help="New release directory, e.g. C:/AEGIS-Transfer/kali/.aegis-releases/COMMIT")
    args = cli.parse_args(argv)
    source = Path(__file__).resolve().parents[2]
    try:
        status = subprocess.run(["git", "status", "--porcelain"], cwd=source,
                                capture_output=True, text=True, check=True)
        if status.stdout.strip():
            raise ValueError("Commit source changes before preparing a release; working tree must be clean")
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=source,
                                capture_output=True, text=True, check=True).stdout.strip()
        print(json.dumps(create_release(source, args.destination, commit), indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Release preparation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
