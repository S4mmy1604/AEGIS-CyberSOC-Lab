#!/usr/bin/env python3
"""Manual bounded journal export. Copy journal_common.py alongside this file."""

import argparse
import contextlib
import hashlib
import json
import logging
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path

try:
    from journal_common import FILTER_VERSION, canonical, category, selection_summary, validate_record
except ModuleNotFoundError:
    from scripts.linux.journal_common import FILTER_VERSION, canonical, category, selection_summary, validate_record


LOG = logging.getLogger("aegis.journal_export")
JOURNAL_SCOPE = "all-accessible"


def read_journal(options):
    # No --system/--user restriction: sudo can be in accessible user journals.
    # --all preserves field values; it does not select journal scope.
    result = subprocess.run(["journalctl", "--no-pager", "--output=json", "--all", *options],
                            capture_output=True, text=True, encoding="utf-8", timeout=60, check=True)
    if result.stderr.strip():
        raise ValueError("journalctl reported a warning/error: " + result.stderr.strip())
    records = []
    # JSON Lines uses LF, not Unicode separators that may occur inside MESSAGE.
    for line in result.stdout.split("\n"):
        if not line.strip():
            continue
        record = json.loads(line)
        validate_record(record)
        records.append(record)
    return records


def record_hash(record):
    return hashlib.sha256(canonical(record).encode("utf-8")).hexdigest()


def assert_anchor(state, reader):
    records = reader(["--cursor=" + state["cursor"], "--lines=+1"])
    if (len(records) != 1 or records[0]["__CURSOR"] != state["cursor"] or
            record_hash(records[0]) != state["anchor_sha256"]):
        raise ValueError("Journal continuity lost: saved cursor missing/changed. Preserve checkpoint; reconcile journal gap before a new baseline.")


def publish_no_replace(temporary, final):
    # Called only inside the exclusively mkdir-reserved directory for this batch.
    # A concurrent exporter cannot reuse that namespace, including UUID collisions.
    # This avoids unsupported renameat2 flags/hardlinks on vboxsf.
    if Path(temporary).parent != Path(final).parent:
        raise ValueError("Publication must be a same-directory rename")
    if os.path.lexists(final):
        raise FileExistsError(f"Refusing existing completed batch: {final}")
    os.rename(temporary, final)


def write_new(path, content):
    with Path(path).open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(content + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def validate_checkpoint_access(path):
    """Refuse implicit ownership changes; use the established exporter account."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Checkpoint must not be a symlink")
    if path.exists() and os.name == "posix":
        info = path.stat()
        if info.st_uid != os.geteuid():
            raise ValueError("Checkpoint owner differs from effective user; use the established "
                             "exporter account (sudo for the existing root-owned Kali checkpoint)")
        if info.st_mode & 0o022:
            raise ValueError("Checkpoint is group/world writable; review permissions before export")


def save_checkpoint(path, state):
    validate_checkpoint_access(path)
    previous = path.stat() if path.exists() else None
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
        if os.name == "posix" and previous:
            os.fchmod(stream.fileno(), stat.S_IMODE(previous.st_mode))
            current = os.fstat(stream.fileno())
            if (current.st_uid, current.st_gid) != (previous.st_uid, previous.st_gid):
                os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
        stream.write(canonical(state) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)  # Only the exporter's own local state is replaced.
    if os.name == "posix":
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


@contextlib.contextmanager
def checkpoint_lock(path):
    with Path(str(path) + ".lock").open("a+b") as stream:
        if os.name == "posix":
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            stream.seek(0)
            stream.write(b"0")
            stream.flush()
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        yield


def read_window(output, checkpoint, machine_id, initial_lines, batch_size, reader):
    """Select the exact export page without creating/changing local state."""
    state = None
    if checkpoint.exists():
        state = json.loads(checkpoint.read_text(encoding="utf-8"))
        if (not isinstance(state, dict) or state.get("version") != 1 or
                state.get("filter_version") != FILTER_VERSION or state.get("machine_id") != machine_id or
                state.get("output_dir") != str(output) or not isinstance(state.get("cursor"), str) or
                not state["cursor"] or not isinstance(state.get("anchor_sha256"), str)):
            raise ValueError("Invalid/mismatched checkpoint; refusing automatic reset")
        previous_scope = state.get("journal_scope", "system")
        if previous_scope not in ("system", JOURNAL_SCOPE):
            raise ValueError("Unsupported checkpoint journal scope; refusing transition")
        assert_anchor(state, reader)
        if previous_scope == "system":
            LOG.warning("Legacy system-only checkpoint verified in all-accessible journals. "
                        "Resuming strictly AFTER its existing cursor; previously excluded "
                        "records at/before that cursor remain UNASSESSED. No rewind or replay.")
        records = reader(["--after-cursor=" + state["cursor"], "--lines=+" + str(batch_size)])
    else:
        LOG.warning("First run: inspecting only the latest %s accessible journal records; earlier history is outside this baseline", initial_lines)
        records = reader(["--lines=" + str(initial_lines)])
    return state, records


def diagnose(output_dir, checkpoint, initial_lines=200, batch_size=1000,
             *, reader=read_journal, machine_id=None):
    """Read-only current-page and historical sudo probe. No mkdir/lock/export."""
    output, checkpoint = Path(output_dir).resolve(), Path(checkpoint).resolve()
    if initial_lines < 1 or batch_size < 1:
        raise ValueError("Batch sizes must be positive")
    machine_id = machine_id or Path("/etc/machine-id").read_text(encoding="utf-8").strip()
    state, records = read_window(output, checkpoint, machine_id, initial_lines, batch_size, reader)
    # This comparison is intentionally separate from the export window and NEVER
    # used to advance/rewind a cursor or publish older records automatically.
    historical = reader(["_COMM=sudo", "--lines=20"])
    chosen_cursors = {record["__CURSOR"] for record in records}
    report = {
        "read_only": True, "journal_scope": JOURNAL_SCOPE,
        "checkpoint_scope": state.get("journal_scope", "system") if state else None,
        "scope_transition_pending": bool(state and state.get("journal_scope", "system") == "system"),
        "checkpoint_exists": state is not None,
        "selection": "after-checkpoint-oldest-page" if state else "initial-recent-window",
        "selected_window": selection_summary(records),
        "historical_sudo_probe": selection_summary(historical),
        "historical_sudo_outside_selected_window": sum(
            item["__CURSOR"] not in chosen_cursors for item in historical),
    }
    if not report["selected_window"]["matched"]:
        LOG.warning("No auth matches in the selected all-accessible page. Historical sudo visibility "
                    "does not imply membership in this page; keep the existing checkpoint.")
    return report


def export_once(output_dir, checkpoint, initial_lines=200, batch_size=1000,
                *, reader=read_journal, machine_id=None, require_checkpoint=False):
    validate_checkpoint_access(checkpoint)
    output, checkpoint = Path(output_dir).resolve(), Path(checkpoint).resolve()
    if require_checkpoint and not checkpoint.is_file():
        raise ValueError("Required existing checkpoint is missing; refusing a new baseline")
    if not output.is_dir():
        raise ValueError("Export directory is unavailable; mount the shared folder first")
    if checkpoint == output or output in checkpoint.parents:
        raise ValueError("Checkpoint must be local, outside the export folder")
    if initial_lines < 1 or batch_size < 1:
        raise ValueError("Batch sizes must be positive")
    machine_id = machine_id or Path("/etc/machine-id").read_text(encoding="utf-8").strip()
    if not machine_id:
        raise ValueError("Local machine-id missing")
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    with checkpoint_lock(checkpoint):
        state, records = read_window(output, checkpoint, machine_id, initial_lines, batch_size, reader)
        if not records:
            LOG.info("No new journal records; checkpoint unchanged")
            return {"scanned": 0, "exported": 0}
        seen = set()
        for record in records:
            validate_record(record)
            if record["__CURSOR"] in seen or (state and record["__CURSOR"] == state["cursor"]):
                raise ValueError("Duplicate/replayed cursor inside journal query")
            seen.add(record["__CURSOR"])
        if state:
            assert_anchor(state, reader)
        end = {"cursor": records[-1]["__CURSOR"], "anchor_sha256": record_hash(records[-1])}
        assert_anchor(end, reader)
        selected = [record for record in records if category(record) is not None]
        LOG.info("Authentication selection: %s", selection_summary(records))
        if not selected:
            LOG.warning("exported=0: this selected all-accessible journal page has no authentication matches; older sudo/PAM records may be before the window/cursor, or matching records may be in a later backlog page. Check --diagnose; do not reset state.")
        envelope = {"event_source": "linux_journal", "schema_version": 1,
                    "filter_version": FILTER_VERSION, "records": selected,
                    "journal_scope": JOURNAL_SCOPE,
                    "scanned_records": len(records), "end_cursor": end["cursor"]}
        name = "journal-" + uuid.uuid4().hex
        batch_dir = output / name
        # Atomic namespace reservation; never reopen/reuse an existing batch dir.
        batch_dir.mkdir()
        temporary, final = batch_dir / (name + ".tmp"), batch_dir / (name + ".json")
        write_new(temporary, canonical(envelope))
        publish_no_replace(temporary, final)
        next_state = dict(end, version=1, filter_version=FILTER_VERSION,
                          machine_id=machine_id, output_dir=str(output), last_batch=final.name,
                          journal_scope=JOURNAL_SCOPE)
        if state and "scope_transition" in state:
            next_state["scope_transition"] = state["scope_transition"]
        elif state and state.get("journal_scope", "system") == "system":
            next_state["scope_transition"] = {
                "from": "system", "to": JOURNAL_SCOPE,
                "after_cursor": state["cursor"], "pre_cursor_coverage": "unassessed"}
        save_checkpoint(checkpoint, next_state)
        LOG.info("Published %s: scanned=%s exported=%s; cursor advanced", final, len(records), len(selected))
        return {"scanned": len(records), "exported": len(selected)}


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output-dir", type=Path, default=Path("/media/sf_AEGIS-Linux"))
    cli.add_argument("--checkpoint", type=Path, required=True,
                     help="Explicit local cursor path; sudo must not select a different home directory")
    cli.add_argument("--require-checkpoint", action="store_true",
                     help="Production restart: refuse a missing checkpoint rather than initialize")
    cli.add_argument("--initial-lines", type=int, default=200)
    cli.add_argument("--batch-size", type=int, default=1000)
    cli.add_argument("--diagnose", action="store_true",
                     help="Read-only selection counts and historical sudo probe; no publication or state writes")
    args = cli.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.require_checkpoint and not args.checkpoint.is_file():
            raise ValueError("Required existing checkpoint is missing; refusing a new baseline")
        LOG.info("Exporter checkpoint=%s output=%s scope=%s", args.checkpoint.resolve(),
                 args.output_dir.resolve(), JOURNAL_SCOPE)
        if args.diagnose:
            print(json.dumps(diagnose(args.output_dir, args.checkpoint, args.initial_lines, args.batch_size), indent=2))
            return 0
        export_once(args.output_dir, args.checkpoint, args.initial_lines, args.batch_size,
                    require_checkpoint=args.require_checkpoint)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        LOG.error("Export failed; preserve evidence/checkpoint and retry after resolving: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
