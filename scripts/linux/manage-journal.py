#!/usr/bin/env python3
"""Verify/promote/roll back an explicit script pair; NEVER perform an export.

Run manually on Kali with the same root account as the existing checkpoint.
All diagnostics are read-only. Local backups contain scripts only, not cursors.
"""

import argparse
import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


PAIR = ("export-journal.py", "journal_common.py")
RELEASE_FILES = (*PAIR, "manage-journal.py")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified_contents(directory, *, backup=False):
    directory = Path(directory)
    manifest = json.loads((directory / ("backup.json" if backup else "release.json")).read_text(encoding="utf-8"))
    expected = set(PAIR if backup else RELEASE_FILES)
    if (not isinstance(manifest, dict) or manifest.get("version") != 1 or
            not isinstance(manifest.get("sha256"), dict) or set(manifest["sha256"]) != expected):
        raise ValueError("Invalid release/backup manifest or unexpected file set")
    if not backup and not re.fullmatch(r"[0-9a-f]{40}", str(manifest.get("source_commit", ""))):
        raise ValueError("Invalid source commit")
    contents = {}
    for name in sorted(expected):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Release file missing or a symlink: {name}")
        data = path.read_bytes()
        if digest(data) != manifest["sha256"][name]:
            raise ValueError(f"SHA256 mismatch: {name}")
        contents[name] = data
    return manifest, contents


@contextlib.contextmanager
def checkpoint_lock(checkpoint):
    with Path(str(checkpoint) + ".lock").open("a+b") as stream:
        if os.name == "posix":
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        yield


def diagnose(directory, checkpoint, output):
    subprocess.run([sys.executable, "-B", str(directory / "export-journal.py"),
                    "--checkpoint", str(checkpoint), "--output-dir", str(output),
                    "--diagnose"], check=True, timeout=180)


def classification_probe(directory):
    # SYNTHETIC acceptance probes only; never exported or inserted into SQLite.
    code = """
import sys
sys.path.insert(0, sys.argv[1])
from journal_common import category
probes = [
 ({'MESSAGE':'pam_unix(login:session): session opened for user synthetic-user'}, 'pam'),
 ({'MESSAGE':'pam_unix(login:session): session closed for user synthetic-user'}, 'pam'),
 ({'MESSAGE':'pam_unix(login:auth): authentication failure'}, 'pam'),
 ({'_COMM':'sudo','MESSAGE':'synthetic-user : COMMAND=/usr/bin/id'}, 'sudo'),
 ({'SYSLOG_IDENTIFIER':'sshd','MESSAGE':'Accepted publickey for synthetic-user from 192.0.2.10 port 42 ssh2'}, 'ssh'),
 ({'SYSLOG_IDENTIFIER':'sshd','MESSAGE':'Failed password for synthetic-user from 192.0.2.10 port 42 ssh2'}, 'ssh'),
 ({'SYSLOG_IDENTIFIER':'systemd','MESSAGE':'systemd 257 (+PAM +AUDIT)'}, None),
 ({'MESSAGE':'PAM configuration loaded'}, None)]
for record, expected in probes:
    if category(record) != expected:
        raise SystemExit('SYNTHETIC classification probe failed: ' + str(expected))
print('SYNTHETIC PAM/sudo/SSH and false-positive probes: PASS')
"""
    subprocess.run([sys.executable, "-B", "-c", code, str(directory)], check=True, timeout=30)


def _promote(path, data):
    descriptor, temporary = tempfile.mkstemp(prefix=".aegis-script-", suffix=".tmp", dir=path.parent)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def install(release, live, checkpoint, backup_root, *, rollback=False):
    """No checkpoint writes. Pair changes occur under the exporter's existing lock."""
    _, contents = verified_contents(release, backup=rollback)
    live, checkpoint, backup_root = Path(live), Path(checkpoint), Path(backup_root)
    if checkpoint.is_symlink() or not checkpoint.is_file():
        raise ValueError("Existing local checkpoint required; symlinks refused")
    if not live.is_dir() or checkpoint.resolve().is_relative_to(live.resolve()):
        raise ValueError("Live share must exist and checkpoint must be outside it")
    info = checkpoint.stat()
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise ValueError("Use the established checkpoint owner; unsafe permission/ownership mismatch")
    with checkpoint_lock(checkpoint):
        before = checkpoint.read_bytes()
        before_meta = (info.st_uid, info.st_gid, info.st_mode)

        def unchanged():
            current = checkpoint.stat()
            if (checkpoint.read_bytes() != before or
                    (current.st_uid, current.st_gid, current.st_mode) != before_meta):
                raise ValueError("Checkpoint changed during deployment; stop and investigate, never reset")

        old = {}
        for name in PAIR:
            path = live / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Existing live script required: {path}")
            old[name] = path.read_bytes()
        backup_root.mkdir(parents=True, exist_ok=True)
        backup = Path(tempfile.mkdtemp(prefix="journal-source-", dir=backup_root))
        for name, data in old.items():
            (backup / name).write_bytes(data)
        (backup / "backup.json").write_text(json.dumps({"version": 1,
            "sha256": {name: digest(data) for name, data in old.items()}}, indent=2), encoding="utf-8")
        print(f"Source rollback directory: {backup}", flush=True)
        verified_contents(backup, backup=True)
        candidate = backup / "candidate"
        candidate.mkdir()
        for name in PAIR:
            (candidate / name).write_bytes(contents[name])
        if not rollback:
            classification_probe(candidate)
        diagnose(candidate, checkpoint, live)  # Exact cursor/hash/machine/output/scope checks.
        unchanged()
        try:
            for name in PAIR:
                _promote(live / name, contents[name])
            for name in PAIR:
                if (live / name).read_bytes() != contents[name]:
                    raise ValueError(f"Promoted script hash mismatch: {name}")
            diagnose(live, checkpoint, live)
            unchanged()
        except Exception:
            # Restore code only, retaining any failed staging files for review.
            for name in PAIR:
                _promote(live / name, old[name])
            raise
        print("Script pair verified; checkpoint bytes/ownership/mode unchanged; no export performed.")
        return backup


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("verify", "deploy", "rollback"))
    cli.add_argument("--release", required=True, type=Path,
                     help="Release directory, or printed backup directory for rollback")
    cli.add_argument("--live-dir", type=Path, default=Path("/media/sf_AEGIS-Linux"))
    cli.add_argument("--checkpoint", type=Path)
    cli.add_argument("--backup-root", type=Path, default=Path("/home/kali/AEGIS-Lab/releases"))
    args = cli.parse_args(argv)
    if args.action != "verify" and args.checkpoint is None:
        cli.error("--checkpoint must name the existing local checkpoint")
    try:
        if args.action == "verify":
            manifest, _ = verified_contents(args.release)
            print(json.dumps(manifest, indent=2))
        else:
            install(args.release, args.live_dir, args.checkpoint, args.backup_root,
                    rollback=args.action == "rollback")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Script deployment failed; preserve checkpoint and review source backup: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
