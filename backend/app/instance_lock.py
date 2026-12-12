"""Nonblocking OS lock for one collector per resolved SQLite path.

The lock file is persistent: deleting it while a process owns it can permit a
second lock on a different inode. OS handles, never PID files, establish ownership.
"""

import json
import os
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def collector_lock(database: Path):
    path = Path(str(Path(database).resolve()) + ".collector.lock")
    # Do not unlink or truncate an existing lock before obtaining ownership.
    with path.open("a+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise OSError(f"Collector lock unavailable: {path}. Another collector may be running; "
                          "verify processes. Do not delete the lock file.") from exc
        # Diagnostic metadata only; closing the handle also releases after errors.
        stream.seek(0)
        stream.truncate()
        stream.write(json.dumps({"pid": os.getpid(), "database": str(Path(database).resolve())}).encode())
        stream.flush()
        yield path
