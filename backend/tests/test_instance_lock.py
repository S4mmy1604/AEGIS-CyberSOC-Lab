"""Real subprocess contention against temporary lock files; no live collector."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app import collector
from backend.app.instance_lock import collector_lock


CHILD = """
import sys
from pathlib import Path
from backend.app.instance_lock import collector_lock
try:
    with collector_lock(Path(sys.argv[1])):
        print('acquired', flush=True)
        if len(sys.argv) > 2:
            input()
except OSError:
    sys.exit(7)
"""


class CollectorLockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "synthetic.db"

    def contender(self, db=None):
        return subprocess.run([sys.executable, "-B", "-c", CHILD, str(db or self.db)],
                              capture_output=True, text=True, timeout=10)

    def test_competing_process_rejected_without_modifying_owner_metadata(self):
        with collector_lock(self.db) as path:
            before = (path.stat().st_size, path.stat().st_mtime_ns)
            self.assertEqual(self.contender().returncode, 7)
            self.assertEqual((path.stat().st_size, path.stat().st_mtime_ns), before)
        self.assertTrue(path.exists())
        self.assertIn("pid", json.loads(path.read_bytes()))

    def test_normal_release_allows_restart_with_persistent_lock_file(self):
        with collector_lock(self.db) as path:
            pass
        self.assertTrue(path.exists())
        self.assertEqual(self.contender().returncode, 0)

    def test_exception_releases_lock(self):
        with self.assertRaisesRegex(ValueError, "synthetic failure"):
            with collector_lock(self.db):
                raise ValueError("synthetic failure")
        self.assertEqual(self.contender().returncode, 0)

    def test_process_exit_releases_lock_without_pid_cleanup(self):
        child = subprocess.Popen([sys.executable, "-B", "-c", CHILD, str(self.db), "wait"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "acquired")
            self.assertEqual(self.contender().returncode, 7)
            child.communicate(input="\n", timeout=10)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(self.contender().returncode, 0)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=10)

    def test_distinct_review_database_can_run_separately(self):
        with collector_lock(self.db):
            self.assertEqual(self.contender(self.root / "review.db").returncode, 0)

    def test_relative_alias_resolves_to_same_lock(self):
        alias = self.root / "nonexistent" / ".." / self.db.name
        with collector_lock(self.db):
            self.assertEqual(self.contender(alias).returncode, 7)

    def test_main_refuses_contention_before_connecting_or_scanning(self):
        incoming = self.root / "incoming"
        incoming.mkdir()
        with collector_lock(self.db), patch.object(collector.sqlite3, "connect") as connect:
            with self.assertLogs(collector.LOG, level="ERROR"):
                result = collector.main(["--input-dir", str(incoming), "--db", str(self.db), "--once"])
            self.assertEqual(result, 1)
            connect.assert_not_called()
        self.assertFalse(self.db.exists())

    def test_ctrl_c_releases_instance_lock(self):
        incoming = self.root / "incoming"
        incoming.mkdir()
        with patch.object(collector, "scan_once", side_effect=KeyboardInterrupt):
            self.assertEqual(collector.main(["--input-dir", str(incoming), "--db", str(self.db)]), 0)
        self.assertEqual(self.contender().returncode, 0)
