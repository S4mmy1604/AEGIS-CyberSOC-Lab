"""Read-only diagnostics against isolated synthetic SQLite stores."""

import io
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from backend.app import collector, status
from backend.app.linux_database import initialize_linux_database


class StatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "synthetic.db"
        with closing(sqlite3.connect(self.db)) as connection:
            collector.initialize_collector(connection)
            initialize_linux_database(connection)

    def test_snapshot_is_read_only_and_retains_empty_counts(self):
        before = self.db.read_bytes()
        real_connect = sqlite3.connect
        with patch.object(status.sqlite3, "connect", wraps=real_connect) as connect:
            result = status.snapshot(self.db)
        self.assertEqual(result["integrity"], ["ok"])
        self.assertEqual(result["counts"], dict.fromkeys(status.TABLES, 0))
        self.assertEqual(result["duplicate_fingerprints"], {"events": 0, "linux_events": 0})
        self.assertTrue(connect.call_args.kwargs["uri"])
        self.assertTrue(connect.call_args.args[0].endswith("?mode=ro"))
        self.assertEqual(self.db.read_bytes(), before)

    def test_missing_database_is_not_created(self):
        missing = self.root / "missing.db"
        with redirect_stderr(io.StringIO()):
            self.assertEqual(status.main(["--db", str(missing)]), 1)
        self.assertFalse(missing.exists())

    def test_missing_tables_are_not_reported_as_zero_events(self):
        empty = self.root / "empty.db"
        empty.touch()
        with self.assertRaisesRegex(ValueError, "checkpoint tables missing"):
            status.snapshot(empty)

    def test_cli_returns_failure_on_integrity_error(self):
        with patch.object(status, "snapshot", return_value={"integrity": ["synthetic corruption"]}):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(status.main(["--db", str(self.db)]), 1)

    def test_collector_logs_linux_false_positive_skip_with_batch_path(self):
        incoming = self.root / "kali"
        incoming.mkdir()
        batch = incoming / "journal-synthetic.json"
        batch.write_text('{"event_source":"linux_journal","schema_version":1,"filter_version":1,'
                         '"records":[{"__CURSOR":"synthetic","MESSAGE":"systemd (+PAM +AUDIT)"}]}', encoding="utf-8")
        with closing(sqlite3.connect(self.db)) as connection:
            with self.assertLogs(collector.LOG, "WARNING") as logs:
                result = collector.scan_once(connection, incoming, 0, source="linux")
        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["inserted"], 0)
        self.assertTrue(any(str(batch) in line and "Skipping non-authentication" in line for line in logs.output))
