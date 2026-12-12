"""Runtime CLI regressions: synthetic temporary stores only, never the live DB."""

import io
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from backend.app import collector, database, runtime


class RuntimePathTests(unittest.TestCase):
    def test_established_default_is_independent_of_account_environment(self):
        with patch.dict(os.environ, {"LOCALAPPDATA": "synthetic-account"}):
            self.assertEqual(runtime.default_database(), Path("C:/AEGIS-Runtime/aegis.db"))
            self.assertEqual(collector.default_database(), runtime.default_database())

    def test_both_clis_use_shared_default_without_touching_live_store(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            default = root / "runtime" / "aegis.db"
            incoming = root / "incoming"
            incoming.mkdir()
            with patch.object(runtime, "DEFAULT_DATABASE", default), redirect_stdout(io.StringIO()):
                self.assertEqual(database.main(["init"]), 0)
                with closing(sqlite3.connect(default)) as connection:
                    collector.initialize_collector(connection)
                with patch.object(collector, "scan_once", return_value={"errors": 0}) as scan:
                    self.assertEqual(collector.main(["--input-dir", str(incoming), "--once",
                                                     "--require-existing-db"]), 0)
                self.assertTrue(scan.called)
            self.assertTrue(default.is_file())

    def test_explicit_review_path_overrides_default(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            unused = root / "unused.db"
            review = root / "review.db"
            with patch.object(runtime, "DEFAULT_DATABASE", unused), redirect_stdout(io.StringIO()):
                self.assertEqual(database.main(["--db", str(review), "init"]), 0)
            self.assertTrue(review.exists())
            self.assertFalse(unused.exists())

    def test_missing_production_store_cannot_create_database_or_checkpoint(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            absent = root / "state" / "absent.db"
            with self.assertLogs(collector.LOG, level="ERROR"):
                self.assertEqual(collector.main(["--input-dir", str(root), "--db", str(absent),
                                                 "--once", "--require-existing-db"]), 1)
            self.assertFalse(absent.parent.exists())

    def test_count_and_recent_use_read_only_connections(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "synthetic.db"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(database.main(["--db", str(db), "init"]), 0)
            real_connect = sqlite3.connect
            with patch.object(database.sqlite3, "connect", wraps=real_connect) as connect:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(database.main(["--db", str(db), "count"]), 0)
                    self.assertEqual(database.main(["--db", str(db), "recent"]), 0)
                for call in connect.call_args_list:
                    self.assertTrue(call.kwargs["uri"])
                    self.assertTrue(call.args[0].endswith("?mode=ro"))

    def test_count_missing_store_does_not_create_it(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "missing.db"
            with redirect_stderr(io.StringIO()):
                self.assertEqual(database.main(["--db", str(missing), "count"]), 1)
            self.assertFalse(missing.exists())

    def test_existing_empty_store_cannot_establish_new_production_checkpoints(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            incoming = root / "incoming"
            incoming.mkdir()
            db = root / "empty.db"
            db.touch()
            with self.assertLogs(collector.LOG, level="ERROR"):
                self.assertEqual(collector.main(["--input-dir", str(incoming), "--db", str(db),
                                                 "--require-existing-db", "--once"]), 1)
            with closing(sqlite3.connect(db)) as connection:
                self.assertEqual(connection.execute("SELECT name FROM sqlite_master").fetchall(), [])

    def test_linux_production_restart_requires_existing_linux_checkpoint_table(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            incoming = root / "incoming"
            (incoming / "kali").mkdir(parents=True)
            db = root / "windows.db"
            with closing(sqlite3.connect(db)) as connection:
                collector.initialize_collector(connection)
            with self.assertLogs(collector.LOG, level="ERROR"):
                self.assertEqual(collector.main(["--input-dir", str(incoming), "--linux-subdir", "kali",
                                                 "--db", str(db), "--require-existing-db", "--once"]), 1)
            with closing(sqlite3.connect(db)) as connection:
                self.assertIsNone(connection.execute("SELECT name FROM sqlite_master WHERE name='linux_events'").fetchone())
