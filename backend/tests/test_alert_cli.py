"""End-to-end detection/alert CLI tests with synthetic temporary source databases."""

import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from backend.app import alerts, alert_store, detect
from backend.app.database import initialize_database, import_events
from backend.app.linux_database import initialize_linux_database, import_linux_events
from scripts.linux.journal_common import normalize_record
from backend.tests.detection_fixtures import windows_source, linux_source


class AlertCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.store = self.root / "source.db", self.root / "alerts.db"
        with closing(sqlite3.connect(self.source)) as c:
            initialize_database(c)
            initialize_linux_database(c)
            import_events(c, windows_source(Image="wevtutil.exe", CommandLine="wevtutil cl Security"))
            raw = [linux_source(i) for i in range(5)] + [linux_source(6, MESSAGE="Accepted password for synthetic-alice from 192.0.2.10 port 22 ssh2")]
            import_linux_events(c, [normalize_record(row) for row in raw])

    def invoke(self, callback, args):
        out, error = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(error):
            result = callback(args)
        return result, json.loads(out.getvalue()) if out.getvalue() else None, json.loads(error.getvalue()) if error.getvalue() else None

    def execute(self, extra=()):
        return self.invoke(detect.main, ["run", "--events-db", str(self.source), "--alerts-db", str(self.store), *extra])

    def query(self, *args):
        return self.invoke(alerts.main, ["--db", str(self.store), *args])

    def test_end_to_end_persistence_and_repeat_execution(self):
        before = self.source.read_bytes()
        code, first, _ = self.execute()
        self.assertEqual(code, 0)
        self.assertGreater(first["persistence"]["inserted"], 0)
        code, second, _ = self.execute()
        self.assertEqual(code, 0)
        self.assertEqual(second["persistence"]["inserted"], 0)
        self.assertEqual(second["persistence"]["duplicates"], first["persistence"]["inserted"])
        self.assertEqual(self.source.read_bytes(), before)
        _, runs, _ = self.query("runs")
        self.assertEqual(len(runs["runs"]), 2)
        self.assertTrue(all(r["status"] == "completed" for r in runs["runs"]))

    def test_source_and_alert_paths_cannot_be_same(self):
        before = self.source.read_bytes()
        code, _, error = self.invoke(detect.main, ["run", "--events-db", str(self.source), "--alerts-db", str(self.source)])
        self.assertEqual(code, 1)
        self.assertIn("separate", error["error"])
        self.assertEqual(self.source.read_bytes(), before)

    def test_missing_source_is_recorded_as_failed_execution(self):
        missing = self.root / "missing.db"
        code, _, _ = self.invoke(detect.main, ["run", "--events-db", str(missing), "--alerts-db", str(self.store)])
        self.assertEqual(code, 1)
        self.assertFalse(missing.exists())
        _, data, _ = self.query("runs")
        self.assertEqual(data["runs"][0]["status"], "failed")
        self.assertTrue(data["runs"][0]["error"])

    def test_invalid_source_row_aborts_before_alert_commit_and_records_error(self):
        with closing(sqlite3.connect(self.source)) as c, c:
            c.execute("UPDATE events SET fingerprint=?", ("0" * 64,))
        code, _, _ = self.execute()
        self.assertEqual(code, 1)
        _, data, _ = self.query("list")
        self.assertEqual(data["alerts"], [])
        _, runs, _ = self.query("runs")
        self.assertEqual(runs["runs"][0]["status"], "failed")

    def test_engine_failure_records_failed_run_without_partial_alerts(self):
        with patch.object(detect, "run", side_effect=RuntimeError("SYNTHETIC engine failure")):
            code, _, error = self.execute()
        self.assertEqual(code, 1)
        self.assertIn("engine failure", error["error"])
        _, runs, _ = self.query("runs")
        self.assertEqual(runs["runs"][0]["status"], "failed")

    def test_keyboard_interrupt_records_failed_run_and_returns_130(self):
        with patch.object(detect, "run", side_effect=KeyboardInterrupt):
            code, _, error = self.execute()
        self.assertEqual(code, 130)
        _, runs, _ = self.query("runs")
        self.assertEqual(runs["runs"][0]["status"], "failed")

    def test_interrupt_after_commit_preserves_completed_history_and_all_alerts(self):
        complete = alert_store.complete_run

        def interrupted(*args, **kwargs):
            complete(*args, **kwargs)
            raise KeyboardInterrupt

        with patch.object(alert_store, "complete_run", side_effect=interrupted):
            code, _, error = self.execute()
        self.assertEqual(code, 130)
        self.assertTrue(error["run_id"])
        _, runs, _ = self.query("runs")
        self.assertEqual(runs["runs"][0]["status"], "completed")
        _, data, _ = self.query("list")
        self.assertGreater(len(data["alerts"]), 0)

    def test_read_only_analysis_does_not_initialize_alert_store(self):
        code, data, _ = self.invoke(detect.main, ["run", "--events-db", str(self.source)])
        self.assertEqual(code, 0)
        self.assertIsNone(data["run_id"])
        self.assertFalse(self.store.exists())

    def test_no_correlation_flag_is_reflected_in_results_and_run_history(self):
        code, data, _ = self.execute(["--no-correlation"])
        self.assertEqual(code, 0)
        self.assertFalse(any(f["kind"] == "correlation" for f in data["findings"]))
        _, execution, _ = self.query("run", data["run_id"])
        self.assertFalse(execution["options"]["correlate"])

    def test_alert_search_get_and_lifecycle_are_structured(self):
        self.execute()
        code, data, _ = self.query("list", "--rule-id", "WIN-LOG-001", "--severity", "High")
        self.assertEqual(code, 0)
        alert_id = str(data["alerts"][0]["id"])
        code, alert, _ = self.query("get", alert_id)
        self.assertTrue(alert["evidence"])
        code, changed, _ = self.query("transition", alert_id, "--to", "acknowledged", "--actor", "synthetic-student",
                                      "--note", "Evidence reviewed", "--expected-version", "1")
        self.assertEqual(code, 0)
        self.assertEqual(changed["version"], 2)

    def test_query_does_not_modify_alert_database(self):
        self.execute()
        before = self.store.read_bytes()
        self.query("list")
        self.query("get", "1")
        self.query("runs")
        self.assertEqual(before, self.store.read_bytes())

    def test_transition_missing_store_does_not_initialize_it(self):
        code, _, _ = self.query("transition", "1", "--to", "resolved", "--actor", "synthetic", "--note", "test", "--expected-version", "1")
        self.assertEqual(code, 1)
        self.assertFalse(self.store.exists())

    def test_missing_alert_query_and_bad_limit_return_structured_error(self):
        self.execute()
        for args in (("get", "9999"), ("list", "--limit", "0")):
            code, _, error = self.query(*args)
            self.assertEqual(code, 1)
            self.assertIn("error", error)

    def test_explicit_init_is_idempotent(self):
        self.assertEqual(self.query("init")[0], 0)
        self.assertEqual(self.query("init")[0], 0)

    def test_protected_runtime_target_is_never_opened_for_writing(self):
        protected = self.root / "pretend-runtime.db"
        with patch.object(alert_store, "default_database", return_value=protected):
            code, _, _ = self.invoke(alerts.main, ["--db", str(protected), "init"])
        self.assertEqual(code, 1)
        self.assertFalse(protected.exists())

    def test_unicode_evidence_survives_ascii_console_pipes_and_persistent_storage(self):
        with closing(sqlite3.connect(self.source)) as c:
            import_events(c, windows_source(9, Computer="SYNTHETIC-端点", User="LAB\\例",
                          Image="wevtutil.exe", CommandLine="wevtutil cl Security", Message="SYNTHETIC Unicode 記録"))
        environment = dict(os.environ, PYTHONIOENCODING="ascii")
        args = [sys.executable, "-B", "-m", "backend.app.detect", "run", "--events-db", str(self.source), "--alerts-db", str(self.store)]
        detected = json.loads(subprocess.run(args, env=environment, capture_output=True, text=True, check=True, timeout=30).stdout)
        self.assertTrue(any(e["original"].get("User") == "LAB\\例" for f in detected["findings"] for e in f["evidence"]))
        listing = json.loads(subprocess.run([sys.executable, "-B", "-m", "backend.app.alerts", "--db", str(self.store),
                            "list", "--hostname", "SYNTHETIC-端点"], env=environment, capture_output=True, text=True, check=True, timeout=30).stdout)
        alert_id = listing["alerts"][0]["id"]
        retrieved = json.loads(subprocess.run([sys.executable, "-B", "-m", "backend.app.alerts", "--db", str(self.store),
                              "get", str(alert_id)], env=environment, capture_output=True, text=True, check=True, timeout=30).stdout)
        self.assertEqual(retrieved["evidence"][0]["original"]["Message"], "SYNTHETIC Unicode 記録")
