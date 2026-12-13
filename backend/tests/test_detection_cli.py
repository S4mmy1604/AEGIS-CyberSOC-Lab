"""Detection CLI tests use temporary synthetic stores and capture structured JSON."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path

from backend.app import detect
from backend.app.database import initialize_database, import_events
from backend.tests.detection_fixtures import windows_source


class DetectionCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "synthetic.db"
        with closing(sqlite3.connect(self.db)) as c:
            initialize_database(c)
            import_events(c, windows_source(Image="wevtutil.exe", CommandLine="wevtutil cl Security"))

    def invoke(self, args):
        out, error = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(error):
            code = detect.main(args)
        return code, json.loads(out.getvalue()) if out.getvalue() else None, json.loads(error.getvalue()) if error.getvalue() else None

    def test_rule_catalogue_is_structured_and_has_policy(self):
        code, data, _ = self.invoke(["rules"])
        self.assertEqual(code, 0)
        self.assertEqual(len(data["rules"]), 11)
        self.assertIn("T1059.001", data["attack"])

    def test_read_only_run_outputs_evidence_statistics_and_config_hash(self):
        before = self.db.read_bytes()
        code, data, _ = self.invoke(["run", "--events-db", str(self.db)])
        self.assertEqual(code, 0)
        self.assertEqual(data["findings"][0]["rule_id"], "WIN-LOG-001")
        self.assertEqual(data["findings"][0]["evidence"][0]["original"]["Message"], "SYNTHETIC TEST FIXTURE ONLY")
        self.assertEqual(data["statistics"]["source"]["events_loaded"], 1)
        self.assertEqual(len(data["config_sha256"]), 64)
        self.assertEqual(self.db.read_bytes(), before)

    def test_invalid_config_returns_structured_error(self):
        path = self.root / "synthetic-config.json"
        path.write_text('{"version":99}', encoding="utf-8")
        code, _, error = self.invoke(["rules", "--config", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("version", error["error"])

    def test_invalid_rows_fail_entire_run_instead_of_silently_dropping(self):
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("UPDATE events SET source_json='{' ")
        code, data, error = self.invoke(["run", "--events-db", str(self.db)])
        self.assertEqual(code, 1)
        self.assertIsNone(data)
        self.assertIn("no partial analysis", error["error"])

    def test_naive_time_bounds_fail(self):
        code, _, error = self.invoke(["run", "--events-db", str(self.db), "--since", "2026-12-13T00:00:00"])
        self.assertEqual(code, 1)
        self.assertIn("offset", error["error"])

    def test_missing_source_does_not_create_file(self):
        missing = self.root / "missing.db"
        code, _, _ = self.invoke(["run", "--events-db", str(missing)])
        self.assertEqual(code, 1)
        self.assertFalse(missing.exists())
