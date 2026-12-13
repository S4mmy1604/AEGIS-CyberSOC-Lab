"""Functional lab: actual CLIs and synthetic databases under TemporaryDirectory."""

import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from backend.app import exercise, detect, alert_store
from backend.app.detection.config import load
from backend.app.detection.engine import run
from backend.app.detection.events import load_events
from backend.app.detection.catalogue import ATTACK_RELEASE


class DetectionExerciseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / "exercise"

    def test_synthetic_lab_has_expected_sources_and_rule_coverage(self):
        metadata = exercise.create(self.directory)
        self.assertTrue(metadata["synthetic"])
        self.assertEqual((metadata["windows_events"], metadata["linux_events"]), (5, 9))
        events, stats, _ = load_events(self.directory / "events.db")
        config = load(self.directory / "tuning.json")
        result = run(events, config)
        self.assertEqual({item.rule_id for item in result["findings"]}, set(metadata["expected_rule_ids"]))
        self.assertEqual(len(result["findings"]), 20)
        self.assertEqual({item.severity for item in result["findings"]}, {"Informational", "Medium", "High", "Critical"})

    def test_real_cli_repeated_execution_reports_20_duplicates_without_source_changes(self):
        exercise.create(self.directory)
        source = self.directory / "events.db"
        before = source.read_bytes()
        args = [sys.executable, "-B", "-m", "backend.app.detect", "run", "--events-db", str(source),
                "--alerts-db", str(self.directory / "alerts.db"), "--config", str(self.directory / "tuning.json")]
        first = json.loads(subprocess.run(args, capture_output=True, text=True, check=True, timeout=30).stdout)
        second = json.loads(subprocess.run(args, capture_output=True, text=True, check=True, timeout=30).stdout)
        self.assertEqual(first["persistence"], {"inserted": 20, "duplicates": 0})
        self.assertEqual(second["persistence"], {"inserted": 0, "duplicates": 20})
        self.assertEqual(source.read_bytes(), before)
        with alert_store.open_store(self.directory / "alerts.db") as c:
            self.assertEqual(len(alert_store.list_alerts(c)), 20)
            self.assertEqual(c.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(c.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_existing_directory_refused_without_overwrite(self):
        exercise.create(self.directory)
        before = (self.directory / "events.db").read_bytes()
        with self.assertRaises(FileExistsError):
            exercise.create(self.directory)
        self.assertEqual(before, (self.directory / "events.db").read_bytes())

    def test_protected_paths_refused_before_creating_files(self):
        protected = self.root / "protected"
        with patch.object(exercise, "PROTECTED_ROOTS", (protected,)):
            with self.assertRaises(ValueError):
                exercise.create(protected / "child")
        self.assertFalse(protected.exists())

    def test_benign_fixture_records_never_become_alert_evidence(self):
        exercise.create(self.directory)
        events, _, _ = load_events(self.directory / "events.db")
        result = run(events, load(self.directory / "tuning.json"))
        keys = {event.key for candidate in result["findings"] for event in candidate.evidence}
        benign = [event for event in events if event.command_line in ("powershell -NoProfile Get-Date", "cmd /c echo SYNTHETIC_BENIGN", "/usr/bin/id")
                  or (event.message or "").startswith("pam_unix(login:session)")]
        self.assertEqual(len(benign), 4)
        self.assertTrue(all(event.key not in keys for event in benign))

    def test_supported_attack_mapping_version_and_retired_ids(self):
        exercise.create(self.directory)
        events, _, _ = load_events(self.directory / "events.db")
        result = run(events, load(self.directory / "tuning.json"))
        self.assertEqual(ATTACK_RELEASE, "Enterprise v19.0")
        for finding in result["findings"]:
            self.assertEqual(finding.to_dict()["attack_release"], ATTACK_RELEASE)
            self.assertNotIn("T1070.001", finding.techniques)
            self.assertNotIn("T1562.001", finding.techniques)

    def test_scoped_suppression_preserves_other_alert_classes(self):
        exercise.create(self.directory)
        events, _, _ = load_events(self.directory / "events.db")
        config = load(self.directory / "tuning.json")
        config["suppressions"] = [{"rule_ids": ["WIN-PS-001", "WIN-PROC-001"], "hostname": "SYNTHETIC-WIN",
                                   "account": "LAB\\synthetic-alice", "command_contains": "-EncodedCommand",
                                   "reason": "Approved synthetic training automation"}]
        result = run(events, config)
        ids = {item.rule_id for item in result["findings"]}
        self.assertNotIn("WIN-PS-001", ids)
        self.assertNotIn("WIN-PROC-001", ids)
        self.assertIn("LIN-AUTH-002", ids)
        self.assertEqual(result["statistics"]["suppressed"], 2)

    def test_dry_run_does_not_write_any_alert_file(self):
        exercise.create(self.directory)
        with redirect_stdout(io.StringIO()):
            code = detect.main(["run", "--events-db", str(self.directory / "events.db"), "--config", str(self.directory / "tuning.json")])
        self.assertEqual(code, 0)
        self.assertFalse((self.directory / "alerts.db").exists())

    def test_generator_cli_error_is_structured(self):
        self.directory.mkdir()
        out = io.StringIO()
        with redirect_stderr(out):
            self.assertEqual(exercise.main(["--directory", str(self.directory)]), 1)
        self.assertIn("error", json.loads(out.getvalue()))
