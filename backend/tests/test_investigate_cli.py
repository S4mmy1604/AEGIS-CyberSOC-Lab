"""Phase 4 CLI workflows use fresh synthetic files, never the runtime database."""

import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

from backend.app import investigate
from backend.tests.investigation_fixtures import InvestigationFixture


class InvestigationCLITests(InvestigationFixture, unittest.TestCase):
    def call(self, *args, db=True):
        out, error = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(error):
            code = investigate.main((["--db", str(self.cases)] if db else []) + list(args))
        return code, json.loads(out.getvalue()) if out.getvalue() else None, json.loads(error.getvalue()) if error.getvalue() else None

    def edits(self, version):
        return ["--actor", "synthetic-student", "--note", "SYNTHETIC review", "--expected-version", str(version)]

    def test_create_list_get_and_update(self):
        code, case, _ = self.call("create", "--title", "SYNTHETIC CLI", "--owner", "student", "--actor", "student", "--evidence-label", "synthetic")
        self.assertEqual(code, 0)
        self.assertEqual(self.call("list", "--owner", "student")[1]["cases"][0]["id"], case["id"])
        code, changed, _ = self.call("update", case["id"], "--status", "in_progress", *self.edits(1))
        self.assertEqual((code, changed["version"]), (0, 2))

    def test_link_bookmark_note_timeline_report_complete_flow(self):
        code, case, _ = self.call("link-alert", self.identifier, "--alerts-db", str(self.alerts), "--alert-id", "18", *self.edits(1))
        self.assertEqual(code, 0)
        event = self.events[0]
        code, case, _ = self.call("bookmark", self.identifier, "--events-db", str(self.source), "--source", event.source, "--fingerprint", event.fingerprint, *self.edits(2))
        self.assertEqual(code, 0)
        code, case, _ = self.call("entry", self.identifier, "--kind", "finding", "--body", "Training is benign", *self.edits(3))
        self.assertEqual(code, 0)
        code, case, _ = self.call("update", self.identifier, "--status", "resolved", "--classification", "benign_positive", "--resolution", "Approved exercise", *self.edits(4))
        self.assertEqual((code, case["version"]), (0, 5))
        self.assertGreater(len(self.call("timeline", self.identifier)[1]["timeline"]), 0)
        self.assertEqual(self.call("report", self.identifier, "--output-dir", str(self.root / "report"))[0], 0)

    def test_hunt_does_not_need_or_create_case_store(self):
        before = self.source.read_bytes()
        code, result, _ = self.call("hunt", "--events-db", str(self.source), "--process", "sudo", db=False)
        self.assertEqual((code, result["total"]), (0, 2))
        self.assertEqual(before, self.source.read_bytes())

    def test_configurable_hunt_filters_and_explicit_override(self):
        config = self.root / "filters.json"
        config.write_text('{"process":"sudo","limit":1}', encoding="utf-8")
        code, result, _ = self.call("hunt", "--events-db", str(self.source), "--filters", str(config), "--limit", "2", db=False)
        self.assertEqual((code, len(result["events"])), (0, 2))

    def test_filter_file_cannot_supply_sql_or_source_override(self):
        config = self.root / "filters.json"
        config.write_text('{"sql":"DROP TABLE events"}', encoding="utf-8")
        code, _, error = self.call("hunt", "--events-db", str(self.source), "--filters", str(config), db=False)
        self.assertEqual(code, 1)
        self.assertIn("Unknown", error["error"])

    def test_ioc_import_search_matching_and_no_alert_mutation(self):
        path = self.root / "ioc.json"
        path.write_text('[{"type":"ip","value":"198.51.100.8","confidence":90,"provenance":"SYNTHETIC"}]', encoding="utf-8")
        self.assertEqual(self.call("ioc-import", str(path), "--actor", "student")[1]["inserted"], 1)
        self.assertEqual(self.call("ioc-list", "--kind", "ip", "--value", "198.51.100.8")[1]["total"], 1)
        self.assertEqual(self.call("ioc-match", "--events-db", str(self.source))[1]["total"], 6)

    def test_related_alerts_cli(self):
        self.link()
        code, result, _ = self.call("related", self.identifier, "--alerts-db", str(self.alerts), "--limit", "2")
        self.assertEqual(code, 0)
        self.assertEqual(len(result["alerts"]), 2)

    def test_stale_update_returns_structured_error(self):
        self.link()
        code, _, error = self.call("entry", self.identifier, "--kind", "note", "--body", "stale", *self.edits(1))
        self.assertEqual(code, 1)
        self.assertIn("Stale", error["error"])

    def test_missing_bookmark_cannot_advance_case(self):
        code, _, _ = self.call("bookmark", self.identifier, "--events-db", str(self.source), "--source", "windows_sysmon", "--fingerprint", "0"*64, *self.edits(1))
        self.assertEqual(code, 1)
        self.assertEqual(self.call("get", self.identifier)[1]["version"], 1)

    def test_bad_ioc_file_and_missing_store_are_safe(self):
        path = self.root / "ioc.json"
        path.write_text('{', encoding="utf-8")
        self.assertEqual(self.call("ioc-import", str(path), "--actor", "student")[0], 1)
        missing = self.root / "missing.db"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = investigate.main(["--db", str(missing), "create", "--title", "test", "--owner", "a", "--actor", "a", "--evidence-label", "synthetic"])
        self.assertEqual(code, 1)
        self.assertFalse(missing.exists())

    def test_init_cannot_repurpose_source_alert_store_or_hardlink(self):
        alias = self.root / "source-alias.db"
        os.link(self.source, alias)
        for path in (self.source, self.alerts, alias):
            before = path.read_bytes()
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(investigate.main(["--db", str(path), "init"]), 1)
            self.assertEqual(path.read_bytes(), before)

    def test_actual_subprocess_supports_unicode_over_ascii_pipe(self):
        environment = dict(os.environ, PYTHONIOENCODING="ascii")
        command = [sys.executable, "-B", "-m", "backend.app.investigate", "--db", str(self.cases), "entry", self.identifier,
                   "--kind", "note", "--body", "SYNTHETIC 記録", *self.edits(1)]
        result = subprocess.run(command, env=environment, capture_output=True, text=True, check=True, timeout=20)
        self.assertEqual(json.loads(result.stdout)["entries"][0]["body"], "SYNTHETIC 記録")
