"""SYNTHETIC dashboard setup, provenance and download regression tests."""

import contextlib
import io
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backend.app.dashboard import initialize_exercise, main
from backend.app.dashboard_service import APIError, DashboardApplication, DashboardConfig
from backend.tests.investigation_fixtures import InvestigationFixture
from backend.tests.test_dashboard_api import DashboardFixture


class DashboardSetupTests(InvestigationFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.config = DashboardConfig(self.source, self.alerts, self.cases,
                                      self.root / "reports", self.lab / "tuning.json")

    def test_startup_and_read_queries_leave_all_databases_unchanged(self):
        before = {p: p.read_bytes() for p in (self.source, self.alerts, self.cases)}
        app = DashboardApplication(self.config)
        app.overview()
        app.health()
        for path, content in before.items():
            self.assertEqual(content, path.read_bytes())

    def test_genuine_declaration_cannot_conceal_synthetic_alert_or_case_evidence(self):
        app = DashboardApplication(replace(self.config, dataset_label="genuine"))
        ordinary = SimpleNamespace(original={"Message": "ordinary administrative activity"})
        with patch.object(app, "_events", return_value=([ordinary], {})):
            self.assertEqual(app._dataset()["label"], "MIXED_SYNTHETIC_UNVERIFIED")
        self.assertFalse(app.dataset["genuine_operational_acceptance"])

    def test_declared_synthetic_data_never_claims_operational_acceptance(self):
        app = DashboardApplication(replace(self.config, dataset_label="synthetic"))
        self.assertIn("SYNTHETIC", app.dataset["label"])
        self.assertGreater(app.dataset["synthetic_marker_records"], 0)
        self.assertFalse(app.dataset["genuine_operational_acceptance"])

    def test_aliasing_writable_store_to_source_fails_before_changes(self):
        before = self.source.read_bytes()
        with self.assertRaisesRegex(ValueError, "separate"):
            DashboardApplication(replace(self.config, alerts_db=self.source))
        self.assertEqual(before, self.source.read_bytes())

    def test_missing_store_is_not_created(self):
        path = self.root / "absent.db"
        with self.assertRaises(ValueError):
            DashboardApplication(replace(self.config, cases_db=path))
        self.assertFalse(path.exists())

    def test_wrong_store_schema_is_rejected_without_modification(self):
        before = self.source.read_bytes()
        with self.assertRaises((ValueError, sqlite3.Error)):
            DashboardApplication(replace(self.config, alerts_db=self.cases, cases_db=self.alerts))
        self.assertEqual(before, self.source.read_bytes())

    def test_reports_cannot_be_written_into_project_or_runtime(self):
        from backend.app.runtime import default_database
        for directory in (Path(__file__).resolve().parents[2] / "reports", default_database().parent / "reports"):
            with self.subTest(directory=directory), self.assertRaises(ValueError):
                DashboardApplication(replace(self.config, report_root=directory))

    def test_reports_require_directory_not_existing_file(self):
        with self.assertRaises(ValueError):
            DashboardApplication(replace(self.config, report_root=self.source))

    def test_report_checksum_detects_post_export_tampering(self):
        app = DashboardApplication(self.config)
        result = app.post("/api/cases/" + self.identifier + "/report", {})
        report_id = result["report_id"]
        original, _ = app.download(report_id, "markdown")
        path = self.config.report_root / report_id / "report.md"
        path.write_bytes(original + b"\nSYNTHETIC TAMPERING TEST\n")
        with self.assertRaisesRegex(APIError, "checksum"):
            app.download(report_id, "markdown")

    def test_restarted_server_does_not_expose_old_unregistered_reports(self):
        app = DashboardApplication(self.config)
        result = app.post("/api/cases/" + self.identifier + "/report", {})
        restarted = DashboardApplication(self.config)
        with self.assertRaisesRegex(APIError, "not found"):
            restarted.download(result["report_id"], "markdown")
        self.assertTrue((self.config.report_root / result["report_id"] / "report.md").is_file())


class DashboardInitializationTests(unittest.TestCase):
    def test_new_exercise_reuses_real_engines_and_records_replay_deduplication(self):
        with tempfile.TemporaryDirectory() as root:
            config = initialize_exercise(Path(root) / "synthetic-dashboard")
            app = DashboardApplication(config)
            self.assertEqual(app.overview()["counts"],
                             {"events": 14, "windows": 5, "linux": 9, "alerts": 20,
                              "cases": 1, "rules": 11, "iocs": 2})
            self.assertEqual(app.overview()["ioc_observations"]["total"], 7)
            self.assertEqual(app.health()["recognized_replay_observations"], 20)
            self.assertEqual(app.health()["duplicate_alert_groups"], 0)
            case = app.get("/api/cases", {})["cases"][0]
            self.assertEqual(case["version"], 2)
            self.assertEqual(app.dataset["label"], "SYNTHETIC")
            before = config.events_db.read_bytes()
            with self.assertRaises(FileExistsError):
                initialize_exercise(config.events_db.parent)
            self.assertEqual(before, config.events_db.read_bytes())

    def test_restart_cli_opens_existing_exercise_and_preserves_data(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "synthetic-dashboard"
            config = initialize_exercise(directory)
            before = {p: p.read_bytes() for p in (config.events_db, config.alerts_db, config.cases_db)}
            server = Mock()
            server.server_address = ("127.0.0.1", 8765)
            server.serve_forever.side_effect = KeyboardInterrupt
            with patch("backend.app.dashboard.make_server", return_value=server), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--exercise-dir", str(directory)]), 0)
            server.server_close.assert_called_once()
            for path, content in before.items():
                self.assertEqual(content, path.read_bytes())

    def test_cli_refuses_missing_paths_and_public_bind_options(self):
        for args in ([], ["--host", "0.0.0.0"], ["--init-exercise"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(args)


class AssetReferences(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and "src" in attrs:
            self.assets.append(attrs["src"])
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.assets.append(attrs["href"])


class DashboardStaticIntegrationTests(DashboardFixture, unittest.TestCase):
    def test_dataset_refresh_reflects_case_origin_changes_without_new_session(self):
        original_cookie = self.cookie
        code, result, _ = self.request("GET", "/api/dataset")
        self.assertEqual(code, 200)
        self.assertIn("SYNTHETIC", result["dataset"]["label"])
        code, _, _ = self.request("POST", "/api/cases", {"title": "SYNTHETIC provenance regression",
            "owner": "synthetic-analyst", "actor": "synthetic-analyst", "evidence_label": "genuine"})
        self.assertEqual(code, 200)
        code, result, headers = self.request("GET", "/api/dataset")
        self.assertEqual(code, 200)
        self.assertEqual(result["dataset"]["label"], "MIXED_SYNTHETIC_UNVERIFIED")
        self.assertNotIn("set-cookie", headers)
        self.assertEqual(original_cookie, self.cookie)

    def test_index_references_assets_that_are_actually_served_with_safe_mime_types(self):
        code, body, _ = self.request("GET", "/")
        self.assertEqual(code, 200)
        parser = AssetReferences()
        parser.feed(body.decode("utf-8"))
        self.assertEqual(len(parser.assets), 2)
        for path in parser.assets:
            self.assertTrue(path.startswith("/static/"))
            code, asset, headers = self.request("GET", path)
            self.assertEqual(code, 200)
            self.assertGreater(len(asset), 1000)
            self.assertIn("text/", headers["content-type"])
            self.assertIn("nosniff", headers["x-content-type-options"])

