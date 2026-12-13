"""Synthetic chronological timelines, related leads and safe exclusive report export."""

import hashlib
import json
import unittest

from backend.app.investigation import store, reporting
from backend.tests.detection_fixtures import linux
from backend.tests.investigation_fixtures import InvestigationFixture


class InvestigationReportTests(InvestigationFixture, unittest.TestCase):
    def test_timeline_merges_windows_linux_alerts_and_analyst_actions(self):
        self.link()
        result = reporting.timeline(store.get_case(self.connection, self.identifier))["timeline"]
        self.assertTrue({"source_event", "alert", "alert_action", "analyst_action"}.issubset({e["kind"] for e in result}))
        self.assertEqual({e["source"] for e in result if e["kind"] == "source_event"}, {"windows_sysmon", "linux_journal"})
        times = [e["time"] for e in result if e["time"] is not None]
        self.assertEqual(times, sorted(times))
        self.assertTrue(all("fingerprint" in e for e in result if e["kind"] == "source_event"))

    def test_bookmark_and_linked_event_deduplicate_timeline_but_retain_references(self):
        case = self.link()
        snapshot = case["alerts"][0]
        event = snapshot["alert"]["evidence"][0]
        store.bookmark(self.connection, self.identifier, event, self.source, **self.edit())
        result = reporting.timeline(store.get_case(self.connection, self.identifier))["timeline"]
        matching = [item for item in result if item.get("fingerprint") == event["fingerprint"] and item["kind"] == "source_event"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(len(matching[0]["references"]), 2)

    def test_missing_source_timestamp_remains_unknown_sorted_last(self):
        event = linux(__REALTIME_TIMESTAMP=None).to_dict()
        store.bookmark(self.connection, self.identifier, event, self.source, **self.edit())
        result = reporting.timeline(store.get_case(self.connection, self.identifier))["timeline"]
        self.assertIsNone(result[-1]["time"])
        self.assertEqual(result[-1]["time_basis"], "source_evidence")

    def test_related_alerts_exclude_already_linked_and_explain_entities(self):
        case = self.link()
        before = self.alerts.read_bytes()
        result = reporting.related_alerts(case, self.alerts)
        self.assertGreater(result["total"], 0)
        self.assertTrue(all(a["fingerprint"] != case["alerts"][0]["alert"]["fingerprint"] for a in result["alerts"]))
        self.assertTrue(all(a["reasons"] for a in result["alerts"]))
        self.assertEqual(before, self.alerts.read_bytes())

    def test_related_empty_case_and_scan_ceiling(self):
        self.assertEqual(reporting.related_alerts(self.case, self.alerts)["total"], 0)
        with self.assertRaises(ValueError):
            reporting.related_alerts(self.case, self.alerts, max_alerts=1)

    def test_related_pagination_and_min_reasons(self):
        case = self.link()
        full = reporting.related_alerts(case, self.alerts)
        part = reporting.related_alerts(case, self.alerts, limit=2, offset=1)
        self.assertEqual(part["alerts"], full["alerts"][1:3])
        self.assertLessEqual(reporting.related_alerts(case, self.alerts, min_reasons=4)["total"], full["total"])

    def test_report_distinguishes_observation_conclusion_and_actions(self):
        self.link()
        for kind in ("summary", "hypothesis", "finding", "recommendation"):
            store.add_entry(self.connection, self.identifier, kind, "SYNTHETIC " + kind, **self.edit())
        report = reporting.build_report(self.connection, self.identifier)
        self.assertEqual(report["evidence_label"], "SYNTHETIC EXERCISE")
        self.assertTrue(report["observed_evidence"]["alerts"])
        self.assertEqual(report["recommended_actions"][0]["kind"], "recommendation")
        self.assertEqual({e["kind"] for e in report["analyst_conclusions"]}, {"finding", "hypothesis"})
        self.assertIn("T1490", report["mitre_attack"])

    def test_synthetic_marker_cannot_be_hidden_by_genuine_declaration(self):
        case = store.create_case(self.connection, title="Declared genuine", owner="a", actor="a", evidence_label="genuine")
        from backend.app.investigation.evidence import alert_snapshot
        store.link_alert(self.connection, case["id"], alert_snapshot(self.alerts, 18), expected_version=1, actor="a", note="Review")
        report = reporting.build_report(self.connection, case["id"])
        self.assertEqual(report["analyst_evidence_label"], "genuine")
        self.assertEqual(report["evidence_label"], "SYNTHETIC EXERCISE")

    def test_export_json_markdown_checksums_and_no_case_mutation(self):
        self.link()
        before = self.cases.read_bytes()
        directory = self.root / "report"
        result = reporting.export_report(self.connection, self.identifier, directory)
        self.assertEqual(set(result["sha256"]), {"report.json", "report.md"})
        for name, expected in result["sha256"].items():
            self.assertEqual(hashlib.sha256((directory/name).read_bytes()).hexdigest(), expected)
        data = json.loads((directory/"report.json").read_text(encoding="utf-8"))
        self.assertEqual(data["case"]["id"], self.identifier)
        self.assertEqual(before, self.cases.read_bytes())

    def test_export_refuses_existing_directory_or_runtime_location(self):
        directory = self.root / "report"
        directory.mkdir()
        with self.assertRaises(FileExistsError):
            reporting.export_report(self.connection, self.identifier, directory)
        with self.assertRaises(ValueError):
            reporting.export_report(self.connection, self.identifier, "C:/AEGIS-Runtime/new-report")

    def test_untrusted_markdown_stays_escaped_or_inside_nonclosing_fence(self):
        store.update_case(self.connection, self.identifier, {"title": '<img src="https://example.invalid/x"> ![x](https://example.invalid)'}, **self.edit())
        store.add_entry(self.connection, self.identifier, "note", '```\n<script>bad</script>\n![x](https://example.invalid)', **self.edit())
        content = reporting.markdown(reporting.build_report(self.connection, self.identifier))
        self.assertIn("&lt;img", content)
        self.assertIn("````json", content)
        self.assertNotIn('\n<img', content)

    def test_tampered_case_cannot_generate_report_directory(self):
        with self.connection:
            self.connection.execute("UPDATE cases SET title='tampered'")
        destination = self.root / "report"
        with self.assertRaises(ValueError):
            reporting.export_report(self.connection, self.identifier, destination)
        self.assertFalse(destination.exists())

    def test_reports_survive_source_archive(self):
        self.link()
        # Rename only these test-owned copies; no genuine evidence paths involved.
        self.source.rename(self.root / "archived-source.db")
        self.alerts.rename(self.root / "archived-alerts.db")
        self.assertTrue(reporting.build_report(self.connection, self.identifier)["observed_evidence"]["alerts"])
