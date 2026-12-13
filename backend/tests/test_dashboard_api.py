"""Real loopback API tests against isolated SYNTHETIC SQLite databases only."""

import hashlib
import http.client
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

from backend.app.dashboard import DashboardConfig, DashboardApplication, make_server
from backend.tests.investigation_fixtures import InvestigationFixture


class DashboardFixture(InvestigationFixture):
    def setUp(self):
        super().setUp()
        self.application = DashboardApplication(DashboardConfig(
            events_db=self.source, alerts_db=self.alerts, cases_db=self.cases,
            report_root=self.root / "dashboard-reports", config_path=self.lab / "tuning.json",
            dataset_label="synthetic"))
        self.server = make_server(self.application, port=0)
        self.origin = "http://127.0.0.1:" + str(self.server.server_address[1])
        self.worker = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.01}, daemon=True)
        self.worker.start()
        self.addCleanup(self.stop_server)
        self.cookie = self.csrf = None
        code, data, headers = self.request("GET", "/api/bootstrap", authorized=False)
        self.assertEqual(code, 200)
        self.csrf = data["csrf_token"]
        self.cookie = headers["set-cookie"].split(";", 1)[0]

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=5)

    def request(self, method, path, data=None, *, authorized=True, headers=None, raw=None):
        values = {}
        if authorized and self.cookie:
            values.update(Cookie=self.cookie, Origin=self.origin)
            if method == "POST":
                values["X-AEGIS-CSRF"] = self.csrf
        if data is not None:
            raw = json.dumps(data).encode("utf-8")
            values["Content-Type"] = "application/json"
        elif raw is not None:
            values["Content-Type"] = "application/json"
        values.update(headers or {})
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=15)
        try:
            client.request(method, path, body=raw, headers=values)
            response = client.getresponse()
            body = response.read()
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            if "application/json" in response_headers.get("content-type", ""):
                body = json.loads(body)
            return response.status, body, response_headers
        finally:
            client.close()

    def edits(self, version):
        return {"actor": "synthetic-browser-analyst", "note": "SYNTHETIC API review", "expected_version": version}


class DashboardAPITests(DashboardFixture, unittest.TestCase):
    def test_bootstrap_has_same_site_session_and_synthetic_label(self):
        code, data, headers = self.request("GET", "/api/bootstrap", authorized=False)
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(data["csrf_token"]), 32)
        self.assertIn("httponly", headers["set-cookie"].lower())
        self.assertIn("samesite=strict", headers["set-cookie"].lower())
        self.assertIn("synthetic", json.dumps(data["dataset"]).lower())

    def test_rule_catalogue_contains_actual_11_rules_and_versioned_mapping(self):
        code, data, _ = self.request("GET", "/api/rules")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["rules"]), 11)
        self.assertIn("T1685.005", data["attack"])
        self.assertIn("19.0", data["attack_release"])

    def test_overview_counts_distributions_and_freshness_come_from_configured_data(self):
        before = self.source.read_bytes()
        code, data, _ = self.request("GET", "/api/overview")
        self.assertEqual(code, 200)
        self.assertEqual({key: data["counts"][key] for key in ("events", "windows", "linux", "alerts", "cases", "rules", "iocs")},
                         {"events": 14, "windows": 5, "linux": 9, "alerts": 20, "cases": 1, "rules": 11, "iocs": 0})
        self.assertEqual(sum(data["severity_counts"].values()), 20)
        self.assertEqual(data["severity_counts"]["Critical"], 5)
        self.assertEqual(data["status_counts"], {"open": 20})
        self.assertEqual(sum(row["count"] for row in data["activity"]), 14)
        self.assertTrue(data["freshness"]["last_source_time"].endswith("Z"))
        self.assertEqual(data["ioc_observations"]["total"], 0)
        self.assertEqual(before, self.source.read_bytes())

    def test_health_reports_real_integrity_and_pending_operational_acceptance(self):
        before = {path: path.read_bytes() for path in (self.source, self.alerts, self.cases)}
        code, data, _ = self.request("GET", "/api/health")
        self.assertEqual(code, 200)
        for name in ("events", "alerts", "cases"):
            self.assertEqual(data["stores"][name]["integrity"], ["ok"])
            self.assertEqual(data["stores"][name]["foreign_key_errors"], 0)
        self.assertEqual(data["event_counts"], {"total": 14, "windows": 5, "linux": 9})
        self.assertEqual(data["duplicate_alert_groups"], 0)
        self.assertEqual(data["recognized_replay_observations"], 0)
        self.assertTrue(data["limitations"])
        self.assertFalse(data["dataset"]["genuine_operational_acceptance"])
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content)

    def test_runs_and_execution_details_reuse_actual_detection_history(self):
        code, data, _ = self.request("GET", "/api/runs")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["runs"]), 1)
        run_id = data["runs"][0]["id"]
        code, execution, _ = self.request("GET", "/api/runs/" + run_id)
        self.assertEqual(code, 200)
        self.assertEqual(execution["status"], "completed")
        self.assertEqual(len(execution["observations"]), 20)

    def test_alert_list_search_risk_filter_and_pagination(self):
        code, all_alerts, _ = self.request("GET", "/api/alerts")
        self.assertEqual(code, 200)
        self.assertEqual(all_alerts["total"], 20)
        query = urlencode({"severity": "Critical", "min_score": 90, "max_score": 100, "limit": 2})
        code, result, _ = self.request("GET", "/api/alerts?" + query)
        self.assertEqual(code, 200)
        self.assertLessEqual(len(result["alerts"]), 2)
        self.assertTrue(all(90 <= alert["score"] <= 100 for alert in result["alerts"]))
        code, second, _ = self.request("GET", "/api/alerts?limit=2&offset=2")
        self.assertEqual(second["alerts"], all_alerts["alerts"][2:4])

    def test_alert_evidence_risk_mapping_and_history_are_preserved(self):
        before = self.source.read_bytes()
        code, alert, _ = self.request("GET", "/api/alerts/18")
        self.assertEqual(code, 200)
        self.assertEqual(alert["score"], 90)
        self.assertEqual({item["source"] for item in alert["evidence"]}, {"windows_sysmon", "linux_journal"})
        self.assertTrue(alert["details"]["risk_factors"])
        self.assertTrue(alert["history"])
        self.assertEqual(before, self.source.read_bytes())

    def test_alert_acknowledge_resolve_and_stale_write(self):
        path = "/api/alerts/18/transition"
        code, acknowledged, _ = self.request("POST", path, dict(target="acknowledged", **self.edits(1)))
        self.assertEqual((code, acknowledged["version"]), (200, 2))
        code, error, _ = self.request("POST", path, dict(target="resolved", **self.edits(1)))
        self.assertEqual(code, 409)
        self.assertIn("error", error)
        code, resolved, _ = self.request("POST", path, dict(target="resolved", **self.edits(2)))
        self.assertEqual((code, resolved["status"], resolved["version"]), (200, "resolved", 3))
        self.assertEqual(len(resolved["history"]), 3)

    def test_alert_false_positive_classification_retains_evidence(self):
        code, alert, _ = self.request("POST", "/api/alerts/1/transition", dict(target="false_positive", **self.edits(1)))
        self.assertEqual(code, 200)
        self.assertEqual(alert["status"], "false_positive")
        self.assertTrue(alert["evidence"])

    def test_case_creation_owner_priority_and_filtering(self):
        body = dict(title="SYNTHETIC browser case", owner="synthetic-browser-analyst", actor="synthetic-browser-analyst",
                    severity="High", priority="P2", evidence_label="synthetic")
        code, created, _ = self.request("POST", "/api/cases", body)
        self.assertIn(code, (200, 201))
        self.assertEqual((created["version"], created["status"]), (1, "open"))
        code, listing, _ = self.request("GET", "/api/cases?owner=synthetic-browser-analyst")
        self.assertEqual(code, 200)
        self.assertEqual(listing["total"], 1)
        self.assertEqual(listing["cases"][0]["id"], created["id"])

    def test_case_full_workflow_link_bookmark_findings_resolution_and_report(self):
        base = "/api/cases/" + self.identifier
        source_before = self.source.read_bytes()
        alerts_before = self.alerts.read_bytes()
        code, linked, _ = self.request("POST", base + "/link-alert", dict(alert_id=18, **self.edits(1)))
        self.assertEqual((code, linked["version"]), (200, 2))
        event = self.events[0]
        code, bookmarked, _ = self.request("POST", base + "/bookmark", dict(source=event.source, fingerprint=event.fingerprint, **self.edits(2)))
        self.assertEqual((code, bookmarked["version"]), (200, 3))
        for version, kind in ((3, "hypothesis"), (4, "finding"), (5, "recommendation")):
            code, updated, _ = self.request("POST", base + "/entry", dict(kind=kind, body="SYNTHETIC browser " + kind, **self.edits(version)))
            self.assertEqual((code, updated["version"]), (200, version + 1))
        code, resolved, _ = self.request("POST", base + "/update", dict(changes={"status": "resolved", "classification": "benign_positive", "resolution": "Approved synthetic review"}, **self.edits(6)))
        self.assertEqual((code, resolved["version"]), (200, 7))
        code, closed, _ = self.request("POST", base + "/update", dict(changes={"status": "closed"}, **self.edits(7)))
        self.assertEqual((code, closed["status"]), (200, "closed"))
        self.assertGreater(len(self.request("GET", base + "/timeline")[1]["timeline"]), 0)
        code, report, _ = self.request("POST", base + "/report", {})
        self.assertIn(code, (200, 201))
        self.assertIn("report_id", report)
        for kind in ("markdown", "json"):
            code, content, headers = self.request("GET", report["files"][kind])
            self.assertEqual(code, 200)
            self.assertIn("attachment", headers.get("content-disposition", ""))
            if kind == "json":
                if isinstance(content, bytes):
                    content = json.loads(content)
                self.assertEqual(content["evidence_label"], "SYNTHETIC EXERCISE")
        self.assertEqual(source_before, self.source.read_bytes())
        self.assertEqual(alerts_before, self.alerts.read_bytes())

    def test_case_stale_update_is_409_and_preserves_audit(self):
        base = "/api/cases/" + self.identifier
        self.assertEqual(self.request("POST", base + "/update", dict(changes={"owner": "other"}, **self.edits(1)))[0], 200)
        self.assertEqual(self.request("POST", base + "/entry", dict(kind="note", body="stale", **self.edits(1)))[0], 409)
        case = self.request("GET", base)[1]
        self.assertEqual((case["version"], len(case["audit"])), (2, 2))

    def test_concurrent_browser_case_updates_do_not_lose_audit_history(self):
        path = "/api/cases/" + self.identifier + "/update"

        def update(owner):
            return self.request("POST", path, dict(changes={"owner": owner}, **self.edits(1)))[0]

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(update, ("synthetic-analyst-a", "synthetic-analyst-b")))
        self.assertEqual(sorted(outcomes), [200, 409])
        case = self.request("GET", "/api/cases/" + self.identifier)[1]
        self.assertEqual((case["version"], len(case["audit"])), (2, 2))

    def test_related_alert_discovery_is_read_only_and_excludes_linked(self):
        base = "/api/cases/" + self.identifier
        self.request("POST", base + "/link-alert", dict(alert_id=18, **self.edits(1)))
        before = self.alerts.read_bytes()
        code, data, _ = self.request("GET", base + "/related?limit=2")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["alerts"]), 2)
        self.assertTrue(all(item["id"] != 18 for item in data["alerts"]))
        self.assertEqual(before, self.alerts.read_bytes())

    def test_hunt_both_platforms_with_pagination_and_read_only_source(self):
        before = self.source.read_bytes()
        code, hunt, _ = self.request("GET", "/api/hunt?limit=2&offset=1")
        self.assertEqual((code, hunt["total"], len(hunt["events"])), (200, 14, 2))
        self.assertEqual(self.request("GET", "/api/hunt?process=sudo")[1]["total"], 2)
        self.assertEqual(self.request("GET", "/api/hunt?event_type=auth_failure&ip=198.51.100.8")[1]["total"], 5)
        self.assertEqual(before, self.source.read_bytes())

    def test_ioc_import_inventory_matching_and_repeat_deduplication(self):
        data = dict(indicators=[dict(type="ip", value="198.51.100.8", confidence=80, provenance="SYNTHETIC browser feed")], actor="synthetic-browser-analyst")
        code, first, _ = self.request("POST", "/api/iocs/import", data)
        self.assertIn(code, (200, 201))
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(self.request("POST", "/api/iocs/import", data)[1]["duplicates"], 1)
        self.assertEqual(self.request("GET", "/api/iocs?kind=ip&value=198.51.100.8")[1]["total"], 1)
        self.assertEqual(self.request("GET", "/api/iocs/matches")[1]["total"], 6)

    def test_invalid_later_ioc_rolls_back_entire_import(self):
        data = dict(indicators=[dict(type="ip", value="198.51.100.8", confidence=80, provenance="SYNTHETIC"), dict(type="ip", value="not-an-ip", confidence=80, provenance="SYNTHETIC")], actor="synthetic-browser-analyst")
        self.assertEqual(self.request("POST", "/api/iocs/import", data)[0], 400)
        self.assertEqual(self.request("GET", "/api/iocs")[1]["total"], 0)

    def test_literal_sql_like_search_strings_cannot_change_data(self):
        before = self.source.read_bytes()
        for path in ("/api/alerts?" + urlencode({"query": "' OR 1=1 --"}),
                     "/api/hunt?" + urlencode({"command_line": "'; DROP TABLE events; --"})):
            code, payload, _ = self.request("GET", path)
            self.assertEqual(code, 200)
            self.assertEqual(payload["total"], 0)
        self.assertEqual(before, self.source.read_bytes())

    def test_bad_filters_unknown_fields_and_missing_entities_are_structured(self):
        for path in ("/api/alerts?limit=0", "/api/hunt?source=unexpected", "/api/hunt?sql=DROP", "/api/alerts?min_score=100&max_score=1"):
            code, payload, _ = self.request("GET", path)
            self.assertEqual(code, 400)
            self.assertIn("error", payload)
        self.assertEqual(self.request("GET", "/api/alerts/99999")[0], 404)
        code, payload, _ = self.request("POST", "/api/cases", {"sql": "DROP TABLE cases"})
        self.assertEqual(code, 400)
        self.assertIn("error", payload)
