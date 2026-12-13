"""Case lifecycle, immutable evidence, rollback and actual concurrent edits."""

import json
import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from unittest.mock import patch

from backend.app import alert_store
from backend.app.investigation import store
from backend.app.investigation.evidence import alert_snapshot, verify_event
from backend.tests.investigation_fixtures import InvestigationFixture


class CaseTests(InvestigationFixture, unittest.TestCase):
    def test_create_has_unique_id_and_initial_audit(self):
        second = store.create_case(self.connection, title="Other synthetic case", owner="analyst", actor="analyst")
        self.assertNotEqual(self.identifier, second["id"])
        self.assertEqual(self.case["version"], 1)
        self.assertEqual(self.case["audit"][0]["action"], "create")

    def test_schema_idempotence_foreign_keys(self):
        store.initialize(self.connection)
        self.assertEqual(self.connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(self.connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_invalid_create_does_not_insert(self):
        for extra in ({"title": ""}, {"severity": "urgent"}, {"priority": "P0"}, {"evidence_label": "fake"}):
            values = dict(title="synthetic", owner="analyst", actor="analyst"); values.update(extra)
            with self.assertRaises(ValueError):
                store.create_case(self.connection, **values)
        self.assertEqual(len(store.list_cases(self.connection)), 1)

    def test_link_multiple_alerts_and_duplicate_idempotency(self):
        before = self.alerts.read_bytes()
        first = self.link()
        self.link(1)
        again = self.link()
        self.assertEqual(len(again["alerts"]), 2)
        self.assertFalse(again["linked"])
        self.assertEqual(again["version"], 3)
        self.assertEqual(self.alerts.read_bytes(), before)

    def test_stale_version_rejected_even_for_duplicate_link(self):
        self.link()
        with self.assertRaisesRegex(ValueError, "Stale"):
            store.link_alert(self.connection, self.identifier, alert_snapshot(self.alerts, 18), expected_version=1, actor="a", note="stale")

    def test_tampered_alert_evidence_rejected(self):
        snapshot = alert_snapshot(self.alerts, 18)
        snapshot["alert"]["evidence"][0]["command_line"] = "tampered"
        with self.assertRaises(ValueError):
            store.link_alert(self.connection, self.identifier, snapshot, **self.edit())
        self.assertEqual(store.get_case(self.connection, self.identifier)["version"], 1)

    def test_tampered_alert_score_rejected(self):
        snapshot = alert_snapshot(self.alerts, 18)
        snapshot["alert"]["score"] = 1
        with self.assertRaises(ValueError):
            store.link_alert(self.connection, self.identifier, snapshot, **self.edit())

    def test_tampered_alert_times_and_mapping_rejected(self):
        snapshot = alert_snapshot(self.alerts, 18)
        snapshot["alert"]["last_event_utc"] = None
        with self.assertRaisesRegex(ValueError, "timestamp mismatch"):
            store.link_alert(self.connection, self.identifier, snapshot, **self.edit())
        snapshot = alert_snapshot(self.alerts, 18)
        snapshot["alert"]["details"]["techniques"] = ["T0000"]
        with self.assertRaisesRegex(ValueError, "ATT&CK"):
            store.link_alert(self.connection, self.identifier, snapshot, **self.edit())

    def test_bookmark_preserves_original_and_deduplicates(self):
        event = self.events[0].to_dict()
        result = store.bookmark(self.connection, self.identifier, event, self.source, **self.edit())
        self.assertEqual(result["bookmarks"][0]["event"]["original"], event["original"])
        result = store.bookmark(self.connection, self.identifier, event, self.source, **self.edit())
        self.assertFalse(result["bookmarked"])
        self.assertEqual(result["version"], 2)

    def test_malformed_bookmark_rejected(self):
        for data in ({}, [], {"source": "unknown"}):
            with self.assertRaises((ValueError, TypeError)):
                store.bookmark(self.connection, self.identifier, data, self.source, **self.edit())

    def test_all_entry_types_append_and_retain_history(self):
        for kind in store.ENTRY_KINDS:
            store.add_entry(self.connection, self.identifier, kind, "SYNTHETIC analyst text", **self.edit())
        result = store.get_case(self.connection, self.identifier)
        self.assertEqual(len(result["entries"]), 5)
        self.assertEqual(result["version"], 6)

    def test_invalid_entry_does_not_advance_version(self):
        for kind, body in (("script", "x"), ("note", ""), ("note", "a" * 10001)):
            with self.assertRaises(ValueError):
                store.add_entry(self.connection, self.identifier, kind, body, **self.edit())
        self.assertEqual(store.get_case(self.connection, self.identifier)["version"], 1)

    def test_ownership_priority_and_escalation_are_audited(self):
        result = store.update_case(self.connection, self.identifier, {"status": "escalated", "owner": "tier-two", "priority": "P2"}, **self.edit())
        self.assertEqual((result["status"], result["owner"], result["priority"]), ("escalated", "tier-two", "P2"))
        self.assertEqual(result["audit"][-1]["payload"]["details"]["changes"]["owner"], "tier-two")

    def test_resolution_requires_classification_finding_and_resolution(self):
        for changes in ({"status": "resolved"}, {"status": "resolved", "classification": "inconclusive", "resolution": "No evidence"}):
            with self.assertRaises(ValueError):
                store.update_case(self.connection, self.identifier, changes, **self.edit())
        store.add_entry(self.connection, self.identifier, "finding", "Evidence is synthetic", **self.edit())
        result = store.update_case(self.connection, self.identifier, {"status": "resolved", "classification": "benign_positive", "resolution": "Approved training"}, **self.edit())
        self.assertEqual(result["status"], "resolved")

    def test_all_requested_classifications_supported(self):
        for classification in store.CLASSIFICATIONS:
            result = store.update_case(self.connection, self.identifier, {"classification": classification}, **self.edit())
            self.assertEqual(result["classification"], classification)

    def test_close_freezes_content_until_explicit_reopen(self):
        store.add_entry(self.connection, self.identifier, "finding", "Synthetic", **self.edit())
        store.update_case(self.connection, self.identifier, {"status": "resolved", "classification": "inconclusive", "resolution": "Training"}, **self.edit())
        store.update_case(self.connection, self.identifier, {"status": "closed"}, **self.edit())
        with self.assertRaises(ValueError):
            store.add_entry(self.connection, self.identifier, "note", "late note", **self.edit())
        with self.assertRaises(ValueError):
            store.update_case(self.connection, self.identifier, {"owner": "other"}, **self.edit())
        result = store.update_case(self.connection, self.identifier, {"status": "in_progress"}, **self.edit())
        self.assertEqual(result["status"], "in_progress")

    def test_unknown_fields_and_lifecycle_jumps_rejected(self):
        for changes in ({"sql": "DROP TABLE cases"}, {"status": "closed"}, {"classification": "malicious"}):
            with self.assertRaises(ValueError):
                store.update_case(self.connection, self.identifier, changes, **self.edit())

    def test_concurrent_updates_allow_only_one_expected_version(self):
        def worker(owner):
            try:
                with store.open_store(self.cases, writable=True) as connection:
                    store.update_case(connection, self.identifier, {"owner": owner}, expected_version=1, actor=owner, note="Concurrent synthetic edit")
                return "updated"
            except ValueError:
                return "stale"
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(worker, ("a", "b")))
        self.assertEqual(sorted(results), ["stale", "updated"])
        self.assertEqual(store.get_case(self.connection, self.identifier)["version"], 2)

    def test_transaction_error_rolls_back_entry_and_audit(self):
        self.connection.execute("CREATE TRIGGER synthetic_fail BEFORE INSERT ON case_audit BEGIN SELECT RAISE(ABORT,'synthetic failure'); END")
        with self.assertRaises(sqlite3.Error):
            store.add_entry(self.connection, self.identifier, "note", "Rollback me", **self.edit())
        self.assertEqual(store.get_case(self.connection, self.identifier)["entries"], [])
        self.assertEqual(store.get_case(self.connection, self.identifier)["version"], 1)

    def test_snapshot_and_audit_tampering_detected(self):
        self.link()
        with self.connection:
            self.connection.execute("UPDATE case_alerts SET snapshot_json='{}'")
        with self.assertRaisesRegex(ValueError, "checksum"):
            store.get_case(self.connection, self.identifier)

    def test_deleted_evidence_is_detected_by_audit_membership(self):
        self.link()
        with self.connection:
            self.connection.execute("DELETE FROM case_alerts")
        with self.assertRaisesRegex(ValueError, "membership"):
            store.get_case(self.connection, self.identifier)

    def test_case_row_tampering_detected(self):
        with self.connection:
            self.connection.execute("UPDATE cases SET owner='tampered'")
        with self.assertRaisesRegex(ValueError, "audit snapshot"):
            store.get_case(self.connection, self.identifier)

    def test_invalid_ids_versions_and_actor_rejected(self):
        for version in (True, 0, 2**63):
            with self.assertRaises(ValueError):
                store.update_case(self.connection, self.identifier, {"owner": "a"}, expected_version=version, actor="a", note="x")
        with self.assertRaises(ValueError):
            store.get_case(self.connection, "' OR 1=1 --")

    def test_list_filters_are_literal_and_paginated(self):
        self.assertEqual(len(store.list_cases(self.connection, owner="synthetic-analyst", status="open")), 1)
        self.assertEqual(store.list_cases(self.connection, owner="' OR 1=1 --"), [])
        self.assertEqual(store.list_cases(self.connection, offset=1), [])

    def test_source_alert_and_runtime_paths_are_guarded(self):
        for path in (self.source, self.alerts):
            before = path.read_bytes()
            with self.assertRaises(ValueError):
                with store.open_store(path, writable=True):
                    pass
            self.assertEqual(path.read_bytes(), before)
        with patch.object(store, "default_database", return_value=self.root / "pretend-live.db"):
            with self.assertRaises(ValueError):
                with store.open_store(self.root / "pretend-live.db", writable=True, create=True):
                    pass

    def test_source_hardlink_alias_is_guarded(self):
        alias = self.root / "source-alias.db"
        os.link(self.source, alias)
        with self.assertRaises(ValueError):
            store.guard_path(alias, [self.source])

    def test_missing_store_is_not_created_for_reads_or_updates(self):
        missing = self.root / "missing.db"
        for writable in (True, False):
            with self.assertRaises(ValueError):
                with store.open_store(missing, writable=writable):
                    pass
        self.assertFalse(missing.exists())

    def test_unknown_source_is_inspected_only_over_read_only_connection(self):
        connect = sqlite3.connect
        with patch.object(store.sqlite3, "connect", wraps=connect) as observed:
            with self.assertRaises(ValueError):
                with store.open_store(self.source, writable=True):
                    pass
        self.assertTrue(observed.call_args.kwargs["uri"])
        self.assertTrue(observed.call_args.args[0].endswith("?mode=ro"))
        self.assertEqual(observed.call_count, 1)

    def test_empty_file_not_initialized_by_mutation_open(self):
        empty = self.root / "empty.db"
        empty.touch()
        with self.assertRaises(ValueError):
            with store.open_store(empty, writable=True):
                pass
        self.assertEqual(empty.read_bytes(), b"")
