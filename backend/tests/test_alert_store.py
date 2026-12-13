"""Persistent alert regressions: isolated SQLite, synthetic evidence, no live state."""

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

from backend.app import alert_store as store
from backend.app.database import initialize_database
from backend.app.detection.config import validate
from backend.app.detection.engine import run
from backend.tests.detection_fixtures import BASE, linux, windows


class AlertStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "alerts.db"
        self.connection = sqlite3.connect(self.db)
        self.addCleanup(self.connection.close)
        store.initialize(self.connection)
        self.config = validate()
        self.candidates = run([windows(Image="wevtutil.exe", CommandLine="wevtutil cl Security")], correlate=False, now=BASE)["findings"]

    def execute(self, candidates=None, config=None):
        run_id = store.start_run(self.connection, self.root / "synthetic-source.db", config or self.config)
        result = store.complete_run(self.connection, run_id, self.candidates if candidates is None else candidates, {"synthetic": True})
        return run_id, result

    def test_schema_creation_is_idempotent_and_has_foreign_keys(self):
        store.initialize(self.connection)
        names = {r[0] for r in self.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(names, store.TABLES)
        self.assertEqual(self.connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_first_execution_stores_alert_evidence_and_initial_history(self):
        run_id, result = self.execute()
        self.assertEqual(result, {"inserted": 1, "duplicates": 0})
        alert = store.get_alert(self.connection, 1)
        self.assertEqual((alert["status"], alert["version"], alert["severity"]), ("open", 1, "High"))
        self.assertEqual(alert["evidence"][0]["original"]["Message"], "SYNTHETIC TEST FIXTURE ONLY")
        self.assertEqual(alert["first_run_id"], run_id)
        self.assertEqual(len(alert["history"]), 1)
        self.assertEqual(store.get_run(self.connection, run_id)["status"], "completed")

    def test_repeated_execution_deduplicates_alerts_and_retains_run_observations(self):
        self.execute()
        second, result = self.execute()
        self.assertEqual(result, {"inserted": 0, "duplicates": 1})
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
        self.assertEqual(len(store.list_runs(self.connection)), 2)
        self.assertTrue(store.get_run(self.connection, second)["observations"][0]["duplicate"])
        self.assertEqual(len(store.get_alert(self.connection, 1)["history"]), 1)

    def test_restart_preserves_deduplication(self):
        self.execute()
        with closing(sqlite3.connect(self.db)) as restarted:
            store.initialize(restarted)
            run_id = store.start_run(restarted, self.root / "synthetic-source.db", self.config)
            self.assertEqual(store.complete_run(restarted, run_id, self.candidates, {})["duplicates"], 1)

    def test_concurrent_executions_cannot_create_duplicate_alerts(self):
        def worker():
            with closing(sqlite3.connect(self.db, timeout=10)) as connection:
                store.initialize(connection)
                run_id = store.start_run(connection, "synthetic-source.db", self.config)
                return store.complete_run(connection, run_id, self.candidates, {})
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: worker(), range(2)))
        self.assertEqual(sum(result["inserted"] for result in results), 1)
        self.assertEqual(sum(result["duplicates"] for result in results), 1)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)

    def test_different_source_evidence_creates_distinct_alert(self):
        self.execute()
        extra = run([windows(1, Image="wevtutil.exe", CommandLine="wevtutil cl Security")], correlate=False)["findings"]
        self.assertEqual(self.execute(extra)[1]["inserted"], 1)

    def test_changed_risk_tuning_preserves_original_alert_and_records_new_observation(self):
        self.execute()
        config = {"rules": {"WIN-LOG-001": {"score": 95}}}
        event = self.candidates[0].evidence[0]
        revised = run([event], config, correlate=False)["findings"]
        run_id, result = self.execute(revised, config)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(store.get_alert(self.connection, 1)["score"], 75)
        self.assertEqual(store.get_run(self.connection, run_id)["observations"][0]["finding"]["score"], 95)

    def test_invalid_later_finding_rolls_back_all_alerts_and_links(self):
        run_id = store.start_run(self.connection, "synthetic-source.db", self.config)
        bad = replace(self.candidates[0], rule_id="INVALID")
        with self.assertRaises(ValueError):
            store.complete_run(self.connection, run_id, [self.candidates[0], bad], {})
        for table in ("alerts", "alert_evidence", "alert_entities", "run_alerts", "alert_history"):
            self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0], 0)
        self.assertEqual(store.get_run(self.connection, run_id)["status"], "running")
        store.fail_run(self.connection, run_id, "SYNTHETIC invalid finding")
        self.assertEqual(store.get_run(self.connection, run_id)["status"], "failed")

    def test_storage_error_rolls_back_complete_execution(self):
        self.connection.execute("CREATE TRIGGER synthetic_failure BEFORE INSERT ON alert_evidence BEGIN SELECT RAISE(ABORT,'synthetic error'); END")
        run_id = store.start_run(self.connection, "synthetic-source.db", self.config)
        with self.assertRaises(sqlite3.IntegrityError):
            store.complete_run(self.connection, run_id, self.candidates, {})
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0)

    def test_empty_run_is_recorded_without_alerts(self):
        run_id, result = self.execute([])
        self.assertEqual(result, {"inserted": 0, "duplicates": 0})
        self.assertEqual(store.get_run(self.connection, run_id)["status"], "completed")

    def test_completed_run_cannot_be_committed_twice(self):
        run_id, _ = self.execute()
        with self.assertRaises(ValueError):
            store.complete_run(self.connection, run_id, self.candidates, {})

    def test_tampered_evidence_snapshot_refused(self):
        candidate = self.candidates[0]
        event = replace(candidate.evidence[0], command_line="SYNTHETIC tampered")
        with self.assertRaisesRegex(ValueError, "differs from"):
            self.execute([replace(candidate, evidence=(event,))])

    def test_tampered_source_fingerprint_refused(self):
        candidate = self.candidates[0]
        event = replace(candidate.evidence[0], fingerprint="0" * 64)
        with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
            self.execute([replace(candidate, evidence=(event,))])

    def test_linux_identity_with_changed_original_content_is_not_silently_deduplicated(self):
        first = run([linux()], correlate=False)["findings"]
        self.execute(first)
        changed = run([linux(MESSAGE="Failed password for synthetic-bob from 192.0.2.10 port 54321 ssh2")], correlate=False)["findings"]
        before = store.get_alert(self.connection, 1)
        with self.assertRaisesRegex(ValueError, "Conflicting original evidence"):
            self.execute(changed)
        self.assertEqual(store.get_alert(self.connection, 1), before)

    def test_duplicate_with_changed_derived_windows_warnings_is_compatible(self):
        self.execute()
        newer = run([windows(Image="wevtutil.exe", CommandLine="wevtutil cl Security", Warnings=["SYNTHETIC new parser notice"])], correlate=False)["findings"]
        self.assertEqual(self.execute(newer)[1]["duplicates"], 1)

    def test_source_clone_with_different_row_id_retains_original_and_latest_locators(self):
        self.execute()
        candidate = self.candidates[0]
        cloned = replace(candidate, evidence=(replace(candidate.evidence[0], record_id=44),))
        clone = self.root / "synthetic-restored-copy.db"
        run_id = store.start_run(self.connection, clone, self.config)
        self.assertEqual(store.complete_run(self.connection, run_id, [cloned], {})["duplicates"], 1)
        self.assertEqual(store.get_alert(self.connection, 1)["evidence"][0]["record_id"], 1)
        latest = store.get_run(self.connection, run_id)
        self.assertEqual(latest["source_database"], str(clone.resolve()))
        self.assertEqual(latest["observations"][0]["finding"]["evidence"][0]["record_id"], 44)

    def test_invalid_risk_mapping_and_duplicate_evidence_refused(self):
        candidate = self.candidates[0]
        invalid = [replace(candidate, techniques=("T0000",)), replace(candidate, risk_factors=(("bad", True),)),
                   replace(candidate, evidence=candidate.evidence * 2)]
        for item in invalid:
            with self.subTest(item=item.rule_id), self.assertRaises(ValueError):
                self.execute([item])

    def test_unknown_or_source_database_schema_is_not_modified(self):
        source = self.root / "source.db"
        with closing(sqlite3.connect(source)) as c:
            initialize_database(c)
        before = source.read_bytes()
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            with store.open_store(source, writable=True):
                pass
        self.assertEqual(source.read_bytes(), before)

    def test_source_output_alias_refused_before_schema_access(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            store.guard_path(self.db, self.db.parent / "." / self.db.name)

    def test_source_output_hardlink_alias_refused(self):
        alias = self.root / "synthetic-hardlink.db"
        os.link(self.db, alias)
        with self.assertRaisesRegex(ValueError, "separate"):
            store.guard_path(alias, self.db)

    def test_protected_runtime_output_refused_without_opening_it(self):
        protected = self.root / "pretend-runtime.db"
        with patch.object(store, "default_database", return_value=protected):
            with self.assertRaisesRegex(ValueError, "separate"):
                with store.open_store(protected, writable=True):
                    pass
        self.assertFalse(protected.exists())

    def test_alert_lifecycle_and_audit_version(self):
        self.execute()
        first = store.transition(self.connection, 1, "acknowledged", actor="synthetic-student", note="Reviewed fixture", expected_version=1)
        second = store.transition(self.connection, 1, "in_progress", actor="synthetic-student", note="Checking evidence", expected_version=2)
        final = store.transition(self.connection, 1, "resolved", actor="synthetic-student", note="Synthetic exercise complete", expected_version=3)
        self.assertEqual(first["version"], 2)
        self.assertEqual(second["version"], 3)
        self.assertEqual(final["version"], 4)
        self.assertIsNotNone(final["closed_at_utc"])
        self.assertEqual(len(final["history"]), 4)

    def test_stale_version_and_invalid_transition_do_not_change_alert(self):
        self.execute()
        store.transition(self.connection, 1, "resolved", actor="synthetic", note="Approved test", expected_version=1)
        before = store.get_alert(self.connection, 1)
        for target, version in (("open", 1), ("acknowledged", 2)):
            with self.assertRaises(ValueError):
                store.transition(self.connection, 1, target, actor="synthetic", note="stale or invalid", expected_version=version)
        self.assertEqual(store.get_alert(self.connection, 1), before)

    def test_false_positive_requires_note_and_can_be_reopened(self):
        self.execute()
        with self.assertRaises(ValueError):
            store.transition(self.connection, 1, "false_positive", actor="synthetic", note="", expected_version=1)
        store.transition(self.connection, 1, "false_positive", actor="synthetic", note="Approved synthetic maintenance", expected_version=1)
        reopened = store.transition(self.connection, 1, "open", actor="synthetic", note="Recheck fixture", expected_version=2)
        self.assertEqual(reopened["version"], 3)
        self.assertIsNone(reopened["closed_at_utc"])

    def test_repeat_detection_does_not_reopen_resolved_alert(self):
        self.execute()
        store.transition(self.connection, 1, "resolved", actor="synthetic", note="Reviewed", expected_version=1)
        before = store.get_alert(self.connection, 1)
        self.execute()
        self.assertEqual(store.get_alert(self.connection, 1), before)

    def test_parameterized_filters_and_pagination(self):
        self.execute()
        self.assertEqual(len(store.list_alerts(self.connection, severity="High", status="open", rule_id="WIN-LOG-001", hostname="SYNTHETIC-WIN", account="LAB\\synthetic-alice")), 1)
        self.assertEqual(store.list_alerts(self.connection, hostname="' OR 1=1 --"), [])
        self.assertEqual(store.list_alerts(self.connection, offset=1), [])
        self.assertEqual(store.list_alerts(self.connection, severity="Low"), [])

    def test_source_event_time_filter_and_literal_search(self):
        self.execute()
        self.assertEqual(len(store.list_alerts(self.connection, since="2026-12-13T00:00:00Z", until="2026-12-13T00:00:01Z")), 1)
        self.assertEqual(store.list_alerts(self.connection, until="2026-12-13T00:00:00Z"), [])
        self.assertEqual(len(store.list_alerts(self.connection, query="clearing")), 1)
        self.assertEqual(store.list_alerts(self.connection, query="' OR 1=1 --"), [])

    def test_invalid_query_bounds_and_filters_refused(self):
        for values in ({"limit": 0}, {"offset": -1}, {"offset": 2**63}, {"severity": "urgent"}, {"status": "gone"},
                       {"rule_id": "unknown"}, {"since": "2026-12-13"}):
            with self.assertRaises(ValueError):
                store.list_alerts(self.connection, **values)

    def test_oversized_alert_id_is_rejected_before_sql(self):
        with self.assertRaises(ValueError):
            store.get_alert(self.connection, 2**63)

    def test_missing_alert_and_run_refused(self):
        with self.assertRaises(ValueError):
            store.get_alert(self.connection, 999)
        with self.assertRaises(ValueError):
            store.get_run(self.connection, "synthetic-missing")

    def test_foreign_key_integrity_and_failed_history(self):
        run_id = store.start_run(self.connection, "synthetic-source.db", self.config, {"correlate": True})
        store.fail_run(self.connection, run_id, "SYNTHETIC failed input")
        result = store.get_run(self.connection, run_id)
        self.assertEqual(result["options"], {"correlate": True})
        self.assertIn("failed input", result["error"])
        self.assertEqual(self.connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        with self.assertRaises(ValueError):
            store.fail_run(self.connection, run_id, "cannot overwrite prior outcome")
