"""SYNTHETIC Windows/Linux hunts, IOC input safety, expiry and no network calls."""

import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from backend.app.database import import_events
from backend.app.investigation import hunting, iocs
from backend.tests.detection_fixtures import windows_source
from backend.tests.detection_fixtures import linux
from backend.app.detection.models import canonical, utc
from backend.tests.investigation_fixtures import InvestigationFixture


class HuntingTests(InvestigationFixture, unittest.TestCase):
    def test_all_events_both_platforms_and_source_hash_unchanged(self):
        before = self.source.read_bytes()
        result = hunting.search(self.source)
        self.assertEqual(result["total"], 14)
        self.assertEqual({e["source"] for e in result["events"]}, {"windows_sysmon", "linux_journal"})
        self.assertEqual(before, self.source.read_bytes())

    def test_endpoint_and_account_exact_identity(self):
        self.assertEqual(hunting.search(self.source, endpoint="synthetic-win")["total"], 5)
        self.assertEqual(hunting.search(self.source, account="LAB\\SYNTHETIC-ALICE")["total"], 5)
        self.assertEqual(hunting.search(self.source, account="synthetic-alice")["total"], 8)
        self.assertEqual(hunting.search(self.source, account="SYNTHETIC-ALICE")["total"], 0)

    def test_process_search_windows_and_linux(self):
        self.assertEqual(hunting.search(self.source, process="POWERSHELL")["total"], 2)
        self.assertEqual(hunting.search(self.source, process="sudo")["total"], 2)
        self.assertEqual(hunting.search(self.source, process="SUDO")["total"], 0)

    def test_ip_and_literal_command_line_search(self):
        self.assertEqual(hunting.search(self.source, ip="198.51.100.8")["total"], 6)
        self.assertEqual(hunting.search(self.source, command_line="delete shadows")["total"], 1)
        self.assertEqual(hunting.search(self.source, command_line="%_")["total"], 0)

    def test_event_types(self):
        for name, count in (("process_creation", 5), ("auth_failure", 5), ("auth_success", 1), ("sudo_command", 2), ("journal_record", 1)):
            self.assertEqual(hunting.search(self.source, event_type=name)["total"], count)

    def test_pagination_is_stable_with_total(self):
        all_results = hunting.search(self.source)
        result = hunting.search(self.source, limit=2, offset=3)
        self.assertEqual(result["events"], all_results["events"][3:5])
        self.assertEqual(result["total"], 14)
        self.assertEqual(hunting.search(self.source, offset=100)["events"], [])

    def test_time_window_is_half_open_and_accepts_offsets(self):
        result = hunting.search(self.source, since="2026-12-13T11:00:10+11:00", until="2026-12-13T00:00:20Z")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["events"][0]["time"], "2026-12-13T00:00:10.000000Z")

    def test_attributed_file_hash_is_separate_from_event_fingerprint(self):
        raw = "a" * 64
        with closing(sqlite3.connect(self.source)) as connection:
            import_events(connection, windows_source(100, Message="SYNTHETIC\nHashes: SHA256=" + raw))
        result = hunting.search(self.source, hash=raw)
        self.assertEqual(result["total"], 1)
        self.assertNotEqual(result["events"][0]["fingerprint"], raw)
        self.assertEqual(hunting.search(self.source, fingerprint=result["events"][0]["fingerprint"])["total"], 1)

    def test_sql_injection_strings_are_literal(self):
        for key in ("endpoint", "account", "process", "command_line", "fingerprint"):
            self.assertEqual(hunting.search(self.source, **{key: "' OR 1=1; DROP TABLE events; --"})["total"], 0)

    def test_malformed_filters_and_windows_rejected(self):
        for values in ({"source": "linux"}, {"event_type": "anything"}, {"process": []}, {"ip": "999.1.1.1"},
                       {"hash": "bad"}, {"since": "2026-12-13"}, {"limit": 0}, {"offset": True},
                       {"since": "2026-12-14T00:00:00Z", "until": "2026-12-13T00:00:00Z"}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                hunting.search(self.source, **values)

    def test_missing_source_not_created_and_scan_ceiling_not_truncated(self):
        missing = self.root / "missing.db"
        with self.assertRaises(sqlite3.Error):
            hunting.search(missing)
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError):
            hunting.search(self.source, max_events=2)

    def test_invalid_original_evidence_fails_whole_hunt(self):
        with closing(sqlite3.connect(self.source)) as connection, connection:
            connection.execute("UPDATE events SET source_json='{' WHERE id=1")
        with self.assertRaisesRegex(ValueError, "no partial hunt"):
            hunting.search(self.source)

    def test_legacy_pam_false_positive_is_huntable_without_authentication_claim(self):
        event = linux(100, _COMM="systemd", SYSLOG_IDENTIFIER="systemd", MESSAGE="SYNTHETIC systemd startup (+PAM +AUDIT)")
        with closing(sqlite3.connect(self.source)) as connection, connection:
            connection.execute("""INSERT INTO linux_events
                (event_source,category,journal_cursor,original_json,ingested_at_utc,fingerprint)
                VALUES ('linux_journal','pam',?,?,?,?)""",
                (event.original["__CURSOR"], canonical(event.original), utc(event.time), event.fingerprint))
        result = hunting.search(self.source, fingerprint=event.fingerprint)
        self.assertEqual(result["events"][0]["event_type"], "journal_record")
        self.assertIsNone(result["events"][0]["outcome"])
        self.assertEqual(hunting.search(self.source, event_type="auth_failure")["total"], 5)


class IOCTests(InvestigationFixture, unittest.TestCase):
    def item(self, **changes):
        return dict(type="ip", value="198.51.100.8", provenance="SYNTHETIC local feed", confidence=80, **changes)

    def test_import_provenance_confidence_and_repeat_dedup(self):
        data = [self.item()]
        self.assertEqual(iocs.import_iocs(self.connection, data, "analyst"), {"inserted": 1, "duplicates": 0})
        self.assertEqual(iocs.import_iocs(self.connection, data, "analyst"), {"inserted": 0, "duplicates": 1})
        result = iocs.list_iocs(self.connection)["indicators"][0]
        self.assertEqual((result["provenance"], result["confidence"]), ("SYNTHETIC local feed", 80))
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM ioc_imports").fetchone()[0], 2)

    def test_ip_domain_hash_normalization(self):
        self.assertEqual(hunting.indicator("ip", "2001:0db8::1"), "2001:db8::1")
        self.assertEqual(hunting.indicator("domain", "EXAMPLE.invalid."), "example.invalid")
        self.assertEqual(hunting.indicator("domain", "bücher.example"), "xn--bcher-kva.example")
        for length, name in ((32, "md5"), (40, "sha1"), (64, "sha256")):
            self.assertEqual(hunting.indicator("hash", "A" * length), name + ":" + "a" * length)

    def test_invalid_indicator_types_and_values(self):
        for kind, value in (("url", "https://example.invalid"), ("domain", "*.example.invalid"), ("domain", "192.0.2.1"),
                            ("domain", "a..invalid"), ("ip", "192.0.2.1/24"), ("hash", "z" * 64), ("hash", "sha1:" + "a" * 64)):
            with self.subTest(kind=kind, value=value), self.assertRaises(ValueError):
                hunting.indicator(kind, value)

    def test_invalid_later_indicator_rolls_back_whole_import(self):
        with self.assertRaises(ValueError):
            iocs.import_iocs(self.connection, [self.item(), {"type": "ip", "value": "bad"}], "analyst")
        self.assertEqual(iocs.list_iocs(self.connection)["total"], 0)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM ioc_imports").fetchone()[0], 0)

    def test_same_indicator_different_provenance_retained_but_conflict_rejected(self):
        iocs.import_iocs(self.connection, [self.item()], "analyst")
        second = self.item(); second["provenance"] = "SYNTHETIC revised feed"
        iocs.import_iocs(self.connection, [second], "analyst")
        bad = self.item(); bad["confidence"] = 20
        with self.assertRaisesRegex(ValueError, "provenance conflict"):
            iocs.import_iocs(self.connection, [bad], "analyst")
        self.assertEqual(iocs.list_iocs(self.connection)["total"], 2)

    def test_expiry_inclusive_boundary_and_confidence(self):
        item = self.item(expires_at="2026-12-13T00:02:00Z")
        iocs.import_iocs(self.connection, [item], "analyst")
        self.assertEqual(iocs.list_iocs(self.connection, active_at="2026-12-13T00:01:59.999999Z")["total"], 1)
        self.assertEqual(iocs.list_iocs(self.connection, active_at="2026-12-13T00:02:00Z")["total"], 0)
        self.assertEqual(iocs.list_iocs(self.connection, min_confidence=81)["total"], 0)

    def test_invalid_confidence_expiry_and_unknown_fields(self):
        for extra in ({"confidence": True}, {"confidence": 101}, {"expires_at": "2026-12-13"}, {"extra": "bad"}):
            item = self.item(); item.update(extra)
            with self.assertRaises(ValueError):
                iocs.import_iocs(self.connection, [item], "analyst")

    def test_matches_ips_domains_and_hashes_without_network_or_source_writes(self):
        items = [self.item(), {"type": "domain", "value": "example.invalid", "confidence": 60, "provenance": "SYNTHETIC feed"},
                 {"type": "hash", "value": "a" * 64, "confidence": 70, "provenance": "SYNTHETIC feed"}]
        with closing(sqlite3.connect(self.source)) as connection:
            import_events(connection, windows_source(100, Message="SYNTHETIC SHA256=" + "a" * 64))
        iocs.import_iocs(self.connection, items, "analyst")
        before = self.source.read_bytes()
        with patch("socket.getaddrinfo", side_effect=AssertionError("No network permitted")):
            result = iocs.match(self.connection, self.source, as_of="2026-12-13T00:03:00Z")
        self.assertEqual(result["total"], 8)
        self.assertEqual(before, self.source.read_bytes())
        self.assertEqual({m["indicator"]["type"] for m in result["matches"]}, {"ip", "domain", "hash"})

    def test_domain_substrings_do_not_match_other_domains(self):
        iocs.import_iocs(self.connection, [{"type": "domain", "value": "ample.invalid", "provenance": "SYNTHETIC", "confidence": 50}], "analyst")
        self.assertEqual(iocs.match(self.connection, self.source)["total"], 0)

    def test_match_expiry_as_of_and_pagination(self):
        iocs.import_iocs(self.connection, [self.item(expires_at="2026-12-13T00:02:00Z")], "analyst")
        result = iocs.match(self.connection, self.source, as_of="2026-12-13T00:01:00Z", limit=2, offset=1)
        self.assertEqual((result["total"], len(result["matches"])), (6, 2))
        self.assertEqual(iocs.match(self.connection, self.source, as_of="2026-12-13T00:02:00Z")["total"], 0)

    def test_match_ceiling_refuses_incomplete_output(self):
        iocs.import_iocs(self.connection, [self.item()], "analyst")
        with self.assertRaisesRegex(ValueError, "no truncated"):
            iocs.match(self.connection, self.source, max_matches=1)

    def test_import_envelope_and_empty_array(self):
        self.assertEqual(iocs.import_iocs(self.connection, {"version": 1, "indicators": []}, "analyst")["inserted"], 0)
        with self.assertRaises(ValueError):
            iocs.import_iocs(self.connection, {"version": True, "indicators": []}, "analyst")

    def test_ioc_tampering_detected(self):
        iocs.import_iocs(self.connection, [self.item()], "analyst")
        with self.connection:
            self.connection.execute("UPDATE iocs SET indicator_json='{}'")
        with self.assertRaises(ValueError):
            iocs.list_iocs(self.connection)
