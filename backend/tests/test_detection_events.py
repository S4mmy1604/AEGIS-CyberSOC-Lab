"""Synthetic source adapter regressions and temporary read-only snapshot tests."""

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from backend.app.database import import_events, initialize_database
from backend.app.detection import events
from backend.app.detection.models import canonical, timestamp, utc
from backend.app.linux_database import import_linux_events, initialize_linux_database
from scripts.linux.journal_common import normalize_record
from backend.tests.detection_fixtures import BASE, linux, linux_source, windows, windows_source


class EventAdapterTests(unittest.TestCase):
    def test_windows_source_message_identity_and_endpoint_preserved(self):
        event = windows(CommandLine="powershell.exe -Command Get-Date")
        self.assertEqual(event.original["Message"], "SYNTHETIC TEST FIXTURE ONLY")
        self.assertEqual(event.source, "windows_sysmon")
        self.assertEqual(event.endpoint, "windows:synthetic-win")
        self.assertEqual(event.account_key, "windows_sysmon:lab\\synthetic-alice")
        self.assertEqual(event.to_dict()["time"], "2026-12-13T00:00:00.000000Z")

    def test_windows_missing_optional_fields_not_invented(self):
        event = windows(Computer=None, User=None, Image=None, UtcTime=None)
        self.assertIsNone(event.hostname)
        self.assertIsNone(event.endpoint)
        self.assertIsNone(event.account)
        self.assertIsNone(event.time)
        self.assertTrue(event.notices)

    def test_windows_malformed_fields_retained_without_crash(self):
        event = windows(Computer=["synthetic"], CommandLine=42, User={"bad": True})
        self.assertIsNone(event.hostname)
        self.assertIsNone(event.command_line)
        self.assertIsNone(event.account)
        self.assertEqual(event.original["CommandLine"], 42)

    def test_source_fingerprint_mismatch_rejected(self):
        source = windows_source()
        with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
            events.adapt_windows({"id": 1, "event_id": 1, "source_json": canonical(source), "fingerprint": "0" * 64})

    def test_invalid_ids_and_original_json_rejected(self):
        for row in ({"id": True}, {"id": 0}, {"id": 1, "fingerprint": "synthetic-invalid"},
                    {"id": 1, "fingerprint": "a" * 64, "source_json": "[]"},
                    {"id": 1, "fingerprint": "a" * 64, "source_json": "{"}):
            with self.subTest(row=row), self.assertRaises(ValueError):
                events.adapt_windows(row)

    def test_missing_or_unsupported_event_id_not_assumed(self):
        for value in (None, True, 3, "1"):
            source = windows_source(EventId=value)
            fp = hashlib.sha256(canonical({k: v for k, v in source.items() if k != "Warnings"}).encode()).hexdigest()
            with self.subTest(value=value), self.assertRaises(ValueError):
                events.adapt_windows({"id": 1, "event_id": value, "source_json": canonical(source), "fingerprint": fp})

    def test_ssh_success_account_address_and_service(self):
        event = linux(MESSAGE="Accepted publickey for synthetic-alice from 2001:db8::1 port 54321 ssh2")
        self.assertEqual((event.outcome, event.account, event.remote_ip, event.service),
                         ("success", "synthetic-alice", "2001:db8::1", "ssh"))
        self.assertEqual(event.account_key, "linux_journal:synthetic-alice")

    def test_ssh_invalid_user_failure_recognized(self):
        event = linux(MESSAGE="Failed password for invalid user synthetic-bob from 192.0.2.11 port 42 ssh2")
        self.assertEqual(event.account, "synthetic-bob")
        self.assertEqual(event.outcome, "failure")

    def test_ssh_message_requires_source_context(self):
        event = linux(_COMM="unrelated", SYSLOG_IDENTIFIER="unrelated", _SYSTEMD_UNIT="unrelated.service")
        self.assertIsNone(event.outcome)

    def test_ssh_unit_alone_can_supply_genuine_source_context(self):
        event = linux(_COMM=None, SYSLOG_IDENTIFIER=None)
        self.assertEqual(event.outcome, "failure")

    def test_session_open_is_not_assumed_successful_ssh_authentication(self):
        event = linux(MESSAGE="pam_unix(sshd:session): session opened for user synthetic-alice")
        self.assertIsNone(event.outcome)

    def test_pam_failure_extracts_only_explicit_account_and_address(self):
        event = linux(_COMM="sudo", SYSLOG_IDENTIFIER="sudo",
                      MESSAGE="pam_unix(sudo:auth): authentication failure; logname= ; rhost=192.0.2.20 user=synthetic-alice")
        self.assertEqual((event.service, event.account, event.remote_ip), ("pam:sudo", "synthetic-alice", "192.0.2.20"))

    def test_pam_missing_identity_not_inferred_from_uid(self):
        event = linux(MESSAGE="pam_unix(login:auth): authentication failure; uid=1000")
        self.assertEqual(event.outcome, "failure")
        self.assertIsNone(event.account)

    def test_sudo_command_retains_origin_and_target(self):
        message = "synthetic-alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id"
        event = linux(_COMM="sudo", SYSLOG_IDENTIFIER="sudo", MESSAGE=message)
        self.assertEqual((event.account, event.target_account, event.command_line), ("synthetic-alice", "root", "/usr/bin/id"))
        self.assertEqual(event.message, message)

    def test_journal_microseconds_and_optional_malformed_fields(self):
        event = linux(__REALTIME_TIMESTAMP="1797120000123456", _HOSTNAME=None, MESSAGE=[1, 2])
        self.assertEqual(event.time.microsecond, 123456)
        self.assertIsNone(event.message)
        self.assertEqual(event.original["MESSAGE"], [1, 2])

    def test_invalid_timestamps_do_not_use_ingestion_time(self):
        for raw in (None, "not-time", "2026-12-13T01:02:03", 42):
            self.assertIsNone(windows(UtcTime=raw).time)
        self.assertIsNone(linux(__REALTIME_TIMESTAMP="9" * 100).time)

    def test_offset_timestamps_normalize_and_naive_is_rejected(self):
        self.assertEqual(timestamp("2026-12-13T11:00:00+11:00"), BASE)
        self.assertIsNone(timestamp("2026-12-13T00:00:00"))
        self.assertEqual(utc(BASE), "2026-12-13T00:00:00.000000Z")

    def test_machine_or_boot_change_preserves_distinct_source_identity(self):
        first, second = linux(), linux(_BOOT_ID="synthetic-new-boot")
        self.assertNotEqual(first.key, second.key)
        self.assertEqual(first.endpoint, second.endpoint)
        self.assertNotEqual(first.endpoint, linux(_MACHINE_ID="synthetic-other-machine").endpoint)

    def test_blank_optional_identity_fields_retain_phase1_fingerprint_semantics(self):
        event = linux(_MACHINE_ID="", _HOSTNAME="", _BOOT_ID="")
        self.assertIsNone(event.endpoint)
        self.assertEqual(event.original["_MACHINE_ID"], "")

    def test_malformed_optional_machine_identity_is_not_invented(self):
        event = linux(_MACHINE_ID=["synthetic-binary"])
        self.assertEqual(event.endpoint, "linux:host:synthetic-kali")
        self.assertTrue(event.notices)

    def test_invalid_ssh_source_port_is_not_correlated(self):
        event = linux(MESSAGE="Failed password for synthetic-alice from 192.0.2.10 port 99999 ssh2")
        self.assertIsNone(event.remote_ip)
        self.assertTrue(event.notices)


class SourceSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "synthetic.db"
        with closing(sqlite3.connect(self.db)) as c:
            initialize_database(c)
            initialize_linux_database(c)
            import_events(c, [windows_source(0), windows_source(1), windows_source(2, UtcTime=None)])
            import_linux_events(c, [normalize_record(linux_source(3))])

    def test_consistent_snapshot_reads_both_tables_without_writing(self):
        before = self.db.read_bytes()
        real_connect = sqlite3.connect
        with patch.object(events.sqlite3, "connect", wraps=real_connect) as connect:
            loaded, stats, notices = events.load_events(self.db)
        self.assertEqual(len(loaded), 4)
        self.assertEqual(stats["missing_timestamps"], 1)
        self.assertEqual(notices, [])
        self.assertTrue(connect.call_args.args[0].endswith("?mode=ro"))
        self.assertEqual(before, self.db.read_bytes())

    def test_time_filter_is_half_open_and_excludes_unknown_times(self):
        loaded, stats, _ = events.load_events(self.db, since=BASE, until=BASE + timedelta(seconds=1))
        self.assertEqual(len(loaded), 1)
        self.assertEqual(stats["filtered_events"], 3)

    def test_max_events_aborts_rather_than_truncates(self):
        with self.assertRaisesRegex(ValueError, "refusing incomplete"):
            events.load_events(self.db, max_events=3)

    def test_malformed_original_source_is_reported_with_row_link(self):
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("UPDATE events SET source_json='{' WHERE id=1")
        loaded, stats, notices = events.load_events(self.db)
        self.assertEqual(len(loaded), 3)
        self.assertEqual(stats["invalid_rows"], 1)
        self.assertEqual((notices[0]["table"], notices[0]["id"]), ("events", 1))

    def test_missing_source_never_created(self):
        path = self.db.with_name("absent.db")
        with self.assertRaises(sqlite3.OperationalError):
            events.load_events(path)
        self.assertFalse(path.exists())

    def test_bad_time_ranges_rejected(self):
        with self.assertRaises(ValueError):
            events.load_events(self.db, since=BASE, until=BASE)

    def test_source_limit_bounds_are_strict(self):
        for value in (True, 0, -1, 1000001):
            with self.subTest(value=value), self.assertRaises(ValueError):
                events.load_events(self.db, max_events=value)
