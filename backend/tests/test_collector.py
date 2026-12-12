"""SYNTHETIC transfer batches only; never access live shared folders or databases."""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app import collector
from backend.app.database import count_events, recent_events


def synthetic_event():
    return {
        "EventID": 1, "Computer": "SYNTHETIC-ENDPOINT",
        "TimeCreated": "/Date(1704067200123)/",
        "Message": "Process Create:\r\nUtcTime: 2024-01-01 00:00:00.123\r\n"
                   "Image: C:\\Synthetic\\test.exe\r\nCommandLine: test.exe\r\n"
                   "ParentImage: C:\\Synthetic\\parent.exe\r\nProcessGuid: synthetic-guid\r\n"
                   "ProcessId: 123\r\nUser: SYNTHETIC\\user",
    }


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.incoming = self.root / "incoming"
        self.incoming.mkdir()
        self.db = self.root / "state" / "collector.db"
        self.db.parent.mkdir()
        self.connection = sqlite3.connect(self.db)
        self.addCleanup(lambda: self.connection.close())
        collector.initialize_collector(self.connection)

    def write_batch(self, name="batch.json", data=None, encoding="utf-8"):
        path = self.incoming / name
        path.write_text(json.dumps([synthetic_event()] if data is None else data), encoding=encoding)
        return path

    def scan(self):
        return collector.scan_once(self.connection, self.incoming, settle_seconds=0)

    def checkpoint_count(self):
        return self.connection.execute("SELECT COUNT(*) FROM collector_batches").fetchone()[0]

    def test_initial_ingestion_preserves_identity_timestamp_and_evidence(self):
        source = self.write_batch()
        before = source.read_bytes()
        result = self.scan()
        self.assertEqual(result, dict(processed=1, inserted=1, duplicates=0, skipped=0, errors=0))
        row, = recent_events(self.connection)
        self.assertEqual(row["computer"], "SYNTHETIC-ENDPOINT")
        self.assertEqual(row["timestamp_utc"], "2024-01-01T00:00:00.123000Z")
        self.assertEqual(row["original_message"], synthetic_event()["Message"])
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual(self.checkpoint_count(), 1)

    def test_repeated_poll_is_checkpointed(self):
        self.write_batch()
        self.scan()
        with patch.object(collector, "parse_events", side_effect=AssertionError("Should not reparse")):
            result = self.scan()
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(count_events(self.connection), 1)

    def test_restart_preserves_checkpoint(self):
        self.write_batch()
        self.scan()
        self.connection.close()
        self.connection = sqlite3.connect(self.db)
        collector.initialize_collector(self.connection)
        self.assertEqual(self.scan()["skipped"], 1)
        self.assertEqual(self.checkpoint_count(), 1)

    def test_duplicate_batches_share_event_fingerprint(self):
        self.write_batch("first.json")
        self.write_batch("second.json")
        result = self.scan()
        self.assertEqual((result["processed"], result["inserted"], result["duplicates"]), (2, 1, 1))
        self.assertEqual(count_events(self.connection), 1)
        self.assertEqual(self.checkpoint_count(), 2)

    def test_tmp_ignored_then_completed_rename_is_ingested(self):
        source = self.write_batch("batch.tmp")
        original = source.read_bytes()
        self.assertEqual(self.scan()["skipped"], 1)
        self.assertEqual(count_events(self.connection), 0)
        # SYNTHETIC producer performs the completion rename, never the collector.
        target = source.with_suffix(".json")
        source.rename(target)
        self.assertEqual(self.scan()["inserted"], 1)
        self.assertEqual(target.read_bytes(), original)

    def test_changing_file_is_deferred_and_recovers(self):
        self.write_batch()
        with patch.object(collector, "_signature", side_effect=[("before",), ("after",)]):
            self.assertEqual(self.scan()["skipped"], 1)
        self.assertEqual(self.checkpoint_count(), 0)
        self.assertEqual(self.scan()["inserted"], 1)

    def test_file_changed_during_read_is_deferred(self):
        source = self.write_batch()
        signature = collector._signature(source)
        with patch.object(collector, "_signature", side_effect=[signature, signature, ("changed",)]):
            self.assertEqual(self.scan()["skipped"], 1)
        self.assertEqual(count_events(self.connection), 0)

    def test_malformed_json_is_retained_retried_and_recovers(self):
        source = self.incoming / "broken.json"
        source.write_text("{broken", encoding="utf-8")
        self.write_batch("valid.json")
        with self.assertLogs(collector.LOG, level="ERROR"):
            result = self.scan()
        self.assertEqual((result["errors"], result["processed"]), (1, 1))
        self.assertEqual(source.read_text(encoding="utf-8"), "{broken")
        with self.assertLogs(collector.LOG, level="ERROR"):
            self.assertEqual(self.scan()["errors"], 1)
        self.write_batch("broken.json")
        self.assertEqual(self.scan()["duplicates"], 1)
        self.assertEqual(self.checkpoint_count(), 2)

    def test_invalid_batch_rolls_back_and_has_no_checkpoint(self):
        self.write_batch(data=[synthetic_event(), None])
        with self.assertLogs(collector.LOG, level="ERROR"):
            self.assertEqual(self.scan()["errors"], 1)
        self.assertEqual(count_events(self.connection), 0)
        self.assertEqual(self.checkpoint_count(), 0)

    def test_database_import_failure_is_retried(self):
        self.write_batch()
        with patch.object(collector, "import_events", side_effect=sqlite3.OperationalError("locked")):
            with self.assertLogs(collector.LOG, level="ERROR"):
                self.assertEqual(self.scan()["errors"], 1)
        self.assertEqual(self.checkpoint_count(), 0)
        self.assertEqual(self.scan()["inserted"], 1)

    def test_checkpoint_failure_replays_without_duplicate_storage(self):
        self.write_batch()
        self.connection.execute("""CREATE TRIGGER fail_checkpoint BEFORE INSERT ON collector_batches
            BEGIN SELECT RAISE(ABORT, 'synthetic checkpoint failure'); END""")
        with self.assertLogs(collector.LOG, level="ERROR"):
            self.assertEqual(self.scan()["errors"], 1)
        self.assertEqual(count_events(self.connection), 1)
        self.assertEqual(self.checkpoint_count(), 0)
        self.connection.execute("DROP TRIGGER fail_checkpoint")
        self.assertEqual(self.scan()["duplicates"], 1)
        self.assertEqual(count_events(self.connection), 1)

    def test_changed_completed_file_content_is_not_hidden_by_checkpoint(self):
        self.write_batch()
        self.scan()
        event = synthetic_event()
        event["Message"] += "\r\nSynthetic changed source"
        self.write_batch(data=event)
        self.assertEqual(self.scan()["inserted"], 1)
        self.assertEqual(self.checkpoint_count(), 2)

    def test_powershell_encodings_and_single_events(self):
        for index, encoding in enumerate(("utf-8-sig", "utf-16")):
            self.write_batch(f"batch{index}.json", synthetic_event(), encoding)
        result = self.scan()
        self.assertEqual((result["processed"], result["inserted"], result["duplicates"]), (2, 1, 1))

    def test_unsupported_events_are_explicitly_reported(self):
        self.write_batch(data=[{"EventID": 3}, synthetic_event()])
        with self.assertLogs(collector.LOG, level="WARNING") as captured:
            self.assertEqual(self.scan()["inserted"], 1)
        self.assertTrue(any("unsupported event ID 3" in line for line in captured.output))

    def test_cli_once_errors_and_ctrl_c(self):
        self.write_batch()
        args = ["--input-dir", str(self.incoming), "--db", str(self.db)]
        with patch.object(collector.time, "sleep"):
            self.assertEqual(collector.main(args + ["--once"]), 0)
        with patch.object(collector, "scan_once", side_effect=KeyboardInterrupt):
            self.assertEqual(collector.main(args), 0)
        (self.incoming / "bad.json").write_text("bad", encoding="utf-8")
        with patch.object(collector.time, "sleep"), self.assertLogs(collector.LOG, level="ERROR"):
            self.assertEqual(collector.main(args + ["--once"]), 1)
        with self.assertLogs(collector.LOG, level="ERROR"):
            self.assertEqual(collector.main(["--input-dir", str(self.incoming), "--db",
                                             str(self.incoming / "unsafe.db"), "--once"]), 1)
        self.assertFalse((self.incoming / "unsafe.db").exists())


if __name__ == "__main__":
    unittest.main()
