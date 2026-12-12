"""Storage tests use SYNTHETIC records and temporary SQLite databases only."""

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.app.database import (
    backfill_computers, count_events, import_events, import_json, initialize_database, main, recent_events,
)
from backend.app.parser import parse_events


def synthetic_event(**changes):
    event = {
        "EventId": 1, "UtcTime": "2024-01-01T00:00:00Z",
        "TimeCreated": "2024-01-01T00:00:01Z", "Image": r"C:\Synthetic\demo.exe",
        "CommandLine": "demo.exe --text '); DROP TABLE events; --",
        "ParentImage": r"C:\Synthetic\parent.exe", "ProcessGuid": "synthetic-guid",
        "ProcessId": 42, "User": "SYNTHETIC\\user", "Message": "Synthetic original\r\nmessage",
        "Warnings": [],
    }
    event.update(changes)
    return event


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.addCleanup(self.connection.close)
        initialize_database(self.connection)

    def test_schema_creation_is_idempotent(self):
        import_events(self.connection, synthetic_event())
        initialize_database(self.connection)
        columns = {row[1] for row in self.connection.execute("PRAGMA table_info(events)")}
        self.assertEqual(columns, {
            "id", "event_id", "computer", "timestamp_utc", "image", "command_line",
            "parent_image", "process_guid", "process_id", "username", "original_message",
            "ingested_at_utc", "fingerprint", "source_json",
        })
        self.assertEqual(count_events(self.connection), 1)

    def test_endpoint_identity_parser_to_database_and_cross_host_distinction(self):
        events = []
        for computer in ("SYNTHETIC-A", "SYNTHETIC-B", None):
            raw = {"EventID": 1, "Computer": computer, "Message": "Synthetic message"}
            events.extend(parse_events(raw))
        self.assertEqual(import_events(self.connection, events)["inserted"], 3)
        self.assertEqual(import_events(self.connection, events)["duplicates"], 3)
        rows = recent_events(self.connection)
        self.assertEqual({row["computer"] for row in rows}, {"SYNTHETIC-A", "SYNTHETIC-B", None})
        self.assertTrue(all(row["original_message"] == "Synthetic message" for row in rows))

    def test_backfill_preview_apply_and_reimport_preserve_existing_rows(self):
        for legacy in (synthetic_event(), synthetic_event(Computer=None, Message="second")):
            import_events(self.connection, legacy)
        before = recent_events(self.connection)
        enriched = [dict(json.loads(row["source_json"]), Computer="SYNTHETIC-HOST") for row in before]
        self.assertEqual(backfill_computers(self.connection, enriched), {"matched": 2, "updated": 0})
        self.assertEqual(recent_events(self.connection), before)
        self.assertEqual(backfill_computers(self.connection, enriched, apply=True), {"matched": 2, "updated": 2})
        after = recent_events(self.connection)
        for old, new in zip(before, after):
            for column in old.keys() - {"computer", "source_json", "fingerprint"}:
                self.assertEqual(new[column], old[column])
            self.assertEqual(new["computer"], "SYNTHETIC-HOST")
            self.assertEqual(json.loads(new["source_json"])["Computer"], "SYNTHETIC-HOST")
        self.assertEqual(import_events(self.connection, enriched), {"inserted": 0, "duplicates": 2})
        self.assertEqual(backfill_computers(self.connection, enriched, apply=True), {"matched": 0, "updated": 0})
        self.assertEqual(count_events(self.connection), 2)

    def test_backfill_does_not_guess_or_replace_known_identity(self):
        import_events(self.connection, [synthetic_event(), synthetic_event(Computer="KNOWN", Message="known")])
        before = recent_events(self.connection)
        sources = [synthetic_event(Computer="NEW", Message="different"),
                   synthetic_event(Computer="WRONG", Message="known"),
                   synthetic_event(Computer=None)]
        self.assertEqual(backfill_computers(self.connection, sources, apply=True)["updated"], 0)
        self.assertEqual(recent_events(self.connection), before)

    def test_backfill_ambiguity_invalid_input_and_conflicts_are_atomic(self):
        import_events(self.connection, [synthetic_event(), synthetic_event(Message="second"),
                                       synthetic_event(Message="second", Computer="HOST")])
        before = recent_events(self.connection)
        invalid_batches = [
            [synthetic_event(Computer="A"), synthetic_event(Computer="B")],
            [synthetic_event(Computer="A"), {"EventId": False}],
            [synthetic_event(Computer="A"), synthetic_event(Message="second", Computer="HOST")],
        ]
        for batch in invalid_batches:
            with self.subTest(batch=batch), self.assertRaises(ValueError):
                backfill_computers(self.connection, batch, apply=True)
            self.assertEqual(recent_events(self.connection), before)

    def test_backfill_cli_preview_and_apply(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "synthetic.db"
            source = Path(folder) / "enriched.json"
            with contextlib.closing(sqlite3.connect(db)) as connection:
                initialize_database(connection)
                import_events(connection, synthetic_event())
            source.write_text(json.dumps([synthetic_event(Computer="HOST")]), encoding="utf-8")
            original = source.read_bytes()
            for flags, expected in (([], {"matched": 1, "updated": 0}),
                                    (["--apply"], {"matched": 1, "updated": 1})):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(["--db", str(db), "backfill-computer", str(source), *flags]), 0)
                self.assertEqual(json.loads(output.getvalue()), expected)
            self.assertEqual(source.read_bytes(), original)

    def test_insertion_preserves_source_and_uses_parameters(self):
        event = synthetic_event()
        self.assertEqual(import_events(self.connection, [event]), {"inserted": 1, "duplicates": 0})
        row, = recent_events(self.connection)
        self.assertEqual(row["event_id"], 1)
        self.assertEqual(row["timestamp_utc"], event["UtcTime"])
        for column, key in (("image", "Image"), ("command_line", "CommandLine"),
                            ("parent_image", "ParentImage"), ("process_guid", "ProcessGuid"),
                            ("process_id", "ProcessId"), ("username", "User"),
                            ("original_message", "Message")):
            self.assertEqual(row[column], event[key])
        self.assertIsNone(row["computer"])
        self.assertEqual(json.loads(row["source_json"]), event)
        self.assertRegex(row["fingerprint"], r"^[a-f0-9]{64}$")
        self.assertTrue(row["ingested_at_utc"].endswith("Z"))

    def test_duplicates_within_and_across_batches(self):
        event = synthetic_event()
        self.assertEqual(import_events(self.connection, [event, event]), {"inserted": 1, "duplicates": 1})
        reordered = dict(reversed(list(event.items())))
        reordered["Warnings"] = ["Derived warning changed"]
        self.assertEqual(import_events(self.connection, [reordered]), {"inserted": 0, "duplicates": 1})
        self.assertEqual(count_events(self.connection), 1)
        row = recent_events(self.connection)[0]
        with self.assertRaises(sqlite3.IntegrityError):
            with self.connection:
                self.connection.execute("""INSERT INTO events
                    (event_id, ingested_at_utc, fingerprint, source_json)
                    VALUES (?, ?, ?, ?)""", (1, row["ingested_at_utc"], row["fingerprint"], "{}"))

    def test_same_pid_and_timestamp_different_source_is_distinct(self):
        import_events(self.connection, [synthetic_event(), synthetic_event(Message="Different source")])
        self.assertEqual(count_events(self.connection), 2)

    def test_missing_optional_fields_are_null(self):
        import_events(self.connection, {"EventId": 1})
        row, = recent_events(self.connection)
        for column in ("computer", "timestamp_utc", "image", "command_line", "parent_image",
                       "process_guid", "process_id", "username", "original_message"):
            self.assertIsNone(row[column])
        self.assertEqual(json.loads(row["source_json"]), {"EventId": 1})

    def test_timestamp_fallback_and_optional_computer(self):
        event = synthetic_event(UtcTime=None, Computer="SYNTHETIC-HOST")
        import_events(self.connection, event)
        row, = recent_events(self.connection)
        self.assertEqual(row["timestamp_utc"], event["TimeCreated"])
        self.assertEqual(row["computer"], "SYNTHETIC-HOST")

    def test_invalid_batch_rolls_back_without_removing_existing_data(self):
        import_events(self.connection, synthetic_event(Message="existing"))
        invalid_events = [None, {}, {"EventId": True}, {"EventId": "1"}, {"EventId": 3},
                          synthetic_event(ProcessId=-1), synthetic_event(ProcessId=True),
                          synthetic_event(Image=[]), synthetic_event(ProcessId=2**63)]
        for invalid in invalid_events:
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    import_events(self.connection, [synthetic_event(Message="new"), invalid])
                self.assertEqual(count_events(self.connection), 1)
        for document in (None, 42, "invalid"):
            with self.subTest(document=document), self.assertRaises(ValueError):
                import_events(self.connection, document)

    def test_queries_order_limit_and_empty_results(self):
        self.assertEqual(count_events(self.connection), 0)
        self.assertEqual(recent_events(self.connection), [])
        import_events(self.connection, [synthetic_event(UtcTime="2024-01-02T00:00:00Z"),
                                       synthetic_event(UtcTime="2024-01-03T00:00:00Z"),
                                       {"EventId": 1}])
        self.assertEqual(count_events(self.connection), 3)
        self.assertEqual(recent_events(self.connection, 1)[0]["timestamp_utc"], "2024-01-03T00:00:00Z")
        for limit in (0, -1, True, "1"):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                recent_events(self.connection, limit)

    def test_file_import_preserves_source_and_invalid_json_is_atomic(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "synthetic.json"
            source.write_text(json.dumps([synthetic_event()]), encoding="utf-8-sig")
            original = source.read_bytes()
            self.assertEqual(import_json(self.connection, source)["inserted"], 1)
            self.assertEqual(source.read_bytes(), original)
            source.write_text("{invalid", encoding="utf-8")
            with self.assertRaises(ValueError):
                import_json(self.connection, source)
            self.assertEqual(count_events(self.connection), 1)

    def test_cli_commands_and_persistent_duplicates(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "synthetic.db"
            source = Path(folder) / "synthetic.json"
            source.write_text(json.dumps([synthetic_event()]), encoding="utf-8")
            prefix = ["--db", str(db)]
            for args, expected in ((["init"], None), (["import", str(source)], {"inserted": 1, "duplicates": 0}),
                                   (["import", str(source)], {"inserted": 0, "duplicates": 1}),
                                   (["count"], 1), (["recent", "--limit", "1"], None)):
                with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(prefix + args), 0)
                    if expected is not None:
                        self.assertEqual(json.loads(output.getvalue()), expected)
                    elif args[0] == "recent":
                        self.assertEqual(len(json.loads(output.getvalue())), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(prefix + ["recent", "--limit", "0"]), 1)
                self.assertEqual(main(["--db", str(source), "import", str(source)]), 1)


if __name__ == "__main__":
    unittest.main()
