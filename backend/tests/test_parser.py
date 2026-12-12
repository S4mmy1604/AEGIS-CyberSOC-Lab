"""Synthetic fixtures only: no real host, user, or process telemetry."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from backend.app.main import main
from backend.app.parser import load_events, normalize_timestamp, parse_events


def synthetic_event():
    """SYNTHETIC PowerShell Get-WinEvent / ConvertTo-Json shaped fixture."""
    return {
        "Id": 1,
        "TimeCreated": "/Date(1704067200123)/",
        "Message": (
            "Process Create:\r\n"
            "RuleName: -\r\n"
            "UtcTime: 2024-01-01 00:00:00.123\r\n"
            "ProcessGuid: {00000000-0000-0000-0000-000000000001}\r\n"
            "ProcessId: 4242\r\n"
            "Image: C:\\Synthetic\\demo.exe\r\n"
            'CommandLine: "C:\\Synthetic\\demo.exe" --url https://example.invalid:443\r\n'
            "User: SYNTHETIC\\test-user\r\n"
            "ParentImage: C:\\Synthetic\\parent.exe"
        ),
    }


class ParserTests(unittest.TestCase):
    def test_computer_preserved_exactly_for_single_and_array_exports(self):
        event = synthetic_event()
        event["EventID"] = event.pop("Id")
        event["Computer"] = "SYNTHETIC-Endpoint.Example.invalid"
        original = json.dumps(event)
        for data in (event, [event]):
            result, = parse_events(data)
            self.assertEqual(result["Computer"], event["Computer"])
            self.assertEqual(result["Message"], event["Message"])
        self.assertEqual(json.dumps(event), original)

    def test_computer_is_not_inferred_from_message_or_user(self):
        for value in (None, "", "  "):
            event = synthetic_event()
            event["Computer"] = value
            self.assertEqual(parse_events(event)[0]["Computer"], value)
        event = synthetic_event()
        event["Message"] += "\r\nComputer: DO-NOT-INFER"
        self.assertIsNone(parse_events(event)[0]["Computer"])

    def test_invalid_computer_is_null_with_warning(self):
        for value in (12, True, [], {}):
            with self.subTest(value=value):
                event = synthetic_event()
                event["Computer"] = value
                result, = parse_events(event)
                self.assertIsNone(result["Computer"])
                self.assertIn("Invalid Computer; expected a string or null", result["Warnings"])

    def test_single_event_extracts_fields_and_preserves_message(self):
        event = synthetic_event()
        result, = parse_events(event)
        self.assertEqual(result["EventId"], 1)
        self.assertEqual(result["Image"], r"C:\Synthetic\demo.exe")
        self.assertEqual(result["ParentImage"], r"C:\Synthetic\parent.exe")
        self.assertEqual(result["ProcessGuid"], "{00000000-0000-0000-0000-000000000001}")
        self.assertEqual(result["ProcessId"], 4242)
        self.assertEqual(result["User"], r"SYNTHETIC\test-user")
        self.assertEqual(result["CommandLine"], '"C:\\Synthetic\\demo.exe" --url https://example.invalid:443')
        self.assertEqual(result["Message"], event["Message"])
        self.assertEqual(result["UtcTime"], "2024-01-01T00:00:00.123000Z")
        self.assertEqual(result["TimeCreated"], result["UtcTime"])
        self.assertEqual(result["Warnings"], [])

    def test_array_filters_other_event_ids(self):
        with self.assertWarnsRegex(RuntimeWarning, "unsupported event ID 3"):
            self.assertEqual(len(parse_events([synthetic_event(), {"Id": 3}, synthetic_event()])), 2)
        self.assertEqual(parse_events([]), [])

    def test_missing_fields(self):
        result, = parse_events({"Id": 1})
        self.assertIsNone(result["Image"])
        self.assertIsNone(result["Message"])
        self.assertTrue(result["Warnings"])

    def test_powershell_event_id_aliases(self):
        # SYNTHETIC regression fixture uses the real export's EventID spelling.
        for key in ("EventID", "EventId", "Id"):
            for value in (1, "1", " 1 "):
                with self.subTest(key=key, value=value):
                    event = synthetic_event()
                    del event["Id"]
                    event[key] = value
                    for data in (event, [event]):
                        result, = parse_events(data)
                        self.assertIs(type(result["EventId"]), int)
                        self.assertEqual(result["EventId"], 1)
                        self.assertEqual(result["Warnings"], [])
                        self.assertEqual(result["Message"], event["Message"])
                        self.assertEqual(result["TimeCreated"], "2024-01-01T00:00:00.123000Z")
                        self.assertEqual(result["ProcessId"], 4242)

    def test_missing_id_is_skipped_even_with_process_message(self):
        event = synthetic_event()
        del event["Id"]
        with self.assertWarnsRegex(RuntimeWarning, "missing event ID"):
            self.assertEqual(parse_events(event), [])

    def test_invalid_ids_are_skipped(self):
        for key in ("EventID", "EventId", "Id"):
            for value in (None, True, False, 1.0, "1.0", "", "bad", [], {}, -1):
                with self.subTest(key=key, value=value):
                    with self.assertWarnsRegex(RuntimeWarning, "invalid event ID"):
                        self.assertEqual(parse_events({key: value}), [])

    def test_unsupported_ids_warn_for_every_alias(self):
        for key in ("EventID", "EventId", "Id"):
            with self.subTest(key=key):
                with self.assertWarnsRegex(RuntimeWarning, "unsupported event ID 3"):
                    self.assertEqual(parse_events({key: 3}), [])

    def test_multiple_aliases_must_all_be_valid_and_agree(self):
        event = synthetic_event()
        event.update(EventID=1, EventId="1")
        self.assertEqual(parse_events(event)[0]["EventId"], 1)
        for aliases, warning in (
            ({"EventID": 1, "Id": 3}, "conflicting"),
            ({"EventID": 3, "Id": 1}, "conflicting"),
            ({"EventID": None, "Id": 1}, "invalid"),
        ):
            with self.subTest(aliases=aliases):
                with self.assertWarnsRegex(RuntimeWarning, warning):
                    self.assertEqual(parse_events(aliases), [])

    def test_malformed_fields(self):
        for message in (123, None, "Image: \nProcessId: -12\nUtcTime: nonsense\nCommandLine: "):
            with self.subTest(message=message):
                result, = parse_events({"Id": 1, "TimeCreated": "bad", "Message": message})
                self.assertIsNone(result["ProcessId"])
                self.assertIsNone(result["UtcTime"])
                self.assertIsNone(result["Image"])
                self.assertEqual(result["Message"], message)
                self.assertTrue(result["Warnings"])

    def test_timestamp_variants(self):
        cases = {
            "/Date(0)/": "1970-01-01T00:00:00Z",
            "/Date(-1)/": "1969-12-31T23:59:59.999000Z",
            "/Date(0+1100)/": "1970-01-01T00:00:00Z",
            "2024-01-01T11:00:00+11:00": "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:00Z": "2024-01-01T00:00:00Z",
            "/Date(99999999999999999999)/": None,
            "bad": None,
            "": None,
            None: None,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(normalize_timestamp(value), expected)

    def test_invalid_document_shapes(self):
        for data in (None, 1, "text", [None]):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_events(data)

    def test_powershell_file_encodings(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic.json"
            for encoding in ("utf-8", "utf-8-sig", "utf-16"):
                with self.subTest(encoding=encoding):
                    event = synthetic_event()
                    event["EventID"] = event.pop("Id")
                    path.write_text(json.dumps(event), encoding=encoding)
                    result, = load_events(path)
                    self.assertEqual(result["ProcessId"], 4242)
                    self.assertEqual(result["EventId"], 1)
                    self.assertEqual(result["Warnings"], [])

    def test_cli_writes_json(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "synthetic.json"
            target = Path(folder) / "parsed.json"
            event = synthetic_event()
            event["Computer"] = "SYNTHETIC-CLI"
            source.write_text(json.dumps([event]), encoding="utf-8")
            original = source.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(source), str(target)]), 0)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))[0]["ProcessId"], 4242)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))[0]["Computer"], "SYNTHETIC-CLI")
            self.assertEqual(source.read_bytes(), original)

    def test_cli_errors_preserve_existing_files(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "synthetic-invalid.json"
            target = Path(folder) / "existing.json"
            source.write_text("{invalid", encoding="utf-8")
            target.write_text("keep", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(source), str(target)]), 1)
                self.assertEqual(main([str(source), str(source)]), 1)
                self.assertEqual(main([str(source.with_name("missing.json")), str(target)]), 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")
            self.assertEqual(source.read_text(encoding="utf-8"), "{invalid")


if __name__ == "__main__":
    unittest.main()
