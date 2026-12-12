"""Run mocked exporter scenarios in actual Windows PowerShell 5.1, if available."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend.app.parser import load_events


ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell.exe")


@unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 required for exporter execution tests")
class ExporterTests(unittest.TestCase):
    def run_scenario(self, scenario):
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(
                [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-File", str(ROOT / "backend/tests/exporter_harness.ps1"),
                 "-Exporter", str(ROOT / "scripts/windows/export-sysmon.ps1"),
                 "-TestRoot", folder, "-Scenario", scenario],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            if scenario in ("initial", "incremental", "checkpointfailure"):
                for path in (Path(folder) / "transfer").glob("*.json"):
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    self.assertIsInstance(raw, list)
                    parsed = load_events(path)
                    self.assertEqual(len(parsed), len(raw))
                    for source, normalized in zip(raw, parsed):
                        self.assertEqual(source["EventID"], 1)
                        self.assertRegex(source["TimeCreated"], r"^/Date\(\d+\)/$")
                        self.assertEqual(normalized["Computer"], source["Computer"])
                        self.assertEqual(normalized["Message"], source["Message"])
                        self.assertEqual(normalized["TimeCreated"], "2024-01-01T00:00:00Z")

    def test_initial_recent_batch_and_parser_compatibility(self): self.run_scenario("initial")
    def test_incremental_backlog_and_no_new_records(self): self.run_scenario("incremental")
    def test_zero_initial_records(self): self.run_scenario("zero")
    def test_unreachable_share(self): self.run_scenario("share")
    def test_log_permission_failure(self): self.run_scenario("permission")
    def test_publication_permission_failure(self): self.run_scenario("writefailure")
    def test_rollover_refuses_silent_reset(self): self.run_scenario("rollover")
    def test_reused_record_id_detects_log_reset(self): self.run_scenario("reset")
    def test_corrupt_checkpoint_is_not_reset(self): self.run_scenario("corrupt")
    def test_existing_batch_is_never_overwritten(self): self.run_scenario("collision")
    def test_checkpoint_failure_replays_safely(self): self.run_scenario("checkpointfailure")
    def test_concurrent_exporter_lock(self): self.run_scenario("lock")
