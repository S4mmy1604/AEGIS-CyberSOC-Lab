"""Synthetic checkpoint execution regressions; no journal or VM access."""

import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("aegis_permissions_exporter", ROOT / "scripts/linux/export-journal.py")
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


class ExporterExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.checkpoint = self.root / "state" / "checkpoint.json"

    def test_cli_requires_explicit_checkpoint_even_under_sudo(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            exporter.main(["--diagnose"])
        self.assertEqual(caught.exception.code, 2)
        self.assertFalse(self.checkpoint.parent.exists())

    def test_production_restart_refuses_missing_checkpoint_without_writes(self):
        with self.assertRaisesRegex(ValueError, "Required existing checkpoint"):
            exporter.export_once(self.root, self.checkpoint, require_checkpoint=True,
                                 machine_id="synthetic-machine", reader=lambda _: [])
        self.assertFalse(self.checkpoint.parent.exists())

    def test_diagnose_required_checkpoint_missing_does_not_query_journal(self):
        with patch.object(exporter, "diagnose") as diagnose, self.assertLogs(exporter.LOG, "ERROR"):
            self.assertEqual(exporter.main(["--checkpoint", str(self.checkpoint),
                                            "--require-checkpoint", "--diagnose"]), 1)
        diagnose.assert_not_called()

    def test_explicit_existing_checkpoint_passed_unchanged_to_export(self):
        self.checkpoint.parent.mkdir()
        self.checkpoint.write_text('{"synthetic": true}', encoding="utf-8")
        original = self.checkpoint.read_bytes()
        with patch.object(exporter, "export_once") as export:
            self.assertEqual(exporter.main(["--checkpoint", str(self.checkpoint),
                                            "--require-checkpoint", "--output-dir", str(self.root)]), 0)
            self.assertEqual(export.call_args.args[1], self.checkpoint)
            self.assertTrue(export.call_args.kwargs["require_checkpoint"])
        self.assertEqual(self.checkpoint.read_bytes(), original)

    def test_wrong_owner_refused_before_state_change(self):
        info = SimpleNamespace(st_uid=1000, st_gid=1000, st_mode=0o100600)
        # Exercise POSIX policy on Windows too; fake stat is scoped to validation.
        with patch.object(exporter.os, "name", "posix"), patch.object(exporter.os, "geteuid", return_value=0, create=True):
            with patch.object(exporter, "Path") as path:
                path.return_value.is_symlink.return_value = False
                path.return_value.exists.return_value = True
                path.return_value.stat.return_value = info
                with self.assertRaisesRegex(ValueError, "Checkpoint owner differs"):
                    exporter.validate_checkpoint_access("synthetic-checkpoint")

    def test_unsafe_writable_checkpoint_refused(self):
        info = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100666)
        with patch.object(exporter.os, "name", "posix"), patch.object(exporter.os, "geteuid", return_value=0, create=True):
            with patch.object(exporter, "Path") as path:
                path.return_value.is_symlink.return_value = False
                path.return_value.exists.return_value = True
                path.return_value.stat.return_value = info
                with self.assertRaisesRegex(ValueError, "group/world writable"):
                    exporter.validate_checkpoint_access("synthetic-checkpoint")

    def test_checkpoint_symlink_refused(self):
        with patch.object(exporter, "Path") as path:
            path.return_value.is_symlink.return_value = True
            with self.assertRaisesRegex(ValueError, "symlink"):
                exporter.validate_checkpoint_access("synthetic-link")

    def test_checkpoint_replacement_keeps_state_fields(self):
        self.checkpoint.parent.mkdir()
        state = {"version": 1, "filter_version": 1, "cursor": "synthetic-cursor",
                 "journal_scope": "all-accessible", "scope_transition": {"from": "system"}}
        exporter.save_checkpoint(self.checkpoint, state)
        exporter.save_checkpoint(self.checkpoint, state)
        self.assertEqual(json.loads(self.checkpoint.read_text()), state)
        if os.name == "posix":
            self.assertEqual(self.checkpoint.stat().st_mode & 0o777, 0o600)
