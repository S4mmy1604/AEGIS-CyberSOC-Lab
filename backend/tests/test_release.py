"""Release/deployment regressions use synthetic local scripts and cursor files."""

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from backend.app.prepare_release import create_release, FILES


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("aegis_manage_journal", ROOT / "scripts/linux/manage-journal.py")
manager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manager)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        scripts = self.source / "scripts/linux"
        scripts.mkdir(parents=True)
        for name in FILES:
            (scripts / name).write_text("# SYNTHETIC candidate " + name, encoding="utf-8")
        self.release = self.root / "release"
        self.manifest = create_release(self.source, self.release, "1" * 40)
        self.live = self.root / "shared"
        self.live.mkdir()
        self.old = {name: ("# SYNTHETIC previous " + name).encode() for name in manager.PAIR}
        for name, data in self.old.items():
            (self.live / name).write_bytes(data)
        self.checkpoint = self.root / "checkpoint.json"
        self.checkpoint.write_text('{"cursor":"synthetic-saved-cursor","filter_version":1}', encoding="utf-8")
        self.before = self.checkpoint.read_bytes()
        self.backups = self.root / "backups"

    def install(self, release=None, rollback=False):
        with patch.object(manager, "diagnose"), patch.object(manager, "classification_probe"), redirect_stdout(io.StringIO()):
            return manager.install(release or self.release, self.live, self.checkpoint,
                                   self.backups, rollback=rollback)

    def test_release_hashes_and_commit_are_verified(self):
        manifest, contents = manager.verified_contents(self.release)
        self.assertEqual(manifest, self.manifest)
        self.assertEqual(set(contents), set(FILES))
        self.assertEqual(manifest["source_commit"], "1" * 40)

    def test_release_refuses_overwrite(self):
        before = (self.release / "release.json").read_bytes()
        with self.assertRaises(FileExistsError):
            create_release(self.source, self.release, "2" * 40)
        self.assertEqual((self.release / "release.json").read_bytes(), before)

    def test_tampered_candidate_stops_before_backup_or_promotion(self):
        (self.release / "journal_common.py").write_text("# SYNTHETIC tamper", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            self.install()
        self.assertFalse(self.backups.exists())
        self.assertEqual((self.live / "journal_common.py").read_bytes(), self.old["journal_common.py"])

    def test_manifest_cannot_add_traversal_or_remove_pair_member(self):
        self.manifest["sha256"]["../outside.py"] = "0" * 64
        (self.release / "release.json").write_text(json.dumps(self.manifest), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected file set"):
            manager.verified_contents(self.release)

    def test_pair_deployment_keeps_checkpoint_and_verified_source_backup(self):
        backup = self.install()
        _, old = manager.verified_contents(backup, backup=True)
        self.assertEqual(old, self.old)
        for name in manager.PAIR:
            self.assertEqual((self.live / name).read_bytes(), (self.release / name).read_bytes())
        self.assertEqual(self.checkpoint.read_bytes(), self.before)

    def test_failed_anchor_diagnosis_does_not_promote(self):
        with patch.object(manager, "diagnose", side_effect=ValueError("synthetic anchor mismatch")):
            with patch.object(manager, "classification_probe"), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "anchor mismatch"):
                    manager.install(self.release, self.live, self.checkpoint, self.backups)
        for name, data in self.old.items():
            self.assertEqual((self.live / name).read_bytes(), data)
        self.assertEqual(self.checkpoint.read_bytes(), self.before)

    def test_partial_pair_promotion_failure_restores_both_scripts(self):
        promote = manager._promote
        count = 0

        def fail_second(path, data):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError("synthetic second rename failure")
            promote(path, data)

        with patch.object(manager, "_promote", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "second rename failure"):
                self.install()
        for name, data in self.old.items():
            self.assertEqual((self.live / name).read_bytes(), data)
        self.assertEqual(self.checkpoint.read_bytes(), self.before)

    def test_rollback_restores_code_without_restoring_cursor(self):
        backup = self.install()
        self.checkpoint.write_text('{"cursor":"synthetic-later-cursor"}', encoding="utf-8")
        later = self.checkpoint.read_bytes()
        self.install(backup, rollback=True)
        for name, data in self.old.items():
            self.assertEqual((self.live / name).read_bytes(), data)
        self.assertEqual(self.checkpoint.read_bytes(), later)

    def test_missing_checkpoint_refused_without_initializing(self):
        self.checkpoint.unlink()  # Synthetic fixture only.
        with self.assertRaisesRegex(ValueError, "Existing local checkpoint required"):
            self.install()
        self.assertFalse(self.checkpoint.exists())
        self.assertFalse(self.backups.exists())

    def test_active_exporter_lock_refuses_deployment_without_promotion(self):
        with manager.checkpoint_lock(self.checkpoint), self.assertRaises(OSError):
            self.install()
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.checkpoint.read_bytes(), self.before)

    def test_failed_live_diagnosis_restores_previous_pair(self):
        with patch.object(manager, "diagnose", side_effect=[None, ValueError("synthetic live diagnostic failure")]):
            with patch.object(manager, "classification_probe"), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "live diagnostic failure"):
                    manager.install(self.release, self.live, self.checkpoint, self.backups)
        for name, data in self.old.items():
            self.assertEqual((self.live / name).read_bytes(), data)
        self.assertEqual(self.checkpoint.read_bytes(), self.before)

    def test_classification_probe_executes_real_corrected_helper_without_journal(self):
        manager.classification_probe(ROOT / "scripts/linux")

    def test_preparation_cli_refuses_dirty_working_tree(self):
        from backend.app import prepare_release
        with patch.object(prepare_release.subprocess, "run") as run:
            run.return_value.stdout = " M synthetic-file.py\n"
            with patch.object(prepare_release, "create_release") as create:
                with patch("sys.stderr", new=io.StringIO()):
                    self.assertEqual(prepare_release.main(["--destination", str(self.root / "unused")]), 1)
                create.assert_not_called()
