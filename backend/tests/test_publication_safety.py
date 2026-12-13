"""SYNTHETIC publication-policy paths in temporary Git repositories only.

No fixture file contains genuine telemetry. No active repository config/index,
runtime database, deployed checkpoint, dashboard or exporter is modified.
"""
import os
import hashlib
import json
import struct
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

POLICY = Path(__file__).resolve().parents[2] / ".gitignore"
GIT = shutil.which("git")


@unittest.skipUnless(GIT, "Git is required for publication-policy development checks")
class PublicationIgnoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-synthetic-ignore-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = os.environ.copy()
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
                     "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"):
            self.env.pop(name, None)
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
        templates = self.root / "empty-templates"
        templates.mkdir()
        self.env["GIT_TEMPLATE_DIR"] = str(templates)
        self.run_git("-c", "init.defaultBranch=synthetic-fixture", "init", "--quiet")
        (self.root / ".gitignore").write_bytes(POLICY.read_bytes())
        self.empty_excludes = self.root / "empty-excludes"
        self.empty_excludes.write_text("", encoding="utf-8")

    def run_git(self, *args, input=None):
        result = subprocess.run([GIT, *args], cwd=self.root, env=self.env,
                                input=input, capture_output=True)
        self.assertIn(result.returncode, (0, 1), result.stderr.decode(errors="replace"))
        return result

    def check_paths(self, paths, *, ignored=True):
        result = self.run_git("-c", "core.ignorecase=false",
                              "-c", "core.excludesFile=" + str(self.empty_excludes),
                              "check-ignore", "--no-index", "--stdin", "-z",
                              input=("\0".join(paths) + "\0").encode("utf-8"))
        actual = set(result.stdout.decode("utf-8").rstrip("\0").split("\0")) if result.stdout else set()
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(path in actual, ignored, path)

    def test_databases_and_sidecars_stay_private(self):
        self.check_paths(["aegis.db", "aegis.db-wal", "aegis.db-shm", "aegis.db-journal",
                          "source.sqlite", "source.sqlite3-wal", "source.SQLITE3",
                          "nested/AEGIS.DB", "nested/AEGIS.DB-SHM"])

    def test_genuine_telemetry_formats_stay_private(self):
        self.check_paths(["data/raw/export.json", "telemetry/export.json", "raw/source.json",
                          "aegis-events.json", "sysmon-export.json", "journal-batch.json",
                          "security.evtx", "security.EVTX", "auth.ndjson", "auth.jsonl",
                          "system.journal", "network.pcap", "network.pcapng"])

    def test_reports_acceptance_and_addenda_stay_private(self):
        self.check_paths(["report.md", "report.json", "report (3).md",
                          "nested/report (2).json", "FINAL-OPERATIONAL-ACCEPTANCE.md",
                          "FINAL-OPERATIONAL-ACCEPTANCE.json", "PHASE7-HANDOVER.md",
                          "EVIDENCE-INVENTORY.json", "ADDENDUM.md", "ADDENDUM.json",
                          "current-alert-dispositions.json", "verified-alerts.json",
                          "source-verification.json", "checksums.json", "SHA256SUMS.txt",
                          "phase6-final-synthetic/notes.md", "reports/notes.md",
                          "acceptance-packages/notes.json", "private/notes.md"])

    def test_cursors_checkpoints_and_locks_stay_private(self):
        self.check_paths(["journal-checkpoint.json", "saved-checkpoint.json.backup",
                          "journal-cursor.json", "export.checkpoint", "saved.cursor",
                          "journal-checkpoint.json.lock", "aegis.db.collector.lock",
                          "current-review.txt", "session.json"])

    def test_credentials_and_environment_stay_private(self):
        self.check_paths([".env", ".env.production", ".aws/credentials", ".ssh/config",
                          ".kube/config", "secrets/source.json", "credentials.csv",
                          "identity.pem", "identity.pfx", "identity.key", "id_ecdsa",
                          "id_ed25519.pub", ".netrc", "credentials/token.json"])

    def test_machine_local_configuration_stays_private(self):
        self.check_paths(["config/local.json", "config/machine.json",
                          "config/private/settings.json", "settings.local.json",
                          "local-settings.json", "local-config.toml",
                          "redaction-map.json", "identity-map.csv",
                          "machine-identifiers.json", "personal/profile.json"])

    def test_unreviewed_media_stays_private(self):
        self.check_paths(["original.png", "original.jpg", "original.svg", "report.pdf",
                          "capture.webm", "capture.mp4", "capture.wav",
                          "docs/portfolio/assets/original.png",
                          "docs/portfolio/assets/nested/original.jpg"])

    def test_synthetic_fixtures_and_public_documents_remain_visible(self):
        self.check_paths(["backend/tests/fixtures/synthetic_journal_auth.json",
                          "backend/tests/test_publication_safety.py",
                          "config/detection-default.json", "SECURITY.md",
                          "CONTRIBUTING.md", "DEPENDENCIES.md", "THIRD_PARTY_NOTICES.md",
                          "docs/licensing/MIT-LICENSE-DRAFT.txt",
                          "docs/portfolio/README.md",
                          "docs/portfolio/assets/README.md",
                          "docs/portfolio/case-studies/README.md",
                          "docs/publication/phase7-3-reconciliation.md",
                          "docs/phase7-2-completion.md"], ignored=False)

    def test_public_asset_folder_does_not_implicitly_allow_images(self):
        self.check_paths(["docs/portfolio/assets/reviewed-overview.png",
                          "docs/portfolio/assets/reviewed-authentication.png",
                          "docs/portfolio/assets/synthetic-overview.svg"])

    def test_future_exact_asset_exception_is_confined_to_one_path(self):
        # Test-only policy change; no real project allowlist is activated.
        with (self.root / ".gitignore").open("a", encoding="utf-8") as stream:
            stream.write("\n!/docs/portfolio/assets/reviewed-overview.png\n")
        self.check_paths(["docs/portfolio/assets/reviewed-overview.png"], ignored=False)
        self.check_paths(["docs/portfolio/assets/original.png",
                          "docs/portfolio/assets/reviewed-overview.jpg",
                          "docs/portfolio/assets/nested/reviewed-overview.png",
                          "other/reviewed-overview.png", "evidence/reviewed-overview.png"])

    def test_private_artifact_names_remain_blocked_inside_public_tree(self):
        self.check_paths(["docs/portfolio/report.json", "docs/portfolio/ADDENDUM.md",
                          "docs/portfolio/assets/EVIDENCE-INVENTORY.json",
                          "docs/portfolio/assets/current-alert-dispositions.json",
                          "docs/portfolio/assets/verified-alerts.json"])

    def test_reviewed_image_allowlist_does_not_allow_neighbours(self):
        catalogue = json.loads((POLICY.parent / "docs/portfolio/publication-images.json").read_text())
        paths = [row["file"] for row in catalogue["images"]]
        self.assertEqual(len(paths), len(set(paths)))
        active = [line[1:] for line in POLICY.read_text().splitlines()
                  if line.startswith("!/docs/portfolio/assets/screenshots/")]
        self.assertEqual(set(active), {"/" + path for path in paths})
        self.check_paths(paths, ignored=False)
        neighbours = []
        for path in paths:
            item = Path(path)
            neighbours.extend([path + ".original.png", str(item.with_suffix(".jpg")),
                               str(item.parent / "unreviewed" / item.name),
                               "other/" + item.name])
        self.check_paths(neighbours)

    def test_public_image_receipts_and_metadata_are_consistent(self):
        catalogue = json.loads((POLICY.parent / "docs/portfolio/publication-images.json").read_text())
        rows = catalogue["images"]
        self.assertEqual(sum(bool(row["readme"]) for row in rows), catalogue["readme_image_count"])
        for row in rows:
            with self.subTest(image=row["id"]):
                relative = Path(row["file"])
                self.assertFalse(relative.is_absolute())
                self.assertNotIn("..", relative.parts)
                self.assertEqual(relative.parts[:4], ("docs", "portfolio", "assets", "screenshots"))
                data = (POLICY.parent / relative).read_bytes()
                self.assertEqual(len(data), row["bytes"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"])
                self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
                # Fresh canvas PNGs must not carry EXIF, text, profiles or trailing originals.
                offset = 8
                chunks = []
                while offset < len(data):
                    size = struct.unpack_from(">I", data, offset)[0]
                    chunks.append(data[offset + 4:offset + 8])
                    offset += size + 12
                self.assertEqual(offset, len(data))
                self.assertTrue(set(chunks) <= {b"IHDR", b"IDAT", b"IEND", b"sRGB"})
                self.assertEqual(chunks[-1], b"IEND")

    def test_backups_editor_files_and_receipts_stay_private(self):
        self.check_paths(["backup/source.json", "backups/source.json", "source.zip",
                          "source.bundle", "source.bak", "source.tmp", "file.swp",
                          ".vscode/settings.json", "Desktop.ini",
                          "preservation-before.json", "regression-results.json",
                          "host-processes-and-policy.json", "git-before.json"])


if __name__ == "__main__":
    unittest.main()
