"""SYNTHETIC SQLite fixtures; no real runtime/evidence paths."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from backend.app.collector import initialize_collector, scan_once
from backend.app.database import import_events
from backend.app.migrate_runtime import migrate_database, verify_pair


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'original.db'
        self.destination = self.root / 'runtime' / 'aegis.db'
        self.connection = sqlite3.connect(self.source)
        self.addCleanup(self.connection.close)
        initialize_collector(self.connection)
        import_events(self.connection, [{'EventId': 1, 'Message': f'SYNTHETIC {i}'} for i in range(42)])

    def test_preserves_42_events_schema_fingerprints_and_original(self):
        original = self.source.read_bytes()
        result = migrate_database(self.source, self.destination, expected_events=42)
        self.assertEqual(result['events'], 42)
        self.assertEqual(result['integrity'], 'ok')
        self.assertEqual(self.source.read_bytes(), original)
        self.assertTrue(verify_pair(self.source, self.destination)['identical'])

    def test_committed_wal_is_copied_with_active_connection(self):
        self.connection.execute('PRAGMA journal_mode=WAL')
        self.connection.execute('PRAGMA wal_autocheckpoint=0')
        import_events(self.connection, {'EventId': 1, 'Message': 'SYNTHETIC WAL event'})
        self.assertTrue(Path(str(self.source) + '-wal').exists())
        result = migrate_database(self.source, self.destination, expected_events=43)
        self.assertEqual(result['events'], 43)
        self.assertTrue(verify_pair(self.source, self.destination)['identical'])

    def test_checkpoint_continuity_skips_unchanged_batch_after_migration(self):
        incoming = self.root / 'incoming'
        incoming.mkdir()
        batch = incoming / 'synthetic.json'
        batch.write_text(json.dumps({'EventID': 1, 'Message': 'SYNTHETIC batch'}), encoding='utf-8')
        # Seed the exact existing collector path+hash, without ingesting another event.
        with self.connection:
            self.connection.execute('INSERT INTO collector_batches (source_path, sha256) VALUES (?, ?)',
                                    (str(batch.resolve()), hashlib.sha256(batch.read_bytes()).hexdigest()))
        result = migrate_database(self.source, self.destination, expected_events=42)
        self.assertEqual(result['collector_checkpoints'], 1)
        with closing(sqlite3.connect(self.destination)) as copied:
            self.assertEqual(scan_once(copied, incoming, settle_seconds=0)['skipped'], 1)
            self.assertEqual(copied.execute('SELECT COUNT(*) FROM events').fetchone()[0], 42)

    def test_active_writer_fails_without_partial_destination(self):
        self.connection.execute('BEGIN IMMEDIATE')
        with self.assertRaises(sqlite3.OperationalError):
            migrate_database(self.source, self.destination, timeout=0.05)
        self.connection.rollback()
        self.assertFalse(self.destination.exists())

    def test_refuses_existing_destination_and_wrong_count(self):
        with self.assertRaises(ValueError):
            migrate_database(self.source, self.destination, expected_events=41)
        self.assertFalse(self.destination.exists())
        self.destination.write_bytes(b'existing destination evidence')
        with self.assertRaises(FileExistsError):
            migrate_database(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), b'existing destination evidence')

    def test_detects_source_changes_after_migration(self):
        migrate_database(self.source, self.destination)
        import_events(self.connection, {'EventId': 1, 'Message': 'SYNTHETIC late event'})
        with self.assertRaisesRegex(ValueError, 'Databases differ'):
            verify_pair(self.source, self.destination)

    def test_missing_source_never_created(self):
        missing = self.root / 'missing.db'
        with self.assertRaises(FileNotFoundError):
            migrate_database(missing, self.destination)
        self.assertFalse(missing.exists())
