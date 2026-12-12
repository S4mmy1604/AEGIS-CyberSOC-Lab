"""AEGIS-BUG-006: SYNTHETIC split system/user journals, no live journal or DB."""

import importlib.util
import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from backend.app.collector import initialize_collector
from backend.app.database import import_events
from backend.app.linux_database import import_linux_events, initialize_linux_database
from scripts.linux.journal_common import canonical, normalize_record, parse_batch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('aegis_scope_exporter', ROOT / 'scripts/linux/export-journal.py')
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def synthetic_record(cursor, identifier, message):
    return {
        '__CURSOR': cursor, '__REALTIME_TIMESTAMP': '1797081600123456',
        '_MACHINE_ID': 'synthetic-machine', '_HOSTNAME': 'synthetic-kali',
        '_BOOT_ID': 'synthetic-boot', '_COMM': identifier,
        'SYSLOG_IDENTIFIER': identifier, '_SYSTEMD_UNIT': 'session-2.scope',
        'MESSAGE': message,
    }


class SplitJournal:
    """Mock journalctl selection, including nearest-entry fallback on bad cursors."""
    def __init__(self):
        self.before = synthetic_record('before', 'sudo', 'synthetic-user : COMMAND=/usr/bin/id')
        self.anchor = synthetic_record('anchor', 'CRON', 'pam_unix(cron:session): session closed for user root')
        self.sudo = synthetic_record('after-sudo', 'sudo',
                                     'synthetic-user : USER=root ; COMMAND=/usr/bin/printf AEGIS_SUDO_VALIDATION_20261213')
        self.ssh = synthetic_record('after-ssh', 'sshd',
                                    'Accepted publickey for synthetic-user from 192.0.2.10 port 54321 ssh2')
        self.records = [self.before, self.anchor, self.sudo, self.ssh]
        self.system_cursors = {'anchor', 'after-ssh'}
        self.commands = []

    def run(self, command, **kwargs):
        self.commands.append(list(command))
        available = list(self.records)
        if '--system' in command:
            available = [row for row in available if row['__CURSOR'] in self.system_cursors]
        if '_COMM=sudo' in command:
            available = [row for row in available if row['_COMM'] == 'sudo']
        cursor = next((arg.split('=', 1)[1] for arg in command if arg.startswith('--cursor=')), None)
        after = next((arg.split('=', 1)[1] for arg in command if arg.startswith('--after-cursor=')), None)
        lines = next((arg.split('=', 1)[1] for arg in command if arg.startswith('--lines=')), '200')
        if cursor is not None:
            exact = [row for row in available if row['__CURSOR'] == cursor]
            available = exact[:1] if exact else available[:1]
        elif after is not None:
            index = next(i for i, row in enumerate(available) if row['__CURSOR'] == after)
            available = available[index + 1:][:int(lines)]
        elif lines.startswith('+'):
            available = available[:int(lines)]
        else:
            available = available[-int(lines):]
        return subprocess.CompletedProcess(command, 0,
            stdout=''.join(json.dumps(row) + '\n' for row in available), stderr='')


class JournalScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'shared'
        self.output.mkdir()
        self.checkpoint = self.root / 'local' / 'checkpoint.json'
        self.checkpoint.parent.mkdir()
        self.journal = SplitJournal()
        self.legacy = {
            'version': 1, 'filter_version': 1, 'machine_id': 'synthetic-machine',
            'output_dir': str(self.output.resolve()), 'cursor': 'anchor',
            'anchor_sha256': exporter.record_hash(self.journal.anchor),
            'last_batch': 'synthetic-already-published.json',
        }
        self.checkpoint.write_text(canonical(self.legacy), encoding='utf-8')
        self.original = self.checkpoint.read_bytes()

    def export(self):
        with patch.object(exporter.subprocess, 'run', side_effect=self.journal.run):
            return exporter.export_once(self.output, self.checkpoint,
                                        machine_id='synthetic-machine')

    def test_journal_command_has_no_system_or_user_restriction(self):
        with patch.object(exporter.subprocess, 'run', side_effect=self.journal.run):
            records = exporter.read_journal(['--after-cursor=anchor', '--lines=+1000'])
        self.assertEqual([row['__CURSOR'] for row in records], ['after-sudo', 'after-ssh'])
        command = self.journal.commands[-1]
        self.assertNotIn('--system', command)
        self.assertNotIn('--user', command)
        self.assertNotIn('--quiet', command)
        self.assertIn('--all', command)

    def test_reproduces_missing_sudo_after_same_cursor_in_system_scope(self):
        old = self.journal.run(['journalctl', '--system', '--after-cursor=anchor', '--lines=+1000'])
        old_records = [json.loads(line) for line in old.stdout.splitlines()]
        self.assertFalse(any(row['_COMM'] == 'sudo' for row in old_records))
        with patch.object(exporter.subprocess, 'run', side_effect=self.journal.run):
            corrected = exporter.read_journal(['--after-cursor=anchor', '--lines=+1000'])
        sudo, = [row for row in corrected if row['_COMM'] == 'sudo']
        self.assertEqual(normalize_record(sudo)['category'], 'sudo')
        self.assertIn('AEGIS_SUDO_VALIDATION_20261213', sudo['MESSAGE'])

    def test_legacy_diagnosis_is_read_only_and_reports_pending_transition(self):
        with patch.object(exporter.subprocess, 'run', side_effect=self.journal.run):
            report = exporter.diagnose(self.output, self.checkpoint, machine_id='synthetic-machine')
        self.assertEqual(report['journal_scope'], 'all-accessible')
        self.assertEqual(report['checkpoint_scope'], 'system')
        self.assertTrue(report['scope_transition_pending'])
        self.assertEqual(report['selected_window']['categories']['sudo'], 1)
        self.assertEqual(self.checkpoint.read_bytes(), self.original)
        self.assertFalse(Path(str(self.checkpoint) + '.lock').exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_legacy_checkpoint_resumes_after_exact_anchor_without_rewind(self):
        with self.assertLogs(exporter.LOG, level='WARNING') as notices:
            result = self.export()
        self.assertEqual(result, {'scanned': 2, 'exported': 2})
        self.assertTrue(any('UNASSESSED' in line for line in notices.output))
        path, = self.output.rglob('*.json')
        data = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(data['records'], [self.journal.sudo, self.journal.ssh])
        state = json.loads(self.checkpoint.read_text())
        self.assertEqual(state['version'], 1)
        self.assertEqual(state['filter_version'], 1)
        self.assertEqual(state['machine_id'], self.legacy['machine_id'])
        self.assertEqual(state['cursor'], 'after-ssh')
        self.assertEqual(state['anchor_sha256'], exporter.record_hash(self.journal.ssh))
        self.assertEqual(state['journal_scope'], 'all-accessible')
        self.assertEqual(state['scope_transition'], {
            'from': 'system', 'to': 'all-accessible', 'after_cursor': 'anchor',
            'pre_cursor_coverage': 'unassessed'})
        for command in self.journal.commands:
            self.assertTrue(any(arg.startswith(('--cursor=', '--after-cursor=')) for arg in command))

    def test_unknown_scope_is_rejected_without_publication(self):
        state = dict(self.legacy, journal_scope='unknown')
        self.checkpoint.write_text(canonical(state), encoding='utf-8')
        before = self.checkpoint.read_bytes()
        with self.assertRaisesRegex(ValueError, 'Unsupported checkpoint journal scope'):
            self.export()
        self.assertEqual(self.checkpoint.read_bytes(), before)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_missing_anchor_nearest_entry_cannot_silently_rebaseline(self):
        self.journal.records.remove(self.journal.anchor)
        with self.assertRaisesRegex(ValueError, 'continuity lost'):
            self.export()
        self.assertEqual(self.checkpoint.read_bytes(), self.original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_changed_anchor_hash_cannot_upgrade_checkpoint(self):
        self.journal.anchor['MESSAGE'] = 'SYNTHETIC changed anchor'
        with self.assertRaisesRegex(ValueError, 'continuity lost'):
            self.export()
        self.assertEqual(self.checkpoint.read_bytes(), self.original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_failed_checkpoint_commit_replays_without_database_duplicates(self):
        with patch.object(exporter, 'save_checkpoint', side_effect=OSError('synthetic commit failure')):
            with self.assertRaises(OSError):
                self.export()
        self.assertEqual(self.checkpoint.read_bytes(), self.original)
        self.export()
        paths = list(self.output.rglob('*.json'))
        self.assertEqual(len(paths), 2)
        with closing(sqlite3.connect(':memory:')) as connection:
            initialize_collector(connection)
            initialize_linux_database(connection)
            import_events(connection, {'EventId': 1, 'Message': 'SYNTHETIC Windows source'})
            windows_before = connection.execute('SELECT * FROM events').fetchall()
            results = [import_linux_events(connection, parse_batch(json.loads(p.read_text()))) for p in paths]
            self.assertEqual(sum(result['inserted'] for result in results), 2)
            self.assertEqual(sum(result['duplicates'] for result in results), 2)
            self.assertEqual(connection.execute('SELECT * FROM events').fetchall(), windows_before)
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM collector_batches').fetchone()[0], 0)

    def test_failed_publication_cannot_commit_scope_transition(self):
        with patch.object(exporter, 'publish_no_replace', side_effect=PermissionError('synthetic share denial')):
            with self.assertRaises(PermissionError):
                self.export()
        self.assertEqual(self.checkpoint.read_bytes(), self.original)
        self.assertEqual(list(self.output.rglob('*.json')), [])
        self.assertEqual(len(list(self.output.rglob('*.tmp'))), 1)

    def test_no_new_records_does_not_rewrite_legacy_state_for_scope_only(self):
        self.journal.records = [self.journal.before, self.journal.anchor]
        self.assertEqual(self.export()['scanned'], 0)
        self.assertEqual(self.checkpoint.read_bytes(), self.original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_scope_metadata_does_not_change_existing_event_identity(self):
        old_batch = {'event_source': 'linux_journal', 'schema_version': 1,
                     'filter_version': 1, 'records': [self.journal.anchor]}
        wider_batch = dict(old_batch, journal_scope='all-accessible',
                           records=[self.journal.anchor, self.journal.sudo])
        with closing(sqlite3.connect(':memory:')) as connection:
            initialize_linux_database(connection)
            import_linux_events(connection, parse_batch(old_batch))
            original = connection.execute('SELECT fingerprint,original_json FROM linux_events').fetchone()
            result = import_linux_events(connection, parse_batch(wider_batch))
            self.assertEqual(result, {'inserted': 1, 'duplicates': 1})
            self.assertEqual(connection.execute('SELECT fingerprint,original_json FROM linux_events WHERE id=1').fetchone(), original)

    def test_transition_provenance_survives_later_pages_and_new_boot(self):
        self.export()
        state = json.loads(self.checkpoint.read_text())
        next_record = synthetic_record('new-boot-sudo', 'sudo', 'synthetic-user : COMMAND=/usr/bin/id')
        next_record['_BOOT_ID'] = 'synthetic-next-boot'
        self.journal.records.append(next_record)
        self.export()
        current = json.loads(self.checkpoint.read_text())
        self.assertEqual(current['scope_transition'], state['scope_transition'])
        self.assertEqual(current['cursor'], 'new-boot-sudo')
        self.assertEqual(current['machine_id'], self.legacy['machine_id'])

    def test_machine_mismatch_still_fails_closed(self):
        self.checkpoint.write_text(canonical(dict(self.legacy, machine_id='wrong-machine')), encoding='utf-8')
        before = self.checkpoint.read_bytes()
        with self.assertRaisesRegex(ValueError, 'mismatched checkpoint'):
            self.export()
        self.assertEqual(self.checkpoint.read_bytes(), before)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_fresh_checkpoint_records_scope_without_claiming_historical_coverage(self):
        self.checkpoint.unlink()  # Synthetic fixture only.
        self.export()
        state = json.loads(self.checkpoint.read_text())
        self.assertEqual(state['journal_scope'], 'all-accessible')
        self.assertNotIn('scope_transition', state)
