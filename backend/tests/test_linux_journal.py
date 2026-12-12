"""SYNTHETIC journal records only; no active database, journalctl or live share."""

import importlib.util
import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from backend.app import collector
from backend.app.database import import_events
from backend.app.linux_database import import_linux_events, initialize_linux_database
from scripts.linux.journal_common import category, normalize_record, parse_batch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('aegis_export_journal', ROOT / 'scripts/linux/export-journal.py')
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def record(cursor='synthetic-cursor-1', **changes):
    data = {
        '__CURSOR': cursor, '_HOSTNAME': 'SYNTHETIC-KALI', '_MACHINE_ID': 'synthetic-machine',
        '_BOOT_ID': 'synthetic-boot-1', '_SYSTEMD_UNIT': 'ssh.service',
        'SYSLOG_IDENTIFIER': 'sshd', 'MESSAGE': 'Accepted publickey for synthetic-user',
        '__REALTIME_TIMESTAMP': '1704067200123456', '__MONOTONIC_TIMESTAMP': '12345',
        '_SOURCE_REALTIME_TIMESTAMP': '1704067200123000',
        'SYNTHETIC_EXTRA': ['duplicate-field-value-1', 'duplicate-field-value-2'],
    }
    data.update(changes)
    return data


def batch(*records):
    return {'event_source': 'linux_journal', 'schema_version': 1,
            'filter_version': 1, 'records': list(records)}


class FakeJournal:
    def __init__(self, records):
        self.records = records
        self.calls = []

    def __call__(self, options):
        self.calls.append(options)
        available = self.records
        if '_COMM=sudo' in options:
            available = [item for item in available if item.get('_COMM') == 'sudo']
        cursor = next((item.split('=', 1)[1] for item in options if item.startswith('--cursor=')), None)
        if cursor is not None:
            return [item for item in available if item['__CURSOR'] == cursor][:1]
        after = next((item.split('=', 1)[1] for item in options if item.startswith('--after-cursor=')), None)
        lines = next(item.split('=', 1)[1] for item in options if item.startswith('--lines='))
        if after is not None:
            index = next(i for i, item in enumerate(available) if item['__CURSOR'] == after)
            return available[index + 1:][:int(lines)]
        return available[-int(lines):]


class LinuxParserStorageTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(':memory:')
        self.addCleanup(self.connection.close)
        collector.initialize_collector(self.connection)
        import_events(self.connection, {'EventId': 1, 'Message': 'SYNTHETIC Windows evidence'})
        initialize_linux_database(self.connection)

    def test_preserves_original_fields_and_microsecond_timestamp(self):
        source = record()
        parsed = normalize_record(source)
        self.assertEqual(parsed['original_json'], source)
        self.assertEqual(parsed['hostname'], source['_HOSTNAME'])
        self.assertEqual(parsed['timestamp_utc'], '2024-01-01T00:00:00.123456Z')
        self.assertEqual(parsed['category'], 'ssh')
        import_linux_events(self.connection, [parsed])
        raw, = self.connection.execute('SELECT original_json FROM linux_events').fetchone()
        self.assertEqual(json.loads(raw), source)
        self.assertEqual(self.connection.execute('SELECT COUNT(*) FROM events').fetchone()[0], 1)

    def test_missing_optional_fields_and_binary_message_are_not_invented(self):
        parsed = normalize_record({'__CURSOR': 'synthetic', 'SYSLOG_IDENTIFIER': 'sudo'})
        for key in ('hostname', 'timestamp_utc', 'message', 'boot_id', 'systemd_unit'):
            self.assertIsNone(parsed[key])
        self.assertTrue(parsed['warnings'])
        binary = record(SYSLOG_IDENTIFIER='sudo', MESSAGE=[255, 0, 1])
        parsed = normalize_record(binary)
        self.assertIsNone(parsed['message'])
        self.assertEqual(parsed['original_json']['MESSAGE'], [255, 0, 1])

    def test_auth_filter_and_unrelated_records(self):
        self.assertEqual(category(record(SYSLOG_IDENTIFIER='sudo', MESSAGE='COMMAND=/usr/bin/id')), 'sudo')
        self.assertEqual(category(record(SYSLOG_IDENTIFIER='login', MESSAGE='pam_unix(login:session): session opened')), 'pam')
        self.assertIsNone(category(record(SYSLOG_IDENTIFIER='kernel', _SYSTEMD_UNIT=None, MESSAGE='SYNTHETIC unrelated')))
        self.assertIsNone(category(record(MESSAGE='Server listening on port 22')))

    def test_realistic_synthetic_systemd_json_field_combinations(self):
        fixture = json.loads((ROOT / 'backend/tests/fixtures/synthetic_journal_auth.json').read_text(encoding='utf-8'))
        self.assertIn('SYNTHETIC', fixture['fixture_notice'])
        for case in fixture['cases']:
            with self.subTest(case=case['name']):
                original = json.dumps(case['record'], sort_keys=True)
                self.assertEqual(category(case['record']), case['expected_category'])
                if case['expected_category'] is not None:
                    parsed = normalize_record(case['record'])
                    self.assertEqual(parsed['original_json'], case['record'])
                    self.assertEqual(parsed['message'], case['record']['MESSAGE'])
                self.assertEqual(json.dumps(case['record'], sort_keys=True), original)

    def test_malformed_cursor_and_timestamp(self):
        for value in (None, '', [], 42):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_record(record(__CURSOR=value))
        self.assertIsNone(normalize_record(record(__REALTIME_TIMESTAMP='not-a-time'))['timestamp_utc'])
        self.assertIsNone(normalize_record(record(__REALTIME_TIMESTAMP='9' * 50))['timestamp_utc'])

    def test_repeat_import_and_duplicate_cursors(self):
        parsed = normalize_record(record())
        self.assertEqual(import_linux_events(self.connection, [parsed, parsed]), {'inserted': 1, 'duplicates': 1})
        self.assertEqual(import_linux_events(self.connection, [parsed]), {'inserted': 0, 'duplicates': 1})

    def test_multiple_boots_and_machines_are_distinct(self):
        sources = [record(), record(_BOOT_ID='synthetic-boot-2'), record(_MACHINE_ID='synthetic-machine-2')]
        self.assertEqual(import_linux_events(self.connection, [normalize_record(item) for item in sources])['inserted'], 3)

    def test_cursor_conflict_rolls_back_entire_import(self):
        import_linux_events(self.connection, [normalize_record(record())])
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            import_linux_events(self.connection, [normalize_record(record('new-cursor')),
                                normalize_record(record(MESSAGE='Failed password for synthetic-user'))])
        self.assertEqual(self.connection.execute('SELECT COUNT(*) FROM linux_events').fetchone()[0], 1)

    def test_batch_validation_prevents_source_confusion(self):
        for data in (None, [], record(), {'EventId': 1}, batch({'EventID': 1}), batch(None)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_batch(data)


class LinuxCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.input = self.root / 'transfer'
        self.linux = self.input / 'kali'
        self.linux.mkdir(parents=True)
        self.db = self.root / 'runtime.db'
        self.connection = sqlite3.connect(self.db)
        self.addCleanup(lambda: self.connection.close())
        collector.initialize_collector(self.connection)
        initialize_linux_database(self.connection)

    def write(self, path, data):
        path.write_text(json.dumps(data), encoding='utf-8')

    def scan(self):
        return collector.scan_once(self.connection, self.linux, 0, source='linux')

    def test_restart_repeat_batches_and_windows_checkpoint_preserved(self):
        self.write(self.input / 'windows.json', {'EventID': 1, 'Message': 'Synthetic Windows event'})
        collector.scan_once(self.connection, self.input, 0)
        before = self.connection.execute('SELECT * FROM collector_batches').fetchall()
        self.write(self.linux / 'first.json', batch(record()))
        source_bytes = (self.linux / 'first.json').read_bytes()
        self.assertEqual(self.scan()['inserted'], 1)
        self.connection.close()
        self.connection = sqlite3.connect(self.db)
        self.assertEqual(self.scan()['skipped'], 1)
        self.write(self.linux / 'second.json', batch(record()))
        self.assertEqual(self.scan()['duplicates'], 1)
        self.assertEqual(self.connection.execute('SELECT * FROM collector_batches').fetchall(), before)
        self.assertEqual((self.linux / 'first.json').read_bytes(), source_bytes)

    def test_linux_and_windows_source_isolation(self):
        self.write(self.input / 'wrong.json', batch(record()))
        self.write(self.linux / 'wrong.json', {'EventID': 1, 'Message': 'synthetic'})
        with self.assertLogs(collector.LOG, level='ERROR'):
            self.assertEqual(collector.scan_once(self.connection, self.input, 0)['errors'], 1)
        with self.assertLogs(collector.LOG, level='ERROR'):
            self.assertEqual(self.scan()['errors'], 1)
        for table in ('events', 'linux_events', 'collector_batches', 'linux_collector_batches'):
            self.assertEqual(self.connection.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 0)

    def test_tmp_malformed_retry_and_recovery(self):
        self.write(self.linux / 'incomplete.tmp', batch(record()))
        bad = self.linux / 'broken.json'
        bad.write_text('{bad', encoding='utf-8')
        with self.assertLogs(collector.LOG, level='ERROR'):
            result = self.scan()
        self.assertEqual((result['errors'], result['skipped']), (1, 1))
        self.assertEqual(bad.read_text(encoding='utf-8'), '{bad')
        self.write(bad, batch(record()))
        self.assertEqual(self.scan()['inserted'], 1)

    def test_cli_opt_in_keeps_both_sources(self):
        self.write(self.input / 'windows.json', {'EventID': 1, 'Message': 'Synthetic Windows event'})
        self.write(self.linux / 'linux.json', batch(record()))
        with patch.object(collector.time, 'sleep'):
            self.assertEqual(collector.main(['--input-dir', str(self.input), '--db', str(self.db),
                                             '--linux-subdir', 'kali', '--once']), 0)
        self.assertEqual(self.connection.execute('SELECT COUNT(*) FROM events').fetchone()[0], 1)
        self.assertEqual(self.connection.execute('SELECT COUNT(*) FROM linux_events').fetchone()[0], 1)

    def test_reserved_batch_directory_is_discovered_without_windows_recursion(self):
        directory = self.linux / 'journal-synthetic-reservation'
        directory.mkdir()
        self.write(directory / 'journal-synthetic.json', batch(record()))
        self.assertEqual(collector.scan_once(self.connection, self.input, 0)['processed'], 0)
        self.assertEqual(self.scan()['inserted'], 1)


class LinuxExporterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'shared'
        self.output.mkdir()
        self.state = self.root / 'local/state.json'
        self.journal = FakeJournal([record()])

    def export(self, **kwargs):
        return exporter.export_once(self.output, self.state, reader=self.journal,
                                    machine_id='synthetic-machine', **kwargs)

    def test_initial_export_then_incremental_oldest_page(self):
        self.assertEqual(self.export(), {'scanned': 1, 'exported': 1})
        self.journal.records += [record('cursor-2'), record('cursor-3')]
        self.assertEqual(self.export(batch_size=1)['exported'], 1)
        self.assertEqual(json.loads(self.state.read_text())['cursor'], 'cursor-2')
        self.assertEqual(self.export(batch_size=1)['exported'], 1)
        before = self.state.read_bytes()
        self.assertEqual(self.export()['scanned'], 0)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(len(list(self.output.rglob('*.json'))), 3)
        for path in self.output.rglob('*.json'):
            self.assertTrue(parse_batch(json.loads(path.read_text())))

    def test_unrelated_only_publishes_empty_batch_before_advancing(self):
        self.journal.records = [record(SYSLOG_IDENTIFIER='kernel', MESSAGE='unrelated', _SYSTEMD_UNIT=None)]
        self.assertEqual(self.export(), {'scanned': 1, 'exported': 0})
        path, = self.output.rglob('*.json')
        self.assertEqual(json.loads(path.read_text())['records'], [])
        self.assertTrue(self.state.exists())

    def test_empty_journal_does_not_create_checkpoint(self):
        self.journal.records = []
        self.assertEqual(self.export()['scanned'], 0)
        self.assertFalse(self.state.exists())

    def test_readable_older_sudo_outside_initial_window_explains_zero_export(self):
        sudo = record('old-sudo', _COMM='sudo', SYSLOG_IDENTIFIER=None, _SYSTEMD_UNIT='session-2.scope',
                      MESSAGE='synthetic-user : USER=root ; COMMAND=/usr/bin/id')
        unrelated = record('recent-kernel', _COMM='kworker', SYSLOG_IDENTIFIER='kernel',
                           _SYSTEMD_UNIT=None, MESSAGE='Synthetic unrelated kernel entry')
        self.journal.records = [sudo, unrelated]
        before = list(self.output.iterdir())
        report = exporter.diagnose(self.output, self.state, initial_lines=1,
                                   reader=self.journal, machine_id='synthetic-machine')
        self.assertEqual(report['selected_window']['matched'], 0)
        self.assertEqual(report['historical_sudo_probe']['categories']['sudo'], 1)
        self.assertEqual(report['historical_sudo_outside_selected_window'], 1)
        self.assertFalse(self.state.parent.exists())
        self.assertEqual(list(self.output.iterdir()), before)
        self.assertEqual(self.export(initial_lines=1)['exported'], 0)

    def test_diagnosis_preserves_checkpoint_and_explains_bounded_backlog(self):
        self.journal.records = [record('old-sudo', _COMM='sudo', MESSAGE='Synthetic sudo command')]
        self.export()
        self.journal.records += [
            record('kernel-page', _COMM='kernel', SYSLOG_IDENTIFIER='kernel', _SYSTEMD_UNIT=None, MESSAGE='unrelated'),
            record('later-sudo', _COMM='sudo', MESSAGE='synthetic-user : COMMAND=/usr/bin/id')]
        before_state = self.state.read_bytes()
        before_files = {str(path): path.read_bytes() for path in self.output.rglob('*') if path.is_file()}
        report = exporter.diagnose(self.output, self.state, batch_size=1,
                                   reader=self.journal, machine_id='synthetic-machine')
        self.assertEqual(report['selection'], 'after-checkpoint-oldest-page')
        self.assertEqual(report['selected_window']['matched'], 0)
        self.assertEqual(report['historical_sudo_probe']['matched'], 2)
        self.assertEqual(self.state.read_bytes(), before_state)
        self.assertEqual({str(path): path.read_bytes() for path in self.output.rglob('*') if path.is_file()}, before_files)
        self.assertEqual(self.export(batch_size=1)['exported'], 0)
        self.assertEqual(self.export(batch_size=1)['exported'], 1)

    def test_diagnostic_cli_never_calls_export_or_checkpoint_writer(self):
        with patch.object(exporter, 'diagnose', return_value={'read_only': True}) as inspect:
            with patch.object(exporter, 'export_once') as publish:
                with patch.object(exporter, 'save_checkpoint') as save:
                    with patch('sys.stdout'):
                        self.assertEqual(exporter.main(['--diagnose', '--checkpoint',
                                                        'synthetic-unused-checkpoint.json']), 0)
                    inspect.assert_called_once()
                    publish.assert_not_called()
                    save.assert_not_called()

    def test_publication_failure_preserves_old_checkpoint_and_tmp(self):
        self.export()
        before = self.state.read_bytes()
        self.journal.records.append(record('cursor-2'))
        with patch.object(exporter, 'publish_no_replace', side_effect=PermissionError('synthetic denial')):
            with self.assertRaises(PermissionError):
                self.export()
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(len(list(self.output.rglob('*.tmp'))), 1)
        self.assertEqual(self.export()['exported'], 1)

    def test_checkpoint_failure_replays_without_losing_published_batch(self):
        self.export()
        before = self.state.read_bytes()
        self.journal.records.append(record('cursor-2'))
        with patch.object(exporter, 'save_checkpoint', side_effect=OSError('synthetic local write failure')):
            with self.assertRaises(OSError):
                self.export()
        self.assertEqual(self.state.read_bytes(), before)
        self.export()
        self.assertEqual(len(list(self.output.rglob('*.json'))), 3)
        with closing(sqlite3.connect(':memory:')) as connection:
            initialize_linux_database(connection)
            for path in self.output.rglob('*.json'):
                import_linux_events(connection, parse_batch(json.loads(path.read_text())))
            self.assertEqual(connection.execute('SELECT COUNT(*) FROM linux_events').fetchone()[0], 2)

    def test_missing_or_changed_anchor_fails_without_reset(self):
        self.export()
        before = self.state.read_bytes()
        for records in ([record('different-cursor')], [record(MESSAGE='Changed synthetic content')]):
            self.journal.records = records
            with self.assertRaisesRegex(ValueError, 'continuity lost'):
                self.export()
            self.assertEqual(self.state.read_bytes(), before)

    def test_corrupt_checkpoint_and_unavailable_directory_fail(self):
        self.state.parent.mkdir(parents=True)
        self.state.write_text('{broken', encoding='utf-8')
        with self.assertRaises(ValueError):
            self.export()
        self.assertEqual(self.state.read_text(), '{broken')
        with self.assertRaises(ValueError):
            exporter.export_once(self.root / 'missing', self.state, machine_id='synthetic')

    def test_duplicate_query_cursors_fail_before_publication(self):
        self.journal.records = [record(), record()]
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.export()
        self.assertFalse(self.state.exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_new_boot_can_continue_when_old_anchor_is_retained(self):
        self.export()
        self.journal.records.append(record('new-boot-cursor', _BOOT_ID='synthetic-boot-2'))
        self.assertEqual(self.export()['exported'], 1)
        self.assertEqual(json.loads(self.state.read_text())['cursor'], 'new-boot-cursor')

    def test_reserved_directory_collision_never_reuses_old_batch(self):
        with patch.object(exporter.uuid, 'uuid4') as generate:
            generate.return_value.hex = 'synthetic-collision'
            self.export()
            original = next(self.output.rglob('*.json')).read_bytes()
            self.journal.records.append(record('cursor-2'))
            before = self.state.read_bytes()
            with self.assertRaises(FileExistsError):
                self.export()
            self.assertEqual(next(self.output.rglob('*.json')).read_bytes(), original)
            self.assertEqual(self.state.read_bytes(), before)

    def test_existing_final_batch_never_overwritten(self):
        temporary, final = self.output / 'new.tmp', self.output / 'old.json'
        temporary.write_bytes(b'new synthetic')
        final.write_bytes(b'old synthetic')
        with self.assertRaises(OSError):
            exporter.publish_no_replace(temporary, final)
        self.assertEqual(final.read_bytes(), b'old synthetic')
        self.assertTrue(temporary.exists())

    def test_invalid_json_and_journalctl_permissions_fail(self):
        completed = subprocess.CompletedProcess([], 0, stdout='{bad\n', stderr='')
        with patch.object(exporter.subprocess, 'run', return_value=completed):
            with self.assertRaises(ValueError):
                exporter.read_journal([])
        completed = subprocess.CompletedProcess([], 0, stdout='', stderr='permission hint')
        with patch.object(exporter.subprocess, 'run', return_value=completed):
            with self.assertRaisesRegex(ValueError, 'warning/error'):
                exporter.read_journal([])

    def test_json_line_preserves_embedded_unicode_separators(self):
        source = record(SYSLOG_IDENTIFIER='sudo', MESSAGE='Synthetic\u2028line\u0085separators')
        completed = subprocess.CompletedProcess([], 0, stdout=json.dumps(source, ensure_ascii=False) + '\n', stderr='')
        with patch.object(exporter.subprocess, 'run', return_value=completed):
            self.assertEqual(exporter.read_journal([]), [source])
