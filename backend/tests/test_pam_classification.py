"""AEGIS-BUG-001: SYNTHETIC PAM fixtures; temporary state and databases only."""

import hashlib
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from backend.app.linux_database import import_linux_events, initialize_linux_database
from scripts.linux.journal_common import canonical, category, normalize_record, parse_batch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('aegis_pam_exporter', ROOT / 'scripts/linux/export-journal.py')
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def synthetic_record(message, *, cursor='synthetic-pam-session', identifier='login', **fields):
    record = {
        '__CURSOR': cursor, '__REALTIME_TIMESTAMP': '1797081600123456',
        '_MACHINE_ID': 'synthetic-machine', '_HOSTNAME': 'synthetic-kali',
        '_BOOT_ID': 'synthetic-boot', '_COMM': identifier,
        'SYSLOG_IDENTIFIER': identifier, 'MESSAGE': message,
    }
    record.update(fields)
    return record


def startup_record():
    return synthetic_record(
        'systemd 257.2-3 running in system mode (+PAM +AUDIT +SELINUX +APPARMOR +SECCOMP +OPENSSL)',
        cursor='synthetic-systemd-startup', identifier='systemd')


def batch(records):
    return {'event_source': 'linux_journal', 'schema_version': 1, 'filter_version': 1,
            'journal_scope': 'all-accessible', 'records': records}


class PamClassificationTests(unittest.TestCase):
    def test_genuine_pam_sessions_opened(self):
        for service in ('login', 'sshd', 'cron', 'lightdm', 'systemd-user'):
            with self.subTest(service=service):
                self.assertEqual(category(synthetic_record(
                    f'pam_unix({service}:session): session opened for user synthetic-user(uid=1000)')), 'pam')

    def test_genuine_pam_sessions_closed(self):
        self.assertEqual(category(synthetic_record(
            'pam_unix(login:session): session closed for user synthetic-user')), 'pam')

    def test_pam_authentication_failure(self):
        for message in (
            'pam_unix(login:auth): authentication failure; uid=0 user=synthetic-user',
            'pam_sss(sshd:auth): authentication failure; user=synthetic-user',
            'pam_faillock(login:auth): Consecutive login failures for user synthetic-user',
            'PAM: Authentication failure for synthetic-user',
            'PAM authentication failed for synthetic-user',
            'PAM: pam_setcred(): Permission denied',
        ):
            with self.subTest(message=message):
                self.assertEqual(category(synthetic_record(message)), 'pam')

    def test_sudo_execution_and_category_precedence(self):
        for message in ('synthetic-user : USER=root ; COMMAND=/usr/bin/id',
                        'pam_unix(sudo:session): session opened for user root'):
            self.assertEqual(category(synthetic_record(message, identifier='sudo')), 'sudo')

    def test_successful_ssh_authentication(self):
        self.assertEqual(category(synthetic_record(
            'Accepted publickey for synthetic-user from 192.0.2.10 port 54321 ssh2', identifier='sshd')), 'ssh')

    def test_failed_ssh_authentication(self):
        self.assertEqual(category(synthetic_record(
            'Failed password for invalid user synthetic-user from 192.0.2.10 port 54321 ssh2', identifier='sshd-session')), 'ssh')

    def test_systemd_startup_capability_is_not_authentication(self):
        self.assertIsNone(category(startup_record()))

    def test_unrelated_pam_word_and_module_mentions_are_excluded(self):
        for message in (
            'PAM configuration loaded', 'The PAM package was updated',
            'Build flags: +PAM -AUDIT', 'PAM: documentation updated',
            'PAM authentication modules are listed in the manual',
            'Documentation: pam_unix(login:auth): authentication failure example',
            'pam_unix(login): configuration example',
        ):
            with self.subTest(message=message):
                self.assertIsNone(category(synthetic_record(message, identifier='package-manager')))

    def test_missing_or_non_string_journal_fields_do_not_fabricate_auth(self):
        for record in ({}, {'MESSAGE': None}, {'MESSAGE': 12}, {'MESSAGE': ['PAM']},
                       {'MESSAGE': 'PAM configuration loaded', '_COMM': [], 'SYSLOG_IDENTIFIER': {}, '_SYSTEMD_UNIT': 1}):
            with self.subTest(record=record):
                self.assertIsNone(category(record))

    def test_malformed_records_remain_rejected(self):
        for record in (None, [], {}, {'__CURSOR': 42, 'MESSAGE': 'pam_unix(login:auth): authentication failure'}):
            with self.subTest(record=record), self.assertRaises(ValueError):
                normalize_record(record)

    def test_genuine_keyring_pam_session_messages_remain_supported(self):
        for message in ('gkr-pam: unable to locate daemon control file',
                        'gkr-pam: stashed password to try later in open session',
                        'gkr-pam: unlocked login keyring'):
            self.assertEqual(category(synthetic_record(message, identifier='lightdm')), 'pam')

    def test_plain_pam_session_and_account_events(self):
        for message in ('PAM: session opened for synthetic-user',
                        'PAM: session closed for synthetic-user',
                        'PAM: account expired for synthetic-user'):
            self.assertEqual(category(synthetic_record(message)), 'pam')

    def test_existing_event_fingerprint_and_original_json_stay_stable(self):
        source = synthetic_record('pam_unix(login:session): session opened for user synthetic-user')
        expected_identity = ['linux_journal', 'synthetic-machine', 'synthetic-kali',
                             'synthetic-boot', 'synthetic-pam-session']
        expected = hashlib.sha256(canonical(expected_identity).encode('utf-8')).hexdigest()
        self.assertEqual(expected, '68a0a6fc75baecab3c15158dac4e1e605770502e707f58d43944e925c5e4ca00')
        with closing(sqlite3.connect(':memory:')) as connection:
            initialize_linux_database(connection)
            self.assertEqual(import_linux_events(connection, [normalize_record(source)])['inserted'], 1)
            first = connection.execute('SELECT fingerprint,original_json,category FROM linux_events').fetchone()
            self.assertEqual(first, (expected, canonical(source), 'pam'))
            self.assertEqual(import_linux_events(connection, parse_batch(batch([source])))['duplicates'], 1)
            self.assertEqual(connection.execute('SELECT fingerprint,original_json,category FROM linux_events').fetchone(), first)

    def test_legacy_mixed_batch_skips_false_positive_but_keeps_authentication(self):
        source = synthetic_record('pam_unix(login:auth): authentication failure; user=synthetic-user')
        data = batch([startup_record(), source])
        before = canonical(data)
        with self.assertWarnsRegex(RuntimeWarning, 'Skipping non-authentication journal record at index 0'):
            parsed = parse_batch(data)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]['original_json'], source)
        self.assertEqual(canonical(data), before)

    def test_historical_false_positive_is_not_reclassified_or_deleted(self):
        old = startup_record()
        with closing(sqlite3.connect(':memory:')) as connection:
            initialize_linux_database(connection)
            with connection:
                connection.execute('''INSERT INTO linux_events
                    (event_source,category,journal_cursor,original_json,ingested_at_utc,fingerprint)
                    VALUES (?, ?, ?, ?, ?, ?)''',
                    ('linux_journal', 'pam', old['__CURSOR'], canonical(old), '2026-01-01T00:00:00Z', 'synthetic-legacy-fingerprint'))
            before = connection.execute('SELECT * FROM linux_events').fetchall()
            with self.assertWarns(RuntimeWarning):
                parsed = parse_batch(batch([old]))
            self.assertEqual(import_linux_events(connection, parsed)['inserted'], 0)
            self.assertEqual(connection.execute('SELECT * FROM linux_events').fetchall(), before)

    def test_malformed_batch_record_is_not_silently_skipped(self):
        auth = synthetic_record('pam_unix(login:session): session opened for user synthetic-user')
        for invalid in (None, {'__CURSOR': 42}, {'MESSAGE': 'PAM configuration loaded'}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_batch(batch([auth, invalid]))

    def test_bug006_scope_and_existing_checkpoint_continue_without_reset(self):
        anchor = synthetic_record('pam_unix(login:session): session closed for user synthetic-user', cursor='anchor')
        auth = synthetic_record('pam_unix(login:auth): authentication failure', cursor='auth')
        records = [anchor, startup_record(), auth]

        def reader(options):
            cursor = next((item.split('=', 1)[1] for item in options if item.startswith('--cursor=')), None)
            if cursor is not None:
                return [row for row in records if row['__CURSOR'] == cursor]
            self.assertIn('--after-cursor=anchor', options)
            return records[1:]

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            output = root / 'shared'
            output.mkdir()
            checkpoint = root / 'checkpoint.json'
            transition = {'from': 'system', 'to': 'all-accessible', 'after_cursor': 'original-legacy-anchor',
                          'pre_cursor_coverage': 'unassessed'}
            checkpoint.write_text(canonical({
                'version': 1, 'filter_version': 1, 'machine_id': 'synthetic-machine',
                'output_dir': str(output.resolve()), 'cursor': 'anchor',
                'anchor_sha256': exporter.record_hash(anchor), 'journal_scope': 'all-accessible',
                'scope_transition': transition}), encoding='utf-8')
            result = exporter.export_once(output, checkpoint, reader=reader, machine_id='synthetic-machine')
            self.assertEqual(result, {'scanned': 2, 'exported': 1})
            published, = output.rglob('*.json')
            data = json.loads(published.read_text())
            self.assertEqual(data['records'], [auth])
            self.assertEqual(data['journal_scope'], 'all-accessible')
            state = json.loads(checkpoint.read_text())
            self.assertEqual(state['cursor'], 'auth')
            self.assertEqual(state['filter_version'], 1)
            self.assertEqual(state['scope_transition'], transition)
