# Phase 1 Linux journal export and controlled host ingestion

This feature is additive and opt-in. No genuine journal, transfer evidence or
active database was accessed by the implementation/tests. Review this workflow
before running it. Existing Windows exporter scheduling is unaffected.

## Files and source isolation

- `scripts/linux/export-journal.py`: manually exports one bounded page of the real
  accessible local journals using the installed `journalctl`; Python standard library only.
- `scripts/linux/journal_common.py`: shared filtering, validation and normalization.
  Copy it alongside the exporter. The host imports this same code from the repo.
- `backend/app/linux_database.py`: additive Linux tables and transactional inserts.
- `backend/app/collector.py`: optional `--linux-subdir kali`, with separate parsing,
  Linux storage and Linux checkpoint lookup. Default Windows behavior/CLI is retained.
- `backend/tests/test_linux_journal.py`: clearly synthetic records, mocked journalctl
  and temporary SQLite databases; no access to the active runtime store.

There is no Linux service, timer, cron job or network listener. The exporter is a
manual one-shot command. Authentication filtering version 1 selects sudo/sudo-i
identifiers, PAM messages (`pam_...(` or PAM), and authentication/session/connection
messages from sshd/sshd-session identifiers or SSH units. Ordinary unrelated
records, including sshd's listening announcement, are excluded. This conservative
filter is not a detector; other authentication sources and unusual/localized
message formats can fall outside its scope. Review real samples before widening it.

## First run on Kali

On the HOST, from the project root, copy the two source files to the existing
shared directory. These are script files, not evidence batches:

```powershell
Copy-Item .\scripts\linux\export-journal.py C:\AEGIS-Transfer\kali\export-journal.py
Copy-Item .\scripts\linux\journal_common.py C:\AEGIS-Transfer\kali\journal_common.py
```

Inside Kali, copy them to a local script directory:

```bash
mkdir -p "$HOME/AEGIS-Lab/scripts"
cp /media/sf_AEGIS-Linux/export-journal.py "$HOME/AEGIS-Lab/scripts/"
cp /media/sf_AEGIS-Linux/journal_common.py "$HOME/AEGIS-Lab/scripts/"
python3 --version
journalctl --version
findmnt /media/sf_AEGIS-Linux
```

Review the scripts. The mount must point to the verified writable VirtualBox
share, not an unmounted local directory. Use the journal-reading account already
authorized on Kali; the explicit sudo invocation below reads all accessible local journals
and keeps its checkpoint on the Kali local disk:

```bash
sudo python3 "$HOME/AEGIS-Lab/scripts/export-journal.py" \
  --output-dir /media/sf_AEGIS-Linux \
  --checkpoint /var/lib/aegis/journal-export.checkpoint.json \
  --initial-lines 200 --batch-size 1000

sudo cat /var/lib/aegis/journal-export.checkpoint.json
find /media/sf_AEGIS-Linux -maxdepth 2 -type f -name 'journal-*.json' -print
```

First run inspects the latest 200 **accessible journal records**, exporting only the
matching authentication records within that window. It logs that earlier history
is outside the initial baseline. It does not manufacture events: a batch may have
zero matches. Increase the initial window before first use if appropriate. Once
a checkpoint exists, initial-lines is ignored. Later invocations inspect the next
1000 records oldest-first; manually repeat to drain a backlog. The system's
journalctl must support `--lines=+N` for bounded oldest-first reads. Errors or
warnings from journalctl are failures, not an empty successful batch.

## Batch publication, checkpoints and gaps

Every batch reserves a NEW UUID directory using exclusive mkdir, such as
`journal-UUID/journal-UUID.tmp`. It writes UTF-8 JSON, flushes/fsyncs/closes it, then
renames the file to `journal-UUID.json` in that same directory/filesystem. It
never reuses an existing directory or overwrites a batch; abandoned `.tmp` files
remain available for investigation. No incoming evidence is deleted or edited.
Do not write into another exporter's reserved batch directory.

The unique directory is deliberate: Linux's VirtualBox shared-folder driver
rejects rename flags such as RENAME_NOREPLACE, while plain rename can overwrite.
Exclusive directory reservation prevents cooperating exporters from publishing
to an existing filename, including UUID collisions, using ordinary same-directory
rename. The host Linux scanner supports these batch directories and flat Linux
JSON files; it does not recursively scan arbitrary folders or symlinks. Verify
rename/fsync behavior on this actual mount during the manual test. Shared-folder
durability during a host crash is not guaranteed by the exporter.
Driver reference: [Linux vboxsf rename implementation](https://github.com/torvalds/linux/blob/master/fs/vboxsf/dir.c).

The envelope identifies `event_source: linux_journal`, schema/filter versions and
the list of original records. It contains no unrelated journal records, though
`end_cursor` and `scanned_records` describe scan progress. The local checkpoint
tracks the last **inspected** record, including nonmatching records, only AFTER
the batch's final publication. An empty matching list still produces a complete
batch before progress advances. If there are no new journal records at all,
neither a batch nor checkpoint update is written.

The checkpoint stores the opaque cursor, original anchor-record SHA-256, local
machine-id, output directory, filter version and journal scope. Legacy version-1
checkpoints without a scope are accepted as system-only checkpoints only after
exact anchor verification in the broader journal. Successful publication then
records `journal_scope: all-accessible` and the original transition cursor;
pre-cursor coverage remains explicitly unassessed. See
[AEGIS-BUG-006 transition and deployment instructions](bugs/AEGIS-BUG-006.md).
A local exclusive file lock
prevents concurrent use of that checkpoint. Keep checkpoint/lock files outside
the shared mount and OneDrive. Use the same local path on every invocation.
The exporter does not use journalctl's cursor-file option: that would update
state before our publication is verified.

Before and after reading a new page, it explicitly seeks to the saved cursor and
checks exact cursor/content equality. It also checks the new end anchor before
publishing. Normal rotation/new boots work while the anchor remains in retained
journal files. Vacuuming, volatile-journal loss at reboot, removed archives, changed
access, or an invalid/missing cursor can break continuity. The exporter stops with
an error, preserves state and does NOT silently fall back to a fresh time window.

On a gap: preserve checkpoint/batches and retrieve retained/archived journal data.
Reconcile the missing interval manually. Only after documenting/recovering the gap
should you choose another unused checkpoint path and deliberately accept a new
baseline. Do not delete/reset the old checkpoint or infer that missing records
were exported. Changing the filter version also requires an explicit review of
historical coverage; it does not automatically re-read older events.

A failure after publication but before checkpoint commit can produce replayed
records in a new unique batch. Host identities deduplicate them. An error during
local directory fsync may occur after an atomic checkpoint replacement; that
checkpoint still points only to an already published batch. Publication does not
mean the host has ingested the batch. See [journalctl cursor and JSON documentation](https://www.freedesktop.org/software/systemd/man/256/journalctl.html).

## Linux normalized schema and deterministic identity

The normalizer returns `event_source`, `hostname`, `timestamp_utc`, `category`
(`ssh`, `sudo` or `pam`), `message`, `journal_cursor`, `machine_id`, `boot_id`,
`systemd_unit`, `syslog_identifier`, `original_json`, and `warnings`.

`__REALTIME_TIMESTAMP` is interpreted as integer microseconds since the Unix epoch,
with UTC microsecond precision and no floating-point conversion. Missing or invalid
optional timestamps become null with a warning. Optional missing hostname, unit,
message, machine-id or boot-id remain null. A nonempty string __CURSOR is required;
malformed objects/cursors or wrong-source envelopes reject the whole batch.

All original fields/values are retained, including __CURSOR, _HOSTNAME,
_SYSTEMD_UNIT, SYSLOG_IDENTIFIER, MESSAGE, _BOOT_ID and every source timestamp.
Arrays/binary journal JSON values are retained in original_json; they are not
guessed into scalar text. Canonical reserialization preserves JSON values, not
the original journalctl whitespace/key order. Full source preservation is separate
from optional scalar normalized fields.

SHA-256 identity covers source, machine-id, hostname, boot-id and opaque cursor,
including explicit nulls for absent metadata. Boot/endpoint changes are distinct
even if a synthetic cursor repeats. A repeated identity with identical source
values is a duplicate; conflicting source data for the same identity rejects and
rolls back the batch, rather than silently dropping evidence.

## Controlled one-time host review (not the active database)

Keep the existing Windows collector running unchanged. From the HOST project root,
the following manually selected smoke-test store stays outside OneDrive and is
separate from `C:\AEGIS-Runtime\aegis.db`. Use an unused review filename for your
first review. The collector will create the needed parent directory and tables:

```powershell
python -m backend.app.collector --input-dir C:\AEGIS-Transfer --linux-subdir kali --db C:\AEGIS-Runtime\linux-review.db --once
```

This scans top-level Windows batches as well as the configured Linux subdirectory,
but stores them in separate tables in the REVIEW database. It does not change
the running Windows collector's database or checkpoints. Repeat the same command:
unchanged Linux batches should be checkpointed/skipped and overlapping batches
should report duplicates. Inspect original exports if any errors occur; failed
batches are left available for retry. `--once` exits 1 on errors.

Verification SQL (run against the review database):

```sql
PRAGMA integrity_check;
SELECT COUNT(*) AS windows_events FROM events;
SELECT COUNT(*) AS linux_events FROM linux_events;
SELECT COUNT(*) AS windows_batches FROM collector_batches;
SELECT COUNT(*) AS linux_batches FROM linux_collector_batches;
SELECT hostname, boot_id, category, COUNT(*) FROM linux_events
GROUP BY hostname, boot_id, category;
SELECT id, event_source, hostname, timestamp_utc, category, journal_cursor, message
FROM linux_events ORDER BY timestamp_utc DESC, id DESC LIMIT 5;
SELECT original_json FROM linux_events ORDER BY id DESC LIMIT 1;
SELECT fingerprint, COUNT(*) FROM linux_events GROUP BY fingerprint HAVING COUNT(*) > 1;
```

Without installing a SQLite command-line tool, a read-only Python verification is:

```powershell
@'
import sqlite3
from contextlib import closing
with closing(sqlite3.connect('file:C:/AEGIS-Runtime/linux-review.db?mode=ro', uri=True)) as c:
    print('integrity:', c.execute('PRAGMA integrity_check').fetchall())
    for table in ('events', 'collector_batches', 'linux_events', 'linux_collector_batches'):
        print(table, c.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0])
    print(c.execute('SELECT hostname, timestamp_utc, category, journal_cursor FROM linux_events ORDER BY id DESC LIMIT 5').fetchall())
'@ | python -
```

## Migration requirements before any eventual production enablement

No active database migration was run. When you later explicitly enable
`--linux-subdir kali` against the active database, initialization adds ONLY
`linux_events` and `linux_collector_batches` using CREATE TABLE IF NOT EXISTS.
Existing Windows tables, rows, fingerprints and checkpoint entries are untouched.
No reset or backfill is required. Existing database count/recent commands still
show Windows events; query Linux tables with the SQL above.

After review, stop the current host collector with Ctrl+C before replacing that
process with a Linux-enabled collector. Back up the runtime database using the
existing SQLite backup tool to another unused filename first. Explicit --db keeps
state at C:\AEGIS-Runtime. Do not run competing production collector instances.
Do not migrate back from the stale OneDrive copy or delete either source's state.
Rollback of feature enablement simply omits --linux-subdir on restart; leave the
additive tables intact. This document intentionally does not start production
ingestion, services, schedulers, alerts or network listeners.

## Tests and practical limits

### Diagnose exported=0 without changing the cursor

The current filter already recognizes `_COMM=sudo` even without
`SYSLOG_IDENTIFIER`, including sudo records whose unit is `session-N.scope`.
`SYSLOG_IDENTIFIER=sudo` is independently sufficient. PAM session/authentication
messages and authentication messages from `ssh.service` are also recognized.
An SSH listening announcement, a systemd service-start notice, or an unrelated
kernel message is not evidence of authentication and is excluded.

`journalctl _COMM=sudo` searches accessible matching history. Before AEGIS-BUG-006,
the exporter restricted every read to `--system`, excluding user-journal records.
The corrected exporter reads all accessible local journals, using a bounded
*unfiltered* page, THEN applies the unchanged auth filter. Historical matching
queries and export can still differ because:
sudo/PAM entries can be older than the initial recent window, at/before the saved
cursor, or later than the current oldest-first backlog page. Increasing
`--initial-lines` does nothing once an existing checkpoint selects incremental
mode. Read permission alone does not establish membership in the selected page.

For AEGIS-BUG-006, follow the linked staged-deployment guide rather than replacing
live files immediately. Only the exporter changed; the common helper remains
unchanged and must still be alongside it. Use the actual existing checkpoint
path and the same account as the working exporter:

```bash
python3 "$HOME/AEGIS-Lab/scripts/export-journal.py" \
  --output-dir /media/sf_AEGIS-Linux \
  --checkpoint /var/lib/aegis/journal-export.checkpoint.json \
  --diagnose
```

If that checkpoint is accessible only to root, use the same sudo invocation used
for export. Do not substitute another checkpoint path to avoid a permission error.
Diagnostics reads the same selection window, verifies an existing cursor, and
separately probes the latest 20 `_COMM=sudo` records from the accessible journals. It
prints counts/categories/source-field matches only. It never creates directories,
lock files or batches, and never writes/rewinds a checkpoint. A missing checkpoint
remains missing. Normal export now also logs classification counts and explains
zero-match pages. Filter version 1 and inclusion semantics have not changed.

Compare these READ-ONLY commands as the ordinary Kali account to check scope:

```bash
journalctl _COMM=sudo -o json --all --no-pager -n 5
journalctl --system _COMM=sudo -o json --all --no-pager -n 5
```

If default-scope output contains records but `--system` does not, investigate
journal scope/access instead of changing the classifier. Corrected diagnostics reports
`journal_scope: all-accessible`, the checkpoint's previous scope, and whether a
legacy scope transition is pending. If the historical probe finds matching sudo
records but `selected_window.matched` is zero, the selected-page explanation is
reproduced. A matching historical cursor outside the page is NOT proof that the
record was lost; it may already be checkpointed/exported. Check retained batches
before making that claim. Diagnose with no concurrent exporter if you want a
stable comparison, since normal journal activity can change between the reads.

AEGIS-BUG-006 was confirmed from the old hard-coded scope and supplied comparisons
showing sudo records after the same cursor only in the complete journal. Synthetic
split-journal tests reproduce that difference. Actual expanded-scope anchor
compatibility must still be checked on Kali before live export. Do not reset
state or widen classification rules simply to force a nonzero export. Existing
atomic publication, replay deduplication and all Windows behavior are unchanged.

```powershell
python -m unittest discover -s backend/tests -v
```

New tests use synthetic journal records, mocked journalctl and temporary local
folders/databases only. Linux kernel journal access, local flock, shared-folder
rename and real retention/permission behavior must still be verified in the Kali
manual test. The first recent window can legitimately contain zero auth matches;
do not fabricate events to make the count nonzero.
