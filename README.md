# CyberSOC: AEGIS Lab

Python 3.12 standard library tools. Run commands from the project root.

For opt-in Kali journal authentication export and a separate review-database test,
see [Linux journal ingestion](docs/linux-journal-ingestion.md).

For migration to `C:\AEGIS-Runtime`, host collector cutover/rollback and a disabled
VM exporter task configuration, follow [the continuous-ingestion guide](docs/continuous-ingestion.md).

For the manual Windows PowerShell 5.1 VM exporter, see
[the exporter copy, execution and verification workflow](scripts/windows/README.md).

Normalize PowerShell Sysmon JSON (existing parser CLI):

```powershell
python -m backend.app.main data/raw/aegis-events.json data/processed/sysmon_normalized.json
```

Store normalized events locally:

```powershell
python -m backend.app.database init
python -m backend.app.database import data/processed/sysmon_normalized.json
python -m backend.app.database count
python -m backend.app.database recent --limit 5
```

The database CLI and collector default to `C:\AEGIS-Runtime\aegis.db`.
Init/import create missing parent directories; no existing database is migrated.
Use `--db PATH` before the subcommand to choose another database. `import`
creates the schema if needed and defaults to `data/processed/sysmon_normalized.json`.
`count` and `recent` require an existing initialized database.

Storage maps `EventId`, `Image`, `CommandLine`, `ParentImage`, `ProcessGuid`,
`ProcessId`, `User` and `Message` to their corresponding database columns.
`timestamp_utc` uses `UtcTime`, falling back to `TimeCreated`; missing values
remain null. `computer` is null unless the normalized record supplies `Computer`.
`ingested_at_utc` records import time, not event time. `source_json` retains the
complete normalized record, including both timestamps and parser warnings.

Each import is one transaction. Invalid records reject and roll back the batch.
EventId must be integer 1; optional text fields must be strings or null, and
ProcessId must be a nonnegative SQLite integer or null. Duplicate events are
skipped using a UNIQUE SHA-256 fingerprint of canonical source JSON, excluding
only the parser-generated `Warnings` field. Key order and ingestion time do not
affect fingerprints. Changed source content is a distinct event. Source JSON
files are opened for reading only. Database files and SQLite sidecars are ignored.

Endpoint identity repair for previously imported events:

```powershell
# Preserve the old normalized file; regenerate into a new file from raw evidence.
python -m backend.app.main data/raw/aegis-events.json data/processed/sysmon_with_computer.json
# Preview only: no rows are changed.
python -m backend.app.database backfill-computer data/processed/sysmon_with_computer.json
# Explicitly apply the reviewed updates.
python -m backend.app.database backfill-computer data/processed/sysmon_with_computer.json --apply
python -m backend.app.database count
# Subsequent imports use the enriched file and should be duplicates.
python -m backend.app.database import data/processed/sysmon_with_computer.json
```

The parser preserves the top-level `Computer` string exactly; absent/null values
remain null and malformed non-string values produce null with a warning. It does
not infer the endpoint from the message, username or local hostname.

Use `backfill-computer` before importing reparsed events into an existing database:
adding Computer changes the event fingerprint, so ordinary import alone would
create additional records. Backfill matches the complete normalized source apart
from Computer and parser warnings. It updates only null legacy identities, their
stored source JSON and fingerprints, preserving row IDs, messages, ingestion
times and event count. It never inserts or deletes rows. Conflicting fingerprints
or ambiguous endpoint matches abort the whole transaction; unmatched rows remain
unchanged. Preview reports matched/updated counts; updated is zero without
`--apply`. Review that matched count before applying. Do not re-import the old
identity-free file after repair, since it has the old fingerprints.

Run all tests (synthetic fixtures and temporary databases):

```powershell
python -m unittest discover -s backend/tests -v
```

File collector (Windows host, manually started):

```powershell
# One-time smoke test into a separate database outside OneDrive.
python -m backend.app.collector --input-dir "C:\AEGIS-Transfer" --db "$env:LOCALAPPDATA\AEGIS-Lab\collector-smoke.db" --once
python -m backend.app.database --db "$env:LOCALAPPDATA\AEGIS-Lab\collector-smoke.db" count
python -m backend.app.database --db "$env:LOCALAPPDATA\AEGIS-Lab\collector-smoke.db" recent --limit 5
# Repeat: unchanged batches should be logged as checkpointed/skipped.
python -m backend.app.collector --input-dir "C:\AEGIS-Transfer" --db "$env:LOCALAPPDATA\AEGIS-Lab\collector-smoke.db" --once

# Continuous polling of the same store; stop with Ctrl+C.
python -m backend.app.collector --input-dir "C:\AEGIS-Transfer" --db "$env:LOCALAPPDATA\AEGIS-Lab\collector-smoke.db" --interval 10
```

The collector defaults to `C:\AEGIS-Transfer`, a ten-second polling interval,
and `C:\AEGIS-Runtime\aegis.db` for events and checkpoints. It creates
the database parent directory if needed. The smoke-test database is separate
from the existing `data/aegis.db`; no existing events are moved or reset.
To use the existing store explicitly, pass `--db data/aegis.db` (inside OneDrive).
No collector runs until you invoke it.

Producer contract: on the VM export into a uniquely named `*.tmp` file under
`\\VBOXSVR\AEGIS-Transfer`, close it completely, then rename it to a unique
`*.json` name in that same directory. Publish each completed batch once; do not
append to published files. The collector ignores `.tmp`, checks JSON file size,
mtime and identity over a one-second settling window and again after reading,
then parses the stable snapshot. Stability checks alone cannot prove a paused
writer is complete: use the rename protocol. Scanning covers only the immediate
directory. Incoming evidence is never renamed, overwritten or deleted.

The existing parser handles raw PowerShell arrays/single events, BOM-marked
UTF-16 and UTF-8 exports, and retains Computer, timestamps and original messages.
Parser warnings and rejected event IDs are logged. Successful batches (including
empty batches or batches with explicitly skipped unsupported IDs) are checkpointed
in `collector_batches` in the selected database using absolute path plus content
SHA-256. Changed content is reconsidered; different files with overlapping events
use the existing event fingerprints to prevent duplicate storage.

Checkpoints are committed only after successful transactional event imports.
Interruption between commits can replay a batch, but event deduplication makes
this safe. Invalid JSON, read failures and import/checkpoint errors are logged and
retried on subsequent scans; sources are retained. A once-only scan exits with
code 1 on errors, otherwise 0 (deferred changing files are logged as skipped).
Continuous polling logs errors and keeps polling; Ctrl+C closes the connection
and exits cleanly. SQLite and checkpoint state stay in the ignored database,
with no separate manifest to sync or version. Use one collector per database.
