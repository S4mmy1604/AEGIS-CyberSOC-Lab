# CyberSOC: AEGIS Lab

Phase 1 file-based security telemetry ingestion using Python 3.12 standard library
and Windows PowerShell 5.1. Genuine Sysmon process events and Kali journal
SSH/sudo/PAM records use separate normalization, tables and batch checkpoints.

Start with [the Phase 1 engineering report](docs/phase1-completion.md),
[consolidated deployment, rollback and acceptance](docs/phase1-acceptance.md),
and the [Phase 2 roadmap (not started)](docs/phase2-roadmap.md).
Engineering regression tests pass; live acceptance of the latest sprint is pending.

## Existing runtime paths

| Component | Established path |
|---|---|
| Host database, Windows and Linux batch checkpoints | `C:\AEGIS-Runtime\aegis.db` |
| Windows incoming batches | `C:\AEGIS-Transfer` |
| Linux incoming batches / host share | `C:\AEGIS-Transfer\kali` |
| Live Kali exporter/helper | `/media/sf_AEGIS-Linux/export-journal.py`, adjacent `journal_common.py` |
| Kali local journal checkpoint | `/home/kali/AEGIS-Lab/journal-checkpoint.json` (root-owned) |
| Windows exporter | `C:\AEGIS-Lab\scripts\export-sysmon.ps1` |
| Windows local checkpoint | Existing `-CheckpointPath` in disabled `AEGIS-Sysmon-Exporter` task action |

Both host CLIs default to the runtime database above; explicit --db overrides are
supported for isolated review stores. No command migrates the old OneDrive copy
implicitly. Do not use `data/aegis.db` as the active database or restore stale state.

## Tests and read-only diagnostics (LAPTOP)

Run from the project root with the existing virtual environment:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s backend/tests -v
.\.venv\Scripts\python.exe -B -m backend.app.status --db C:\AEGIS-Runtime\aegis.db
.\.venv\Scripts\python.exe -B -m backend.app.database --db C:\AEGIS-Runtime\aegis.db count
.\.venv\Scripts\python.exe -B -m backend.app.database --db C:\AEGIS-Runtime\aegis.db recent --limit 5
```

170 tests use isolated stores/checkpoints and clearly synthetic fixtures. Status
reads integrity, both sources' counts, checkpoint counts and duplicate groups in
one read-only transaction. Database count/recent are Windows-only read queries.
No automated test modifies live evidence, VM settings or scheduled tasks.

## Host collector

Only after the existing collector exited and controlled deployment is ready:

```powershell
.\.venv\Scripts\python.exe -B -m backend.app.collector --input-dir C:\AEGIS-Transfer --linux-subdir kali --db C:\AEGIS-Runtime\aegis.db --require-existing-db --interval 10
```

Ctrl+C in that console stops cleanly; restart with the identical command. No
automatic startup occurs. --once scans once; use a separate explicit review DB
for first-use experiments, omitting --require-existing-db only for intentional
creation. Production restarts require existing event/checkpoint tables and pass
quick_check. Every new collector holds an OS lock next to the resolved database;
leave the persistent lock file in place. A pre-lock process must be stopped
manually before first cutover. Do not run competing collectors against one store.

Producers publish unique completed JSON via .tmp then same-directory rename.
The collector retains all input, ignores incomplete/changing files, imports
transactions, logs errors for retry and checkpoints successful source path/hash
pairs inside SQLite. Linux scanning includes only the configured subdirectory and
journal-* batch directories; it does not interpret Linux records as Sysmon.
Existing Windows event fingerprints and Linux endpoint/boot/cursor identities are
unchanged. Replayed events deduplicate without resetting checkpoints.

## Parser and isolated storage workflows

The established parser CLI remains unchanged. For a deliberately isolated store:

```powershell
.\.venv\Scripts\python.exe -B -m backend.app.main INPUT.json OUTPUT.json
.\.venv\Scripts\python.exe -B -m backend.app.database --db C:\AEGIS-Runtime\review.db init
.\.venv\Scripts\python.exe -B -m backend.app.database --db C:\AEGIS-Runtime\review.db import OUTPUT.json
```

Replace INPUT/OUTPUT placeholders with reviewed paths; never overwrite raw input.
The parser accepts PowerShell EventID/EventId/Id=1, preserves Computer and original
Message, normalizes timestamps and warns about malformed/missing fields. Missing
or unsupported event IDs are not invented as process events. Storage preserves
nullable source fields and original normalized JSON. Invalid imports roll back.

Historical endpoint repair exists as `database backfill-computer INPUT.json`
(dry-run; --apply is an explicit write). It is not part of current deployment:
adding Computer changes source fingerprints, so do not re-import old normalized
files into production as a repair. No historical rows are changed by this sprint.

## Operational references

- [Linux journal schema, filtering, publication and gaps](docs/linux-journal-ingestion.md).
- [Windows exporter and disabled task preparation](scripts/windows/README.md).
- [Historical runtime migration reference](docs/continuous-ingestion.md): already completed.
- [Git and evidence handling](docs/version-control.md).
- [PAM correction](docs/bugs/AEGIS-BUG-001.md), [runtime paths](docs/bugs/AEGIS-BUG-002.md),
  [collector locking](docs/bugs/AEGIS-BUG-003.md), [Linux permissions](docs/bugs/AEGIS-BUG-004.md),
  [deployment consistency](docs/bugs/AEGIS-BUG-005.md), [closed scope correction](docs/bugs/AEGIS-BUG-006.md).

Databases/sidecars, checkpoints, private raw logs, credentials, backups and original
screenshots remain outside Git. No packages, network listeners, detections,
alerts, dashboard or Phase 2 services are introduced here. Nothing is published.
