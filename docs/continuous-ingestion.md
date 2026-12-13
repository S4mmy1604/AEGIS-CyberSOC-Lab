> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Historical migration procedure and continuous ingestion

**Migration is complete.** The active database is `C:\AEGIS-Runtime\aegis.db`.
The 42-event counts below describe the original migration, not current state.
Do not repeat migration or roll back to the stale OneDrive store. Current
operation: [Phase 1 acceptance](phase1-acceptance.md).

There are two machines. Run Python/collector commands on the **host**. Run
exporter/Task Scheduler commands inside the **Windows VM**. This guide does not
register, enable or start a scheduled task automatically.

## 1. Understand the existing paths

The inspected host database is the project-root `data\aegis.db` under OneDrive.
It contains 42 events and 3 rows in `collector_batches`, and integrity_check
reported `ok`. Those three rows ARE the host collector checkpoints: there is no
separate manifest to move. They refer to files in `C:\AEGIS-Transfer`.
Neither collector-default `%LOCALAPPDATA%\AEGIS-Lab\aegis.db` nor the previous
smoke-test database existed at inspection. Do not switch to a new empty default.

The VM exporter has a separate checkpoint, normally
`%LOCALAPPDATA%\AEGIS-Lab\sysmon-export.checkpoint.json` **inside the VM**.
Do not move or reset that checkpoint as part of the host database migration.

## 2. Stop the host collector and verify the migration

In the console running the old collector press **Ctrl+C**, and wait for
`Collector stopped by Ctrl+C` and the PowerShell prompt. Close database browsers
that have pending write transactions. Do not use Stop-Process/taskkill for normal
shutdown. Process enumeration may be restricted, so check your collector consoles.
Do not run old and new collectors in parallel during cutover.

From the host project root, this creates a new verified backup (never overwrites):

```powershell
python -m backend.app.migrate_runtime --source data/aegis.db --destination C:\AEGIS-Runtime\aegis.db --expected-events 42
```

If migration has already been completed, do NOT repeat that command against the
same destination. Instead compare before starting the migrated collector:

```powershell
python -m backend.app.migrate_runtime --source data/aegis.db --destination C:\AEGIS-Runtime\aegis.db --expected-events 42 --verify-only
python -m backend.app.database --db C:\AEGIS-Runtime\aegis.db count
python -m backend.app.database --db C:\AEGIS-Runtime\aegis.db recent --limit 5
```

Expect `identical: true`, `integrity: ok`, 42 events and 3 collector checkpoints.
Verification compares the complete logical database, not just counts, including
schemas, event IDs, fingerprints, source JSON, timestamps and checkpoint rows.
Do not proceed on a mismatch. After new ingestion, a difference from the frozen
original is expected; equality is a **pre-cutover** test only.

The migration holds BEGIN IMMEDIATE on a guard connection to block new writes,
then calls SQLite's backup API using a separate read connection. It copies a
consistent committed snapshot, including committed WAL data, while allowing idle
connections/readers. An active writer must finish within the timeout or migration
fails. It never copies the `.db` with Copy-Item, truncates the source WAL, or
removes source sidecars. The new copy is made standalone, integrity-checked and
compared before no-overwrite publication. Partial staging files are retained on
failure; they are not a verified destination. Source WAL/SHM files belong to
SQLite and must not be deleted manually.

Once migration releases its lock an old collector could write to the old path
again. This is why stopping the old collector and the final verify-only check
are required. If stale, preserve both files and migrate the up-to-date source to
another unused destination name; never overwrite either database. Point subsequent
commands at that verified destination.

Reference: [Python sqlite3 backup API](https://docs.python.org/3.12/library/sqlite3.html#sqlite3.Connection.backup).

## 3. Start, stop and restart the host collector

Do not run these until you have completed the preceding comparison. On the host,
from the project root, optionally scan once first:

```powershell
python -m backend.app.collector --input-dir C:\AEGIS-Transfer --db C:\AEGIS-Runtime\aegis.db --once
python -m backend.app.database --db C:\AEGIS-Runtime\aegis.db count
```

Unchanged previously processed files should be logged as checkpointed/skipped.
New completed batches can legitimately increase the count above 42.

Start foreground polling:

```powershell
python -m backend.app.collector --input-dir C:\AEGIS-Transfer --db C:\AEGIS-Runtime\aegis.db --interval 10
```

Stop: press **Ctrl+C in that same console**, wait for the shutdown message and
prompt. Restart: run the identical command above; its checkpoints persist inside
the migrated database. There is no stop subcommand or service to stop. Do not
start another copy while one is running. Source JSON is retained on failures.

In another host console, these read-only checks are safe during collection:

```powershell
python -m backend.app.database --db C:\AEGIS-Runtime\aegis.db count
python -m backend.app.database --db C:\AEGIS-Runtime\aegis.db recent --limit 5
python -c "import sqlite3; c=sqlite3.connect('file:C:/AEGIS-Runtime/aegis.db?mode=ro', uri=True); print('integrity:',c.execute('PRAGMA integrity_check').fetchall()); print('checkpoints:',c.execute('SELECT COUNT(*) FROM collector_batches').fetchone()[0]); c.close()"
```

Check logs for inserted/duplicate/skipped counts and errors, Computer identities
in recent rows, integrity `ok`, and checkpoint growth as new batches arrive.
Both host CLIs now default to C:\AEGIS-Runtime\aegis.db; production restarts
should still pass explicit --db and --require-existing-db.
Mutable databases and checkpoints now reside outside OneDrive/version control.

## 4. Prepare the exporter task INSIDE the Windows VM

On the host, copy the preparation script into the share manually:

```powershell
Copy-Item .\scripts\windows\prepare-exporter-task.ps1 C:\AEGIS-Transfer\prepare-exporter-task.ps1
```

Inside the VM, sign in as the **same account that successfully ran the exporter**.
If elevating, elevate that account, not a different administrator account. Confirm
the checkpoint exists and its LastRecordId has not been reset:

```powershell
$checkpoint = "$env:LOCALAPPDATA\AEGIS-Lab\sysmon-export.checkpoint.json"
Get-Content -LiteralPath $checkpoint -Raw
Test-Path \\VBOXSVR\AEGIS-Transfer
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 1
Copy-Item \\VBOXSVR\AEGIS-Transfer\prepare-exporter-task.ps1 C:\AEGIS-Lab\scripts\prepare-exporter-task.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\AEGIS-Lab\scripts\prepare-exporter-task.ps1 -ExporterPath C:\AEGIS-Lab\scripts\export-sysmon.ps1 -CheckpointPath $checkpoint -XmlPath C:\AEGIS-Lab\sysmon-export-task.xml
```

If the exporter used a custom checkpoint, substitute that EXACT existing path.
The generator requires a valid existing checkpoint and never changes it. Choose
an unused XmlPath; it refuses to overwrite an existing file. Review the generated
XML in Notepad. It binds the signed-in account's SID, the existing checkpoint and
the destination recorded in that checkpoint, then invokes PowerShell 5.1.

The configuration repeats every minute indefinitely, prevents overlapping runs,
permits battery operation, and stops a hung invocation after five minutes.
The exporter's existing lock and atomic checkpoint behavior protect retries.
The task is **disabled** and remains unregistered. No password is requested or
stored in the XML or command line. Do not use SYSTEM: access to the VirtualBox
share has only been verified for your interactive account.

It uses InteractiveToken ("Run only when user is logged on") and HighestAvailable.
The account must remain logged in and have Sysmon-read, local checkpoint-write,
and VirtualBox share-write permissions. HighestAvailable does not grant rights
the account does not have. This is deliberately not a logged-out unattended
configuration: S4U/no-stored-password mode does not provide network access.
See [Microsoft task logon types](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-logontype-principaltype-element).

**Only when you choose to enable scheduling later:** open Task Scheduler inside
the VM, Import Task, select this XML, review the account, action, trigger,
conditions and settings, and keep it disabled when saving. Verify its checkpoint
argument. Enable it only after an end-to-end manual export/host collection check.
Do not select "Run whether user is logged on or not" as a workaround; that changes
the credential/network model. Enabling allows the one-minute trigger to run, so
do it only when ready. Nothing in this project automatically imports/enables it.

After YOU enable scheduling, inspect Last Run Time/Last Run Result in Task
Scheduler. Result 0 means the exporter exited successfully, not proof of host
ingestion. Match new batch filenames, increasing VM checkpoint IDs, host collector
logs and stored event counts. On failure inspect share access, log permissions,
the existing checkpoint and the exporter recovery guide. To pause, disable the
task and let any current export finish; do not delete its checkpoint.

## 5. Rollback without deleting data

Before collecting anything new: stop the migrated collector. Verify-only equality
should still hold. Restart against the original path:

```powershell
python -m backend.app.collector --input-dir C:\AEGIS-Transfer --db data/aegis.db --interval 10
```

After new ingestion: stop both collectors first. Keep both databases and all
incoming JSON. Do not replace the newer runtime database with the stale original.
To resume against the original, use the command above; its older checkpoints
will replay retained batches and event fingerprints suppress duplicate events.
This relies on ALL post-migration batch files still being available at the same
transfer paths. If any are missing, do not roll back that way: preserve the newer
database and use the backup tool to create another unused database path instead,
then run the collector there. Compare integrity, events and checkpoint state
before resuming. Nothing automatically deletes or overwrites either database.
