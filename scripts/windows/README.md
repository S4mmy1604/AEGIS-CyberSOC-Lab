> Historical exporter guide, 13 December 2026. Older bypass commands are not current live guidance. See [current operations](../../docs/operations/current-guidance.md). Preserve policy and checkpoint identity.

# Manual Sysmon export from the Windows VM

`export-sysmon.ps1` targets Windows PowerShell **5.1** and runs exactly one bounded
export per invocation. It reads genuine Event ID 1 records from
`Microsoft-Windows-Sysmon/Operational`. Nothing schedules or starts it automatically.
Use a VM account permitted to read that channel and write to the VirtualBox share;
an elevated Windows PowerShell console may be needed for log access.

## Copy the script to the VM

On the host, from the project root, copy only the script into the shared folder:

```powershell
Copy-Item -LiteralPath .\scripts\windows\export-sysmon.ps1 -Destination C:\AEGIS-Transfer\export-sysmon.ps1
```

Inside the VM, open Windows PowerShell and copy it to a local directory:

```powershell
New-Item -ItemType Directory -Path C:\AEGIS-Lab\scripts -Force | Out-Null
Copy-Item -LiteralPath \\VBOXSVR\AEGIS-Transfer\export-sysmon.ps1 -Destination C:\AEGIS-Lab\scripts\export-sysmon.ps1
$PSVersionTable.PSVersion
Test-Path -LiteralPath \\VBOXSVR\AEGIS-Transfer
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -FilterXPath '*[System[EventID=1]]' -MaxEvents 1 |
    Select-Object Id, RecordId, MachineName, TimeCreated
```

Confirm version 5.1, share access, and a genuine event before the export. The host
collector ignores the copied `.ps1` file.

## One-time execution and verification

Run manually **inside the VM**:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\AEGIS-Lab\scripts\export-sysmon.ps1 -InitialBatchSize 20 -BatchSize 1000
$LASTEXITCODE
```

`Bypass` applies to this process only; it does not change the saved execution
policy. No packages or modules are installed. Default output is
`\\VBOXSVR\AEGIS-Transfer`. The checkpoint and exclusive lock stay local in
`$env:LOCALAPPDATA\AEGIS-Lab\sysmon-export.checkpoint.json` and its `.lock` sibling.
To override locations, add `-OutputDirectory '\\VBOXSVR\AEGIS-Transfer'` and
`-CheckpointPath 'C:\AEGIS-Lab\state\sysmon-export.checkpoint.json'`. Use the same
checkpoint, account and destination for subsequent runs. Keep state off shared
folders and outside the repository/OneDrive. A UNC checkpoint is rejected.

Successful output names the completed batch and checkpoint record ID; errors exit
with code 1. Verify the printed batch, not an unrelated older file:

```powershell
# Replace the name with the exact completed filename printed by the exporter.
$batch = '\\VBOXSVR\AEGIS-Transfer\sysmon-REPLACE-WITH-PRINTED-NAME.json'
$events = Get-Content -LiteralPath $batch -Raw | ConvertFrom-Json
@($events).Count
$events | Select-Object EventID, EventRecordID, Computer, TimeCreated
Get-Content -LiteralPath "$env:LOCALAPPDATA\AEGIS-Lab\sysmon-export.checkpoint.json" -Raw
```

The JSON is always an array, even for one event. Its fields are `EventID` (integer),
`Computer` (the event's MachineName, never inferred), `TimeCreated` (the event's
DateTime serialized by PS 5.1 as `/Date(milliseconds)/`), `Message` (unchanged), and
`EventRecordID` (integer). The existing parser accepts this shape and retains the
endpoint, UTC timestamps and message; it currently does not retain EventRecordID
in normalized records. The original batch retains it for forensic correlation.

For a host-side parser-only smoke test, from the project root, use the exact
filename printed by the exporter:

```powershell
python -m backend.app.main "C:\AEGIS-Transfer\sysmon-REPLACE-WITH-PRINTED-NAME.json" data/processed/exporter-verification.json
```

Choose an unused output filename to preserve prior verification artifacts. This
does not import into SQLite. Inspect Computer, EventId, TimeCreated, UtcTime and
Message in the new normalized output. Do not run the collector for this workflow
unless you separately choose to test ingestion.

Run the exporter manually again to test the incremental path. It exports only
records newer than the checkpoint, oldest first, up to BatchSize. Natural process
activity from opening PowerShell can itself produce new Event ID 1 records, so a
second run need not be empty. If no new matching records exist, it writes neither
a batch nor a checkpoint update. Re-run manually to drain a backlog.

## Reliability and recovery

- First run intentionally exports only the latest InitialBatchSize Event ID 1
  records, sorted ascending before publication. A warning explains that earlier
  history is outside this initial baseline. It is not a historical log backup.
- Later queries use EventRecordID, not wall-clock timestamps. The checkpoint also
  binds the machine, channel and destination, and hashes the last event's XML.
  An exclusive local file handle prevents concurrent use of the same cursor.
- Each unique timestamp/GUID batch is created with CreateNew as `.tmp`, flushed
  and closed, then renamed in the same directory to `.json` with a non-overwriting
  File.Move. The collector ignores `.tmp`. Atomic rename depends on the VirtualBox
  shared filesystem honoring same-directory rename; verify this in the VM smoke
  test. No script can guarantee server-side durability during a host/share outage.
- Only after final publication does the script atomically replace its local
  checkpoint. Permission errors, unavailable shares, missing messages and malformed
  checkpoints fail explicitly. Existing batches and unfinished `.tmp` files are
  retained; the script never deletes or overwrites them. Resolve the cause and retry.
- A crash after publication but before checkpoint replacement may replay events
  into a new unique batch. This is intentional at-least-once delivery: the host
  database's existing fingerprints deduplicate the events. Publication is not an
  acknowledgment that the host imported the batch.
- If the checkpoint event has rolled out, the log was cleared, or its ID now refers
  to different content, the exporter stops without resetting state. It also checks
  continuity after selection, before publication. Preserve the checkpoint and
  batches, obtain archived EVTX/backups and reconcile any missing interval manually.
  Only after accounting for that interval should you explicitly select a new
  checkpoint path and accept a new recent baseline. Do not blindly delete the old
  checkpoint. Overwritten records cannot be recovered from the active log by this
  exporter, and long delays between runs can exhaust log retention.

Query semantics reference: [Microsoft Get-WinEvent documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1).

## Tests

From the host project root:

```powershell
python -m unittest discover -s backend/tests -v
```

Exporter tests invoke actual `powershell.exe` with synthetic records and mocked
Get-WinEvent, using only temporary local folders. They test initial/incremental
selection, empty queries, failures, rollover/reset, checkpoint replay, locking,
non-overwriting publication and compatibility with the Python parser. They do
not query real Sysmon, access the live share or change the real SQLite database.
Exporter execution tests are skipped on systems without Windows PowerShell.
