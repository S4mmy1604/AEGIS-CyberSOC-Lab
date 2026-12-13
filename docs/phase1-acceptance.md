> Address values in this publication derivative use documentation examples, not the original lab network. Original Git history is preserved.

> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 1 consolidated deployment and acceptance

13 December 2026. **Source engineering passed; live acceptance pending.**
Use the existing runtime database and cursors. No migration, historical replay,
checkpoint reset, task registration or package installation is required.
This procedure has been prepared, not run against the VMs.

## Execution order

1. LAPTOP: stage a release and record the read-only baseline. Leave the existing
   collector running during preparation.
2. KALI-VM: verify and promote the complete script pair using the block below.
   Diagnostics must pass without changing the cursor; no export occurs here.
3. LAPTOP: perform controlled collector cutover, then resume its foreground
   command. The first cutover must stop the old, pre-lock process explicitly.
4. WIN-VM: manually generate/export a new marked process event. Keep its scheduled
   task disabled. KALI-VM: generate/export genuine auth activity incrementally.
5. LAPTOP: correlate batches and records, repeat a stable poll, verify integrity
   and capture private evidence. Close bugs only after these checks pass.

## LAPTOP — one PowerShell block

Run from the project root. Native-command failures are checked explicitly for
Windows PowerShell 5.1. The block pauses before cutover; do not confirm until
Kali deployment passed and the old collector exited gracefully.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location "$env:USERPROFILE\OneDrive\Desktop\CyberSOC-AEGIS-Lab"
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
if ((git branch --show-current) -ne 'develop') { throw 'Expected tested develop branch' }
if (git status --porcelain) { throw 'Working tree must be clean' }
$revision = (git rev-parse HEAD).Trim()
$release = Join-Path 'C:\AEGIS-Transfer\kali\.aegis-releases' $revision
& $py -B -m backend.app.status --db C:\AEGIS-Runtime\aegis.db
if ($LASTEXITCODE -ne 0) { throw 'Read-only database verification failed' }
& $py -B -m backend.app.prepare_release --destination $release
if ($LASTEXITCODE -ne 0) { throw 'Release preparation failed; do not overwrite an existing release' }
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $release 'release.json')
Write-Host "KALI release commit: $revision"
Get-CimInstance Win32_Process | Where-Object {
    $_.Name -match '^python(w)?\.exe$' -and $_.CommandLine -match 'backend\.app\.collector'
} | Select-Object ProcessId,ParentProcessId,CommandLine | Format-List

# Complete KALI deployment below. Then stop the OLD collector using Ctrl+C
# in its owning console. Do not use taskkill, delete locks, or reset state.
$answer = Read-Host 'After Kali diagnosis passed AND old collector exited, type CUTOVER'
if ($answer -cne 'CUTOVER') { throw 'Cutover deferred; staged release retained' }
$running = @(Get-CimInstance Win32_Process | Where-Object {
    $_.Name -match '^python(w)?\.exe$' -and $_.CommandLine -match 'backend\.app\.collector'
})
if ($running.Count -ne 0) { throw 'Collector process still present: do not start another' }
& $py -B -m backend.app.status --db C:\AEGIS-Runtime\aegis.db
if ($LASTEXITCODE -ne 0) { throw 'Pre-cutover integrity failed' }
& $py -B -m backend.app.collector --input-dir C:\AEGIS-Transfer --linux-subdir kali --db C:\AEGIS-Runtime\aegis.db --require-existing-db --interval 10
# Runs in foreground; Ctrl+C here stops it cleanly. Restart with the same command.
```

Expected startup: one PID, Windows root `C:\AEGIS-Transfer`, Linux directory
`C:\AEGIS-Transfer\kali`, runtime DB above, interval 10, instance lock acquired.
Unchanged batches are skipped. New files report inserted/duplicates/errors.
The venv launcher and its Python child form one instance, not two competitors.

The original collector was started hidden. If its owning console is unavailable,
**defer the cutover and leave it running** until a controlled graceful shutdown
can be arranged. It has no stop subcommand. The new lock cannot protect against
that pre-lock version. This sprint does not kill or restart it automatically.

## KALI-VM — one Bash deployment block

Paste the full commit and release.json hash printed on LAPTOP. The Python
bootstrap verifies files before executing the release manager. Use the existing
root-owned cursor, not a sudo-dependent home default. Nothing here exports events.

```bash
set -euo pipefail
read -rp 'Full release commit from LAPTOP: ' revision
read -rp 'release.json SHA256 from LAPTOP: ' expected
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
[[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]]
release="/media/sf_AEGIS-Linux/.aegis-releases/$revision"
mountpoint -q /media/sf_AEGIS-Linux
printf '%s  %s\n' "$expected" "$release/release.json" | sha256sum -c -
python3 -B - "$release" <<'VERIFY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads((p / 'release.json').read_text())
names = {'export-journal.py', 'journal_common.py', 'manage-journal.py'}
if set(m['sha256']) != names:
    raise SystemExit('Unexpected release file set')
for name in sorted(names):
    f = p / name
    if f.is_symlink() or hashlib.sha256(f.read_bytes()).hexdigest() != m['sha256'][name]:
        raise SystemExit('SHA256 failure: ' + name)
print('Release bootstrap SHA256: PASS')
VERIFY
sudo python3 -B "$release/manage-journal.py" deploy \
  --release "$release" --live-dir /media/sf_AEGIS-Linux \
  --checkpoint /home/kali/AEGIS-Lab/journal-checkpoint.json \
  --backup-root /home/kali/AEGIS-Lab/releases
sudo stat -c 'checkpoint owner=%U group=%G mode=%a' /home/kali/AEGIS-Lab/journal-checkpoint.json
sudo python3 -B - <<'STATE'
import json
from pathlib import Path
p = Path('/home/kali/AEGIS-Lab/journal-checkpoint.json')
s = json.loads(p.read_text())
assert s['version'] == s['filter_version'] == 1
assert s['journal_scope'] == 'all-accessible'
assert s['scope_transition']['from'] == 'system'
assert s['scope_transition']['to'] == 'all-accessible'
assert s['scope_transition']['pre_cursor_coverage'] == 'unassessed'
print({k: s.get(k) for k in ('cursor', 'journal_scope', 'scope_transition', 'last_batch')})
STATE
sha256sum /media/sf_AEGIS-Linux/export-journal.py /media/sf_AEGIS-Linux/journal_common.py
echo 'Deployment/diagnostics complete. Retain printed source rollback directory. No export performed.'
```

Expected: synthetic PAM/sudo/SSH probes PASS, startup `+PAM` excluded; real exact
cursor/anchor diagnosis succeeds; checkpoint bytes/owner/mode unchanged.
The manager holds the existing checkpoint lock through pair promotion and restores
the old pair if post-promotion diagnosis fails. A lock/hash/anchor failure stops
deployment; investigate without changing the cursor. Never modify an anchor hash.

## WIN-VM — one PowerShell 5.1 verification/export block

No Windows source update is needed. Run as the same signed-in account used by the
existing task/exporter, elevated if that is its established execution identity.
This reads the authoritative configured paths rather than guessing LOCALAPPDATA.

```powershell
$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName 'AEGIS-Sysmon-Exporter'
if ($task.State -ne 'Disabled') { throw 'Task must remain disabled for manual validation' }
if (@($task.Actions).Count -ne 1) { throw 'Review unexpected task action count' }
$argsText = $task.Actions[0].Arguments
$exporter = [regex]::Match($argsText, '(?i)-File\s+"([^"]+)"').Groups[1].Value
$checkpoint = [regex]::Match($argsText, '(?i)-CheckpointPath\s+"([^"]+)"').Groups[1].Value
$output = [regex]::Match($argsText, '(?i)-OutputDirectory\s+"([^"]+)"').Groups[1].Value
if (!$exporter -or !$checkpoint -or !$output) { throw 'Review task arguments; do not substitute new paths' }
if (!(Test-Path -LiteralPath $exporter -PathType Leaf) -or !(Test-Path -LiteralPath $checkpoint -PathType Leaf)) { throw 'Missing existing exporter/checkpoint' }
$state = Get-Content -LiteralPath $checkpoint -Raw | ConvertFrom-Json
if ($state.OutputDirectory -ine $output) { throw 'Checkpoint destination mismatch' }
if (!(Test-Path -LiteralPath $output -PathType Container)) { throw 'Share unavailable' }
$task | Select-Object TaskName,State
$task.Actions | Format-List Execute,Arguments
Get-FileHash -Algorithm SHA256 -LiteralPath $exporter
Get-Content -LiteralPath $checkpoint -Raw
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 | Select-Object RecordId,Id,TimeCreated,MachineName
$marker = 'AEGIS_WINDOWS_PHASE1_' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '_' + [guid]::NewGuid().ToString('N').Substring(0,8)
cmd.exe /c "echo $marker"
Write-Host "Record this marker: $marker"
Start-Sleep -Seconds 3
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $exporter -OutputDirectory $output -CheckpointPath $checkpoint -BatchSize 1000
if ($LASTEXITCODE -ne 0) { throw 'Exporter failed; preserve checkpoint and output' }
Get-Content -LiteralPath $checkpoint -Raw
```

Expected exporter path: `C:\AEGIS-Lab\scripts\export-sysmon.ps1`; output
`\\VBOXSVR\AEGIS-Transfer`. Its actual account-specific checkpoint comes from
the task action. Existing exporter locking prevents concurrent invocations.
An old backlog can place the marked event beyond the first 1000-record page;
repeat incremental export, retaining every cursor, rather than replay old batches.

## Controlled auth acceptance after the new host collector is verified

Record UTC time, exact markers and host max IDs from status before generating new
events. In a **second LAPTOP console**, create one normal successful SSH session:
`ssh kali@192.0.2.10 'printf "AEGIS_PHASE1_SSH\n"'`.
Use the previously verified host key and interactive password/key authentication;
never put credentials in a command. The marker is command output; correlate the
server's `Accepted ... from 192.0.2.1` by time/account/source port, not by expecting
that marker in the sshd authentication message. Do not disable host-key checks.

On **KALI-VM**, run `date -u --iso-8601=seconds`, then
`sudo /usr/bin/printf 'AEGIS_SUDO_PHASE1_%s\n' "$(date -u +%Y%m%dT%H%M%SZ)"`.
This is a real sudo command, with genuine PAM behavior governed by local policy.
Then run the corrected exporter incrementally:
`sudo python3 -B /media/sf_AEGIS-Linux/export-journal.py --output-dir /media/sf_AEGIS-Linux --checkpoint /home/kali/AEGIS-Lab/journal-checkpoint.json --require-checkpoint --batch-size 1000`.
Repeat to drain new backlog pages until the recorded timestamps are reached.
No --initial-lines, cursor reset, replacement checkpoint or historical re-import.

## Read-only SQL and batch correlation

On LAPTOP, `python -B -m backend.app.status --db C:\AEGIS-Runtime\aegis.db`
uses a single read-only transaction and reports integrity, counts, max IDs,
category counts and duplicate fingerprints. Run with the recovered venv Python.
Use these queries through a SQLite connection opened with
`sqlite3.connect('file:C:/AEGIS-Runtime/aegis.db?mode=ro', uri=True)`:

```sql
PRAGMA integrity_check;
SELECT COUNT(*) FROM events;
SELECT COUNT(*) FROM linux_events;
SELECT id,computer,timestamp_utc,command_line FROM events
WHERE instr(command_line,'AEGIS_WINDOWS_PHASE1_') > 0 ORDER BY id DESC;
SELECT id,hostname,timestamp_utc,category,message FROM linux_events
WHERE (category='sudo' AND instr(message,'AEGIS_SUDO_PHASE1_') > 0)
   OR (category='ssh' AND message LIKE '%Accepted %from 192.0.2.1 %')
ORDER BY id DESC;
SELECT id,timestamp_utc,category,message FROM linux_events
WHERE category='pam' ORDER BY id DESC LIMIT 10;
SELECT source_path,sha256,processed_at_utc FROM linux_collector_batches
ORDER BY processed_at_utc DESC LIMIT 5;
SELECT source_path,sha256,processed_at_utc FROM collector_batches
ORDER BY processed_at_utc DESC LIMIT 5;
SELECT fingerprint,COUNT(*) FROM events GROUP BY fingerprint HAVING COUNT(*)>1;
SELECT fingerprint,COUNT(*) FROM linux_events GROUP BY fingerprint HAVING COUNT(*)>1;
```

Match new IDs/timestamps to the saved baseline; older accepted SSH and markers do
not prove a new deployment. Match each exported batch name and SHA256 to collector
logs and the correct batch table. On a later poll with no newly published batches,
counts remain stable and files are checkpointed/skipped. Do not copy historical
batches to test duplicates on the live store; automated replay tests cover this.
The historical `+PAM` row remains by design. Prove exclusion through corrected
synthetic probes and new batch contents, not by expecting old rows to disappear.

## Rollback

On KALI-VM, use the verified release manager's `rollback` action, passing its
printed **source backup directory** as --release; keep the same --checkpoint,
--live-dir and --backup-root arguments. For example, retain the existing `$release`
variable and run `sudo python3 -B "$release/manage-journal.py" rollback --release "$backup" --live-dir /media/sf_AEGIS-Linux --checkpoint /home/kali/AEGIS-Lab/journal-checkpoint.json` after setting `$backup` to the actual printed directory.
This validates backup hashes, preserves the **current** cursor, backs up the
replaced scripts, locks, diagnoses and restores code only. An older helper will
restore its known broad-PAM behavior. Never restore checkpoint snapshots.

For host rollback, stop the new foreground collector with Ctrl+C. Keep the same
runtime DB and batch tables. With a clean working tree, switch to the preserved
`fix/AEGIS-BUG-001-pam-classification` branch and run the earlier collector with
explicit `--db C:\AEGIS-Runtime\aegis.db --linux-subdir kali --input-dir C:\AEGIS-Transfer --interval 10`
(the older CLI has no --require-existing-db flag/lock). Verify no process is
running before restart. Do not reset Git, remove lock files or replace the DB.

## Acceptance and private portfolio evidence

- [x] 170 isolated automated tests passed; 0 failures/errors/skips.
- [x] Runtime read-only integrity ok; fingerprints and journal scope unchanged.
- [x] Local logical commits and tested source integration into develop prepared.
- [ ] Reviewed full release SHA256 matches on LAPTOP and KALI-VM.
- [ ] Candidate and live exact-anchor diagnostics pass; scope transition retained.
- [ ] Checkpoint ownership/mode and bytes unchanged during deployment.
- [ ] Old collector gracefully stopped; exactly one updated collector holds lock.
- [ ] New genuine Windows, sudo, PAM and successful SSH events correlated end to end.
- [ ] Later stable polls skip checkpointed files; no duplicate fingerprints.
- [ ] Final integrity ok; backup/rollback paths recorded; no unexplained batch errors.
- [ ] BUG-001 through BUG-005 live acceptance signed off; Phase 1 operational closure.

Capture test summary/commit history, release hashes, checkpoint scope summary
(redact full cursor/machine identifiers), collector startup paths/lock and batch
results, read-only SQL counts/integrity, marked Sysmon/sudo and SSH correlation,
and the unchanged disabled scheduled task. Keep originals outside Git; publish
only separately reviewed/redacted copies without credentials or raw evidence.
