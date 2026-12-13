> Address values in this publication derivative use documentation examples, not the original lab network. Original Git history is preserved.

> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 2/3 practical exercises and deferred Phase 6 VM validation

The LAPTOP synthetic exercises can run now. WIN-VM/KALI-VM sections are prepared
for **Phase 6 only**, after separately controlled Phase 1 deployment. They have
not been executed or operationally accepted by this sprint. Never point exercise
generation at the real DB, shared evidence folders, project or exporter cursors.

## LAPTOP - VS Code PowerShell: isolated functional lab

Use the recovered project terminal. Every run creates a new directory outside
OneDrive; no database reset or deletion is needed. The generator labels all
records SYNTHETIC and never executes the suspicious command strings in its data.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location "$env:USERPROFILE\OneDrive\Desktop\CyberSOC-AEGIS-Lab"
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
$lab = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises\phase23-' + [guid]::NewGuid().ToString('N'))
& $py -B -m backend.app.exercise --directory $lab
if ($LASTEXITCODE -ne 0) { throw 'Exercise creation failed' }
Write-Host "SYNTHETIC training directory: $lab"
$sourceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath "$lab\events.db").Hash

$catalogue = & $py -B -m backend.app.detect rules --config "$lab\tuning.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Rule listing failed' }
$catalogue.rules.PSObject.Properties | Select-Object Name

$first = & $py -B -m backend.app.detect run --events-db "$lab\events.db" --alerts-db "$lab\alerts.db" --config "$lab\tuning.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Detection failed' }
$first.persistence
$first.findings | Group-Object severity | Select-Object Name,Count
$first | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath "$lab\first-run.json" -Encoding UTF8

$second = & $py -B -m backend.app.detect run --events-db "$lab\events.db" --alerts-db "$lab\alerts.db" --config "$lab\tuning.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$second.persistence
& $py -B -m backend.app.alerts --db "$lab\alerts.db" runs
if ($sourceHash -ne (Get-FileHash -Algorithm SHA256 -LiteralPath "$lab\events.db").Hash) { throw 'Source changed' }
```

Expected: 5 synthetic Windows + 9 synthetic Linux events; all 11 rule IDs are
exercised. First run: **20 inserted, 0 duplicates**. Second: **0 inserted,
20 duplicates**, with two completed execution records. Severity distribution:
5 Informational, 3 Medium, 7 High, 5 Critical. Original source SHA256 is unchanged.
There are more alerts than events because detections and correlations differ.
Fixture source timestamps are fixed to 13 December 2026 UTC, not current telemetry.
This distribution applies to the untouched generated tuning, not arbitrary policy.

The benign Get-Date, echo, sudo id and PAM session-open fixtures do not become
alert evidence. The encoded benign PowerShell fixture intentionally demonstrates
an approved-automation false positive: flags/context are suspicious indicators,
not proof of a harmful payload. Network/recovery/log-clearing commands are stored
as synthetic text only. **Do not execute those command strings to test a rule.**

### Investigate and manage an alert

Continue in the same LAPTOP terminal so $lab and $py refer to the isolated store.

```powershell
$listing = & $py -B -m backend.app.alerts --db "$lab\alerts.db" list --severity Critical --status open | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Search failed' }
$alertId = $listing.alerts[0].id
$alert = & $py -B -m backend.app.alerts --db "$lab\alerts.db" get $alertId | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Retrieval failed' }
$alert.details.risk_factors | Format-Table -AutoSize
$alert.evidence | Select-Object source,record_id,hostname,account,time,command_line
$alert.evidence | ConvertTo-Json -Depth 30
& $py -B -m backend.app.alerts --db "$lab\alerts.db" run $alert.first_run_id

$ack = & $py -B -m backend.app.alerts --db "$lab\alerts.db" transition $alertId --to acknowledged --actor synthetic-student --note 'Reviewed synthetic evidence' --expected-version $alert.version | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Acknowledgement failed' }
& $py -B -m backend.app.alerts --db "$lab\alerts.db" transition $alertId --to resolved --actor synthetic-student --note 'Synthetic training completed; no genuine incident' --expected-version $ack.version
if ($LASTEXITCODE -ne 0) { throw 'Resolution failed' }
& $py -B -m backend.app.alerts --db "$lab\alerts.db" get $alertId
```

Expected versions: 1 -> 2 -> 3, with three lifecycle history entries. A stale
expected_version is rejected. Rerunning detection does not reopen the resolved
alert or remove its history. Use false_positive with a note for a reviewed false
positive; that action changes alert triage only, not source records or rule policy.

Investigation questions:

1. Which exact source table, row ID and fingerprint support each behavior?
2. Is the source command requesting an action, or proving it succeeded?
3. Which named factors produced the score and why is it capped at 100?
4. Are account/endpoint matches explicit? What role do synthetic account aliases play?
5. Does the complete evidence span fit the configured time window?
6. Which maintenance authorization or extra telemetry would change your assessment?
7. How do initial evidence, latest run observations and lifecycle history differ?

### Tune risk and suppress approved automation

These are new configuration files in the isolated directory. No live configuration
or existing source JSON is edited. JSON output preserves Unicode on Windows pipes.

```powershell
$low = Get-Content -LiteralPath "$lab\tuning.json" -Raw | ConvertFrom-Json
$low | Add-Member -NotePropertyName rules -NotePropertyValue @{'LIN-AUTH-001'=@{score=20}} -Force
$low | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath "$lab\tuning-low.json" -Encoding UTF8
$preview = & $py -B -m backend.app.detect run --events-db "$lab\events.db" --config "$lab\tuning-low.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Risk preview failed' }
$preview.findings | Where-Object severity -eq Low | Select-Object rule_id,score,severity

$suppressedConfig = Get-Content -LiteralPath "$lab\tuning.json" -Raw | ConvertFrom-Json
$suppressedConfig | Add-Member -NotePropertyName suppressions -NotePropertyValue @(
    @{rule_ids=@('WIN-PS-001','WIN-PROC-001');hostname='SYNTHETIC-WIN';account='LAB\synthetic-alice';command_contains='-EncodedCommand';reason='Approved synthetic training automation'}
) -Force
$suppressedConfig | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath "$lab\tuning-suppressed.json" -Encoding UTF8
$preview = & $py -B -m backend.app.detect run --events-db "$lab\events.db" --config "$lab\tuning-suppressed.json" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Suppression preview failed' }
$preview.suppressed | Format-Table rule_id,reason
$preview.statistics
```

Expected: first preview has five Low failure observations. Second explicitly
suppresses two approved base findings; some dependent activity correlations also
disappear, while Linux detections remain. Omitting --alerts-db makes both previews
read-only and produces no persistent execution history. A rule can instead be
disabled through rules.RULE_ID.enabled=false. Threshold and window tuning are
documented in [the catalogue](rule-catalogue.md); invalid settings fail explicitly.

### Read-only SQL verification

```powershell
@'
import sqlite3, sys
from contextlib import closing
from pathlib import Path
p = Path(sys.argv[1])
for name in ('events.db', 'alerts.db'):
    with closing(sqlite3.connect((p/name).as_uri()+'?mode=ro', uri=True)) as c:
        print(name, 'integrity:', c.execute('PRAGMA integrity_check').fetchall())
        if name == 'events.db':
            print('SYNTHETIC source counts:', c.execute('SELECT COUNT(*) FROM events').fetchone()[0],
                  c.execute('SELECT COUNT(*) FROM linux_events').fetchone()[0])
        else:
            print('alerts:', c.execute('SELECT COUNT(*) FROM alerts').fetchone()[0])
            print('duplicates:', c.execute('SELECT fingerprint,COUNT(*) FROM alerts GROUP BY fingerprint HAVING COUNT(*)>1').fetchall())
            print('foreign-key errors:', c.execute('PRAGMA foreign_key_check').fetchall())
'@ | & $py -B - $lab
```

Expected integrity ok, source counts 5/9, alert count 20, duplicate groups [] and
foreign-key errors []. Keep outputs private and clearly labeled SYNTHETIC.

## WIN-VM - Windows PowerShell: Phase 6 only

First complete [the consolidated Phase 6 gates](phase6-validation.md), including
Phase 1 deployment and host single-instance verification. Do not run this block
as part of the Phase 2/3 source sprint. It does not enable the scheduled task.
It generates harmless real process telemetry, then exports incrementally using
the task's existing paths. The bypass flag is scoped to this child process;
there is no Set-ExecutionPolicy or machine policy change.

```powershell
$ErrorActionPreference = 'Stop'
[DateTime]::UtcNow.ToString('o')
$task = Get-ScheduledTask -TaskName 'AEGIS-Sysmon-Exporter'
if ($task.State -ne 'Disabled' -or @($task.Actions).Count -ne 1) { throw 'Review task; keep it disabled' }
$arguments = $task.Actions[0].Arguments
$exporter = [regex]::Match($arguments, '(?i)-File\s+"([^"]+)"').Groups[1].Value
$checkpoint = [regex]::Match($arguments, '(?i)-CheckpointPath\s+"([^"]+)"').Groups[1].Value
$output = [regex]::Match($arguments, '(?i)-OutputDirectory\s+"([^"]+)"').Groups[1].Value
if (!$exporter -or !$checkpoint -or !$output) { throw 'Cannot identify existing paths' }
if (!(Test-Path -LiteralPath $checkpoint -PathType Leaf) -or !(Test-Path -LiteralPath $output -PathType Container)) { throw 'Checkpoint/share unavailable; do not initialize another' }
Get-Content -LiteralPath $checkpoint -Raw
$marker = 'AEGIS_PHASE6_PS_' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$marker'"))
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded
if ($LASTEXITCODE -ne 0) { throw 'Benign child process failed' }
powershell.exe -NoProfile -Command Get-Date
Write-Host "Record positive marker: $marker; Get-Date is the negative control"
Start-Sleep -Seconds 3
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $exporter -OutputDirectory $output -CheckpointPath $checkpoint -BatchSize 1000
if ($LASTEXITCODE -ne 0) { throw 'Incremental exporter failed; preserve checkpoint' }
Get-Content -LiteralPath $checkpoint -Raw
```

Expected after Phase 6 ingestion: the encoded/bypass child can produce WIN-PS-001
Medium; ordinary Get-Date produces no finding. Parent is not Office, so do not
expect WIN-PROC-001. The marker is encoded in the command line: preserve the
printed marker and encoded token for correlation; plain-text SQL marker search
alone can miss the encoded child. Do not execute log-clearing, shadow deletion,
audit disabling or privilege-changing commands for validation.

## KALI-VM - Linux Terminal: Phase 6 only

The corrected Phase 1 pair must already be deployed. Use the exact root-owned
cursor. No chown, cursor reset, service enablement or SSH configuration change.

```bash
set -euo pipefail
date -u --iso-8601=seconds
findmnt -rn -T /media/sf_AEGIS-Linux -o TARGET,SOURCE,FSTYPE,OPTIONS
sudo stat -c '%U:%G %a %n' /home/kali/AEGIS-Lab/journal-checkpoint.json
sudo python3 -B /media/sf_AEGIS-Linux/export-journal.py \
  --output-dir /media/sf_AEGIS-Linux \
  --checkpoint /home/kali/AEGIS-Lab/journal-checkpoint.json \
  --require-checkpoint --diagnose
sudo /usr/bin/id
sudo /usr/bin/printf 'AEGIS_PHASE6_SUDO_%s\n' "$(date -u +%Y%m%dT%H%M%SZ)"
sudo journalctl _COMM=sudo -o json --all --no-pager -n 5
sudo /usr/sbin/sshd -T | grep -E '^(passwordauthentication|authenticationmethods|maxauthtries) '
grep -En 'pam_(faillock|tally)' /etc/pam.d/common-auth || true
```

Expected: genuine sudo COMMAND/PAM session records, unchanged diagnostic cursor,
and read-only SSH policy output. Ordinary sudo id/printf and PAM session-open
should not create suspicious-sudo alerts. sudo may use cached credentials and
still log a genuine command/session. No sudo cache reset is necessary.

For a controlled failure-to-success test, first review the lab account's complete
lockout policy (the grep is a clue, not proof of no lockout). If unknown or unsafe,
use existing genuine failure evidence or the synthetic lab; do not force failures.
Do not change SSH policy to make the exercise work.

### LAPTOP - VS Code PowerShell: authorized manual SSH exercise, Phase 6 only

Only when the test account can safely tolerate two failed attempts, execute these
one at a time. Enter an incorrect password manually for the first two, then the
correct password for the third. There is no loop or password in the command.
If a failure reveals a lockout or unexpected behavior, stop. The first two return
nonzero by design. Preserve the previously verified SSH host key.

```powershell
[DateTime]::UtcNow.ToString('o')
ssh -o StrictHostKeyChecking=yes -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no kali@192.0.2.10
ssh -o StrictHostKeyChecking=yes -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no kali@192.0.2.10
ssh -o StrictHostKeyChecking=yes -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no kali@192.0.2.10 'printf "AEGIS_PHASE6_SSH_SUCCESS\n"'
```

Use review-only thresholds of 2 for LIN-AUTH-002 and CORR-AUTH-001; default
thresholds 5/3 will not match two failures. Correlate genuine sshd Failed/Accepted
records by account, source IP, port and UTC time. The success marker is terminal
output, not part of sshd's Accepted authentication message. Shared accounts/NAT
and ordinary password correction remain possible explanations.

### KALI-VM - Linux Terminal: incremental publication after activity

```bash
sudo python3 -B /media/sf_AEGIS-Linux/export-journal.py \
  --output-dir /media/sf_AEGIS-Linux \
  --checkpoint /home/kali/AEGIS-Lab/journal-checkpoint.json \
  --require-checkpoint --batch-size 1000
```

Repeat bounded incremental runs only as needed to reach the recorded times.
Record scanned/exported counts, new batch names and cursor advancement. Zero
matches in a backlog page is not permission to reset state. Complete the read-only
source snapshot, separate-alert-store validation and acceptance checklist in
[Phase 6 validation](phase6-validation.md).

## Portfolio evidence requirements

Capture Git branch/history and the complete test summary; SYNTHETIC dataset
declaration and 5/9 counts; first 20-insert run and zero-insert/20-duplicate replay;
all five risk levels including the Low tuning preview; one alert's source locators,
risk factors and original evidence; lifecycle versions/history; explicit suppression
reasons; integrity/foreign-key/duplicate SQL results. Explain why benign controls
remain negative and why findings do not prove successful attacks.

Phase 6 evidence must be separately labeled GENUINE: deployed hashes, unchanged
deployment checkpoint, new batch/source timestamps, marked Sysmon process, sudo
command/PAM record, SSH Failed/Accepted chain and its correlated alert. Retain
negative controls too. Keep originals outside Git; redact private paths, endpoint
identifiers, accounts, full cursors and sensitive command contents before publication.
