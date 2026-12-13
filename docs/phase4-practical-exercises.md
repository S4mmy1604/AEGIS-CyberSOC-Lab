# Phase 4 practical investigation - LAPTOP PowerShell

Run from the project root using the existing .venv. These exercises create a
**new synthetic lab outside OneDrive**. Your previously reviewed/resolved Alert 18
and its existing database remain unchanged. Alert 18 below belongs to this fresh
copy. No WIN-VM/KALI-VM commands, live deployment or security simulation are needed.

## 1. Prepare isolated evidence and create a case

The small wrapper checks every native exit code and parses structured JSON.
Keep this terminal open so $lab, $case and $py remain available.

```powershell
$ErrorActionPreference = 'Stop'
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
$lab = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises\phase4-' + [guid]::NewGuid().ToString('N'))
function Invoke-AegisJson {
    $value = & $py -B @args
    if ($LASTEXITCODE -ne 0) { throw 'AEGIS command failed; review its error' }
    $value | ConvertFrom-Json
}
$dataset = Invoke-AegisJson -m backend.app.exercise --directory $lab
$detected = Invoke-AegisJson -m backend.app.detect run --events-db "$lab\events.db" --alerts-db "$lab\alerts.db" --config "$lab\tuning.json"
$sourceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath "$lab\events.db").Hash
$alertHash = (Get-FileHash -Algorithm SHA256 -LiteralPath "$lab\alerts.db").Hash
$initialized = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" init
$case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" create --title 'SYNTHETIC cross-platform training' --severity Critical --priority P1 --owner synthetic-student --actor synthetic-student --evidence-label synthetic
$case | Select-Object id,title,status,severity,priority,owner,version
Write-Host "Private training directory: $lab"
```

Expected: 5 Windows/9 Linux synthetic source records, 20 alerts, unique
`AEGIS-CASE-<32 hex digits>`, open status, Critical severity/P1 priority, version 1.
Case severity is an analyst decision, separate from detection risk. Actor strings
are local audit attribution, not authenticated identity or dashboard permissions.

## 2. Link alerts and hunt read-only source evidence

```powershell
$case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" link-alert $case.id --alerts-db "$lab\alerts.db" --alert-id 18 --actor synthetic-student --note 'Reviewed synthetic cross-platform Alert 18' --expected-version $case.version
$case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" link-alert $case.id --alerts-db "$lab\alerts.db" --alert-id 1 --actor synthetic-student --note 'Linked related synthetic Office-shell context' --expected-version $case.version
$case.alerts | ForEach-Object { $_.alert | Select-Object id,rule_id,score,severity,fingerprint }
$related = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" related $case.id --alerts-db "$lab\alerts.db" --min-reasons 2 --limit 5
$related.alerts | ConvertTo-Json -Depth 10

$hunt = Invoke-AegisJson -m backend.app.investigate hunt --events-db "$lab\events.db" --ip 198.51.100.8 --event-type auth_failure --limit 1
$event = $hunt.events[0]
$event | Select-Object source,record_id,time,hostname,account,fingerprint
$case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" bookmark $case.id --events-db "$lab\events.db" --source $event.source --fingerprint $event.fingerprint --actor synthetic-student --note 'Preserve failure context for review' --expected-version $case.version

$processes = Invoke-AegisJson -m backend.app.investigate hunt --events-db "$lab\events.db" --process powershell --endpoint SYNTHETIC-WIN
$sudo = Invoke-AegisJson -m backend.app.investigate hunt --events-db "$lab\events.db" --process sudo
$commands = Invoke-AegisJson -m backend.app.investigate hunt --events-db "$lab\events.db" --command-line 'delete shadows' --since 2026-12-13T00:00:00Z --until 2026-12-13T00:01:00Z
$hunt.total; $processes.total; $sudo.total; $commands.total
```

Expected: two linked alerts and one bookmark, version 4. Alert 18 is Critical
90/100 with Windows/Linux evidence. Hunts report 5 failures (one returned by
pagination), 2 PowerShell records, 2 sudo process records and 1 literal command
match. Related-alert reasons are leads, not proof of common actor or causality.
No suspicious command text in the fixture is executed.

Additional exact filters: --source, --account, --hash, --fingerprint and
--event-type. Types: process_creation, auth_failure, auth_success, sudo_command,
journal_record. --hash matches explicitly attributed MD5/SHA1/SHA256 text, not an
event fingerprint; use --fingerprint for the source identity. --filters FILE
accepts a JSON object of documented search options; CLI flags override it.
Time ranges are [since, until), require offsets/Z and exclude unknown times.
Windows account matching is casefolded with its domain retained; Linux retains case.

## 3. Import and search local IOCs

```powershell
@(
    @{type='ip';value='198.51.100.8';confidence=80;provenance='SYNTHETIC training feed'},
    @{type='domain';value='example.invalid';confidence=60;provenance='SYNTHETIC training feed'},
    @{type='hash';value=('a'*64);confidence=70;provenance='SYNTHETIC training feed'}
) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$lab\iocs.json" -Encoding UTF8
$import = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" ioc-import "$lab\iocs.json" --actor synthetic-student
$repeat = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" ioc-import "$lab\iocs.json" --actor synthetic-student
$ioc = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" ioc-list --kind ip --value 198.51.100.8
$matches = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" ioc-match --events-db "$lab\events.db" --as-of 2026-12-13T00:05:00Z
$import; $repeat; $ioc.indicators
$matches.total
```

Expected: 3 inserts, then 0 inserts/3 duplicates; 7 observations (6 IP and 1
domain). The deliberately absent hash is a negative control. No DNS lookup,
API request or external transmission occurs. Matches are text/address sightings,
not proof of network contact or malicious execution. Record relevant IOC ID,
provenance/confidence in an analyst note and bookmark the original source event.

Optional expires_at must be aware ISO UTC/offset; equality with analysis as-of
means expired. ioc-list inventories expired records unless --active-at is supplied;
ioc-match defaults to current analysis time and supports --as-of for reproducibility.
Same type/value/provenance with changed metadata is an explicit conflict: import
a separately named revised provenance, rather than silently overwrite history.

## 4. Record assessments, classify and resolve

```powershell
$assessments = @(
    @{kind='summary';body='Two synthetic alerts and one failure bookmark were reviewed. No genuine incident is asserted.'},
    @{kind='hypothesis';body='Shared endpoint/account context may indicate a related sequence; fixture identities are controlled, not actor attribution.'},
    @{kind='finding';body='These records intentionally model suspicious behaviors in approved synthetic training. Source evidence is unchanged.'},
    @{kind='recommendation';body='For genuine evidence, verify maintenance authorization and obtain supporting telemetry before escalation. No response action was executed.'}
)
foreach ($entry in $assessments) {
    $case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" entry $case.id --kind $entry.kind --body $entry.body --actor synthetic-student --note 'Recorded analyst assessment separately from evidence' --expected-version $case.version
}
$case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" update $case.id --classification benign_positive --status resolved --resolution 'Approved synthetic exercise; no real compromise tested' --actor synthetic-student --note 'Training findings reviewed' --expected-version $case.version
$case = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" update $case.id --status closed --actor synthetic-student --note 'Ready for report review' --expected-version $case.version
$case | Select-Object id,status,classification,version
$timeline = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" timeline $case.id
$timeline.timeline | Select-Object kind,time,time_basis,source,rule_id,action,version | Format-Table -AutoSize
```

Expected: four analyst entries; resolved version 9, then closed version 10; 18
timeline rows. Source events deduplicate by original fingerprint while retaining
all alert/bookmark references. Alert observations, alert lifecycle actions and
case actions have explicit time bases. Missing source times stay null/last.
Case closure does not resolve or modify the linked source alerts.

Classifications: true_positive (supported actionable security finding),
false_positive (detection premise does not hold), benign_positive (behavior was
correctly observed but authorized), inconclusive (insufficient evidence), and
unclassified for an open investigation. These are analyst judgments, not automated
verdicts. Resolution requires a finding, classification and resolution text.
Closed cases must explicitly reopen to in_progress before edits. Every mutation
requires the current --expected-version; stale concurrent updates fail.

## 5. Generate and verify the investigation report

```powershell
$report = Invoke-AegisJson -m backend.app.investigate --db "$lab\cases.db" report $case.id --output-dir "$lab\report-v$($case.version)"
$report
Get-Content -LiteralPath "$($report.directory)\report.md" -Encoding UTF8
$checksums = Get-Content -LiteralPath "$($report.directory)\checksums.json" -Raw | ConvertFrom-Json
foreach ($item in $checksums.PSObject.Properties) {
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $report.directory $item.Name)).Hash.ToLowerInvariant()
    if ($actual -ne $item.Value) { throw 'Report checksum mismatch' }
}
if ($sourceHash -ne (Get-FileHash -Algorithm SHA256 -LiteralPath "$lab\events.db").Hash) { throw 'Source evidence changed' }
if ($alertHash -ne (Get-FileHash -Algorithm SHA256 -LiteralPath "$lab\alerts.db").Hash) { throw 'Source alerts changed' }
Write-Host 'Report checksums and unchanged source/alert SHA256: PASS'
```

Expected: new report.md, report.json and checksums.json, case version 10, clearly
marked SYNTHETIC EXERCISE. Observed facts/evidence are separated from analyst
summary, hypotheses, conclusions and recommended actions. ATT&CK IDs are inherited
from verified linked alerts, not invented from notes or IOC matches. Export refuses
an existing directory. Keep it; choose a new directory for another revision.

## SOC interview questions and private evidence screenshots

1. How do case severity/priority/classification differ from an alert's risk score?
2. Why can a correctly matched behavior be a benign positive rather than an incident?
3. What proves the original source and alert stores were unchanged?
4. How do expected-version checks prevent lost analyst updates?
5. Why do audit checksums detect inconsistency without authenticating an attacker-controlled source?
6. How are source time, detection time and analyst action time distinguished?
7. Why does a command-line IP/domain sighting not prove a connection?
8. How do IOC confidence, provenance and expiry affect retrospective matching?
9. Why are shared accounts/IPs leads rather than confirmed actor attribution?
10. What extra evidence would justify true-positive classification or escalation?

Capture the test summary and Git history; unique case/owner/priority; Alert 18
fingerprint and cross-platform source references; read-only hunt results; IOC
provenance/expiry and replay counts; chronological timeline; analyst findings;
case versions/history; SYNTHETIC report with checked hashes; unchanged source and
alert SHA256. Keep originals outside Git and redact private paths/accounts before
portfolio publication. No genuine VM acceptance or Phase 5 dashboard is claimed.
