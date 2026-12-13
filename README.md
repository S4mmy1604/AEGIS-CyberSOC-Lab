# CyberSOC: AEGIS Lab

Local SOC engineering using Python 3.12 standard library and Windows PowerShell
5.1: file-based Windows/Linux ingestion, detection, persistent alerts,
investigations and a seven-page localhost dashboard. Genuine Sysmon and Kali
SSH/sudo/PAM records retain separate normalization, tables and batch checkpoints.

Start with [the Phase 1 engineering report](docs/phase1-completion.md),
[consolidated deployment, rollback and acceptance](docs/phase1-acceptance.md),
[Phase 2 detection report](docs/phase2-completion.md),
[Phase 3 alerting report](docs/phase3-completion.md), and
[architecture](docs/architecture.md). **472 automated tests pass**, including all
419 Phase 1–4 regressions. Phase 1 deployment and genuine operational acceptance are deferred
to Phase 6; the runtime DB, collector, exporters and cursors remain untouched.

Phase 2/3 add offline Windows/Linux detection, configurable rules/suppressions,
source-time correlation and separate persistent alerts with evidence, risk,
lifecycle and execution history. They do not run automatically inside the collector.

## Phase 5: local SOC dashboard

The dashboard reuses the existing APIs for overview, alert triage, incident cases,
threat hunting, IOC matching, rules/ATT&CK and system health. It binds only to
localhost, keeps source events read-only and uses explicit version/audit checks
for alert/case changes. No packages or frontend build tools are required.

LAPTOP — VS Code PowerShell (creates a NEW isolated synthetic exercise):

```powershell
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath "$env:USERPROFILE\OneDrive\Desktop\CyberSOC-AEGIS-Lab"
$py = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
$dashboardLab = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises\phase5-' + [guid]::NewGuid().ToString('N'))
Write-Host "Save this exercise path: $dashboardLab"
& $py -B -m backend.app.dashboard --exercise-dir $dashboardLab --init-exercise --port 8765
if ($LASTEXITCODE -ne 0) { throw 'Dashboard startup failed; inspect the error above' }
```

Open **http://127.0.0.1:8765/**. Expect 14 synthetic source events, 20 alerts,
11 rules, one seeded case, two IOCs and seven IOC observations. Ctrl+C stops the
foreground dashboard. Restart the same exercise with `--exercise-dir $dashboardLab`
and omit `--init-exercise`; existing stores/reports remain intact.

See [all seven dashboard exercises and screenshot requirements](docs/phase5-practical-exercises.md),
[dashboard architecture/security boundaries](docs/phase5-architecture.md) and
[actual test/browser results](docs/phase5-completion.md). Local session/CSRF
protection is not enterprise authentication or RBAC. Genuine validation remains
pending Phase 6; no live collector/exporter changes are part of this launch.

## Phase 2/3: isolated detection and alerts

Start with [copy-ready practical exercises](docs/practical-exercises.md),
[the rule catalogue](docs/rule-catalogue.md), [deferred Phase 6 validation](docs/phase6-validation.md),
and the [Phase 4 completion report](docs/phase4-completion.md).
The following creates synthetic data in a NEW directory outside OneDrive:

```powershell
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
$lab = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises\phase23-' + [guid]::NewGuid().ToString('N'))
& $py -B -m backend.app.exercise --directory $lab
if ($LASTEXITCODE -ne 0) { throw 'Exercise creation failed' }
& $py -B -m backend.app.detect run --events-db "$lab\events.db" --alerts-db "$lab\alerts.db" --config "$lab\tuning.json"
if ($LASTEXITCODE -ne 0) { throw 'Detection failed' }
& $py -B -m backend.app.alerts --db "$lab\alerts.db" list --severity Critical
# Same frozen source/config: zero inserts and 20 duplicates on repeat.
& $py -B -m backend.app.detect run --events-db "$lab\events.db" --alerts-db "$lab\alerts.db" --config "$lab\tuning.json"
```

Expected synthetic results: 5 Windows/9 Linux source events, 11 rule IDs covered,
20 alert inserts initially and 0 inserts/20 duplicates on replay. No suspicious
fixture command is executed. Omit --alerts-db for read-only JSON findings without
persistent history. Use --no-correlation for base/sequence rules only. No default
source or alert DB is assumed, and writable output cannot be the source/runtime
store. Malformed original evidence or fingerprint conflicts fail explicitly.

The CLI supports `detect rules`, `alerts list/get`, `alerts runs/run` and audited
`alerts transition` with actor, note and expected_version. Named risk factors
cover Informational/Low/Medium/High/Critical; a finding is not a confirmed attack.
ATT&CK mappings are versioned to Enterprise v19.0 (including T1685.005/T1685.004).
All config is validated standard-library JSON. There are no extra packages.

## Phase 4: incident cases and read-only hunting

Phase 4 adds unique versioned cases, multi-alert evidence links, source bookmarks,
analyst notes/hypotheses/findings, ownership/priority/classification, UTC timelines,
related-alert discovery, local IOC provenance/expiry/matching and private Markdown/
JSON reports. Use a separate explicit case DB; event and alert stores stay read-only.

See [copy-ready Phase 4 PowerShell exercises](docs/phase4-practical-exercises.md),
[case/hunting architecture and Phase 5 handover](docs/phase4-architecture.md), and
[actual implementation/test results](docs/phase4-completion.md).
In the same isolated $lab created above:

```powershell
& $py -B -m backend.app.investigate --db "$lab\cases.db" init
if ($LASTEXITCODE -ne 0) { throw 'Case initialization failed' }
$case = & $py -B -m backend.app.investigate --db "$lab\cases.db" create --title 'SYNTHETIC investigation' --owner synthetic-student --actor synthetic-student --evidence-label synthetic | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Case creation failed' }
$case = & $py -B -m backend.app.investigate --db "$lab\cases.db" link-alert $case.id --alerts-db "$lab\alerts.db" --alert-id 18 --actor synthetic-student --note 'Reviewed synthetic evidence' --expected-version $case.version | ConvertFrom-Json
& $py -B -m backend.app.investigate hunt --events-db "$lab\events.db" --ip 198.51.100.8 --event-type auth_failure
& $py -B -m backend.app.investigate --db "$lab\cases.db" timeline $case.id
```

All edits require audit attribution and expected_version. Cases retain verified
snapshots after source archival; resolution does not modify linked alerts. IOC
observations do not prove network contact or compromise. Reports require new
private output directories and preserve synthetic labels. These CLI interfaces
also support Phase 5. No automated escalation/response or live deployment occurs.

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

The Phase 1 database and collector CLIs default to the runtime database above; explicit --db overrides are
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

472 tests use isolated stores/checkpoints and clearly synthetic fixtures, including
all 419 prior-phase regressions (and their original 170 Phase 1 tests). Status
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
screenshots remain outside Git. Phase 2/3 alerting means local persistent findings;
there is no notification delivery, scheduled detection or automated response.
Phase 5 source engineering is complete with an explicit localhost dashboard;
genuine operational acceptance is pending Phase 6. Nothing is deployed or pushed.
