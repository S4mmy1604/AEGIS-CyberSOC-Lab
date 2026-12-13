# Phase 5: local SOC dashboard exercises

These are SYNTHETIC exercises. They create fresh private stores outside OneDrive
using the existing fixture generator and detection engine. No fixture process or
suspicious command is executed. Do not substitute the live runtime database.
The dashboard does not start or restart collectors, exporters or VM services.

## LAPTOP — VS Code PowerShell: initialise and launch

Paste this entire block into a terminal. Leave it running, then open the URL in
your browser. A new exercise directory is printed; save that path for restart.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath "$env:USERPROFILE\OneDrive\Desktop\CyberSOC-AEGIS-Lab"
$py = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
$dashboardLab = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises\phase5-' + [guid]::NewGuid().ToString('N'))
Write-Host "Save this exercise path: $dashboardLab"
& $py -B -m backend.app.dashboard --exercise-dir $dashboardLab --init-exercise --port 8765
if ($LASTEXITCODE -ne 0) { throw 'Dashboard startup failed; inspect the error above' }
```

Browser URL: **http://127.0.0.1:8765/**. The server runs in the foreground.
Ctrl+C stops this dashboard and preserves its databases and reports. A port-in-use
error means inspect the existing listener; do not start competing instances on
another port just to bypass an unexplained conflict.

To resume the SAME exercise later in the same terminal, omit `--init-exercise`:

```powershell
& $py -B -m backend.app.dashboard --exercise-dir $dashboardLab --port 8765
```

In a new terminal, set `$dashboardLab` to the saved path and `$py` to the existing
virtual-environment executable first. Initialization intentionally refuses an
existing directory. Restart does not rerun detection or reset case/alert history.

## 1. SOC Overview

Confirm the SYNTHETIC banner and actual starting counts:

| Metric | New exercise |
|---|---:|
| Source events | 14: 5 Windows, 9 Linux |
| Alerts | 20 |
| Cases | 1 |
| Rules | 11 |
| IOCs | 2 |
| IOC observations | 7 |

Severity starts at 5 Critical, 7 High, 3 Medium and 5 Informational alerts.
Review severity/source/status charts, source-time activity, freshness and recent
runs. Source age is not a collector heartbeat. Counts change with your actions;
refresh reads the configured stores without generating or importing evidence.

## 2. Alert Management

1. Filter Severity **Critical**, minimum risk **90**; select **Search alerts**.
2. Open Alert **18**. Review its 90/100 risk factors, supported technique mappings,
   original Windows/Linux JSON, source fingerprints and lifecycle history.
3. Choose **acknowledged**. Enter analyst `synthetic-student` and audit note
   `SYNTHETIC exercise: reviewed source evidence`. Save the triage decision.
4. Confirm version 1 becomes 2, and both history entries remain.

Use another alert to practice false_positive, or resolve an acknowledged alert
with an explicit review note. Reopening is explicit; replay does not reopen a
closed alert. Alert triage uses status; full true-positive/benign-positive/
inconclusive classification belongs to the case. A stale edit returns 409:
refresh, review the intervening history and make a deliberate new decision.

## 3. Incident Investigation

The seeded SYNTHETIC case already links Alert 18 and starts at version 2.

1. Open the seed case, or create a new case with a SYNTHETIC title and evidence
   origin `synthetic`; supply owner, severity and priority.
2. In **Linked alerts**, link Alert 19 with attribution and an audit note.
3. Add a `hypothesis`, `finding`, `recommendation` and optionally `summary` through
   **Record analyst assessment**. Every successful edit increments the version.
4. In **Threat Hunting**, open an event's **Original JSON and fingerprint**,
   provide this case ID, its CURRENT version, analyst and note, then bookmark.
5. Refresh the case. Review verified bookmarks, linked alerts, chronology and
   audit chain. **Discover related alerts** returns shared-entity leads.
6. Set classification `benign_positive`, resolution `Controlled SYNTHETIC exercise;
   no live compromise asserted` and status `resolved`. A finding, classification
   and resolution text are required. Save, then set status `closed` and save with
   another explicit audit note.
7. Select **Generate verified report**, then download Markdown and JSON. Reports
   preserve evidence, UTC chronology, mappings, findings and synthetic labels.

Closed cases must be reopened before further entries/evidence. Case changes do
not automatically change linked alert status. Reports go under the exercise's
`reports` directory; downloads check their generated SHA256. After server restart,
old download links expire; regenerate a report to obtain new links. Existing
private reports are retained. Review and redact before sharing.

## 4. Threat Hunting

Filter source `linux_journal`, IP `198.51.100.8` and event type `auth_failure`.
Expect five synthetic failures. Remove event type to include the corresponding
successful authentication. Try source `windows_sysmon` and command text
`powershell` for process evidence. Filters are literal and paginated; an unmatched
value should show an empty result without modifying the evidence.

Times require ISO 8601 with timezone, for example `2026-12-13T00:00:00Z`;
the range includes `since` and excludes `until`. Fixture timestamps are frozen:
inspect original event times before choosing a range. A file-hash search concerns
recorded MD5/SHA1/SHA256 fields/text, not the event's identity fingerprint.

## 5. IOC Intelligence

The exercise already contains IP `198.51.100.8` and domain `example.invalid`.
Select **Execute local IOC matching**: expect seven observations, six for the IP
and one for the domain. Review provenance, confidence, original evidence and
bookmarks. No DNS lookup or external reputation query occurs.

To practice local import, create this clearly synthetic JSON file in a second
LAPTOP PowerShell terminal (set `$dashboardLab` to the saved exercise path):

```powershell
$iocExercise = Join-Path $dashboardLab 'synthetic-ioc-import.json'
if (Test-Path -LiteralPath $iocExercise) { throw 'Choose a new fixture filename; existing files are preserved' }
@'
[{"type":"ip","value":"203.0.113.77","confidence":35,"provenance":"SYNTHETIC Phase 5 negative control","expires_at":"2030-01-01T00:00:00Z"}]
'@ | Set-Content -LiteralPath $iocExercise -Encoding UTF8
```

Choose that file in **Import a local indicator file** and supply your analyst
label. Expect one insert, then zero inserts/one duplicate on identical import.
Search its exact value: the negative-control IOC should have no observation.
Expiry controls matching at analysis time; a sighting is not proof of contact.

## 6. Detection Rules and MITRE ATT&CK

Review all 11 rules, enabled state, effective thresholds/windows and base risk.
Open rule JSON for complete tuning; controls are intentionally read-only here.
The coverage chart shows actual implemented base/sequence associations, not
verified adversary coverage. Correlation can inherit supported evidence mappings.
Open **Inspect full execution** to review configuration, observations and counts.
The two seeded runs show initial inserts, then recognized duplicates.

## 7. System Health

Expect three stores with integrity `ok`, zero duplicate alert fingerprint groups,
20 recognized replay observations and 14 source events. Review execution history,
source quality, build and operational boundaries. The console has no enterprise
login/RBAC. Actor labels are attribution, not authenticated identity. Keep the
host trusted and leave the listener on localhost.

## Portfolio evidence and interview prompts

Capture screenshots with the SYNTHETIC banner visible. Keep originals private;
review/redact before publishing and never include live usernames, passwords,
unredacted source evidence or private report paths in public material.

- Overview with actual 14/20/11 counts and source/severity charts.
- Alert 18 with risk factors, ATT&CK mappings, cross-platform evidence and triage history.
- Case with two alerts, a bookmark, findings, timeline, benign-positive resolution
  and versioned audit history; downloaded report with synthetic label.
- Filtered hunt with the five synthetic authentication failures.
- IOC catalogue and seven observations; repeat import duplicate result.
- Rule catalogue, implemented coverage and execution details.
- System Health with integrity, zero duplicate groups and 20 replay observations.
- Automated test summary and local Git history, excluding private terminal paths.

Explain in an interview: Why is a high score not proof of compromise? How do
source-time and analyst-action time differ? How does optimistic concurrency prevent
lost updates? Why retain original evidence after a false-positive decision? What
does an IOC observation prove? What does CSRF protection provide without login?
Which genuine validation remains pending in Phase 6?

WIN-VM and KALI-VM commands are intentionally absent: this exercise performs no
genuine ingestion, deployment, checkpoint change or Phase 6 operational test.
