> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Consolidated Phase 6 validation plan - prepared, not executed

The user's 13 December checkpoint explicitly defers Phase 1 deployment and all
genuine Phase 2/3 operational acceptance to Phase 6. This plan does not start a
collector/exporter, install packages, change a service or register a task.
Phase 4/5 implementation and any actual Phase 6 execution require their own scope.

## Prerequisites and execution order

1. Review the tested Git revision and source/VM hashes. The previously staged
   Phase 1 artifact is commit `39b6f497d4164ff1289a9a8c1878e059b3fff9dd`; keep it
   immutable. The new Phase 2/3 tools are on a separate feature branch. Do not
   blindly rerun an old develop-only preparation block or replace files individually.
2. Complete the controlled [Phase 1 deployment procedure](phase1-acceptance.md):
   verified SQLite/script backups, Kali pair hashes, real exact-anchor diagnosis,
   all-accessible scope, preserved root-owned cursor and one collector instance.
   Obtain current process IDs/configuration; do not rely on historical PIDs.
3. Keep the Windows scheduled exporter disabled for manual acceptance. Verify
   its actual exporter/output/checkpoint arguments inside WIN-VM. Do not invent
   a fresh checkpoint if existing state is inaccessible or an anchor is missing.
4. Verify genuine ingestion/backlog completion, then capture fresh source counts,
   max IDs, categories, integrity and UTC time on LAPTOP. The last known 1367/110
   counts are historical, not current acceptance results.
5. Compare UTC clocks on all three machines without changing system settings.
   If skew exceeds the chosen window, document and stop correlation acceptance;
   do not hide it by arbitrarily widening thresholds or rewriting source times.
6. Run the benign WIN-VM and KALI-VM exercises in [the practical guide](practical-exercises.md).
   Capture actual markers, command flags, account, SSH source address/port and times.
   Review lockout policy before any intentionally failed login. No automated guessing.
7. Export incrementally with original cursors. Correlate unique published batch
   paths/hashes, collector inserted/skipped/error totals and the stored source rows.
   Backlog pages may require repeated bounded exports; never rewind/re-import.
8. Create a consistent read-only source backup into a **new isolated review path**,
   run detection with a **separate alert DB**, and correlate only the controlled
   observations. Historical findings in a full scan are not new live validation.

## LAPTOP - VS Code PowerShell: baseline and review snapshot

Run only after Phase 6 execution is approved. The source connection is mode=ro;
SQLite's backup API includes committed WAL data. No File Copy, WAL deletion,
database migration, runtime path change or event re-import occurs. The destination
must be unused. Counts printed from the copy describe its consistent snapshot;
the active collector may legitimately advance afterwards.

```powershell
$ErrorActionPreference = 'Stop'
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
$phase6 = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises\phase6-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $phase6 | Out-Null
# Capture this BEFORE controlled VM activity; retain the resulting JSON.
& $py -B -m backend.app.status --db C:\AEGIS-Runtime\aegis.db
[DateTime]::UtcNow.ToString('o')
$ready = Read-Host 'After controlled VM activity, exports and collector ingestion are complete, type SNAPSHOT'
if ($ready -cne 'SNAPSHOT') { throw 'Snapshot deferred; retain this baseline and directory' }

# After the VM activity/export/collector checks above, create the review copy:
@'
import json, sqlite3, sys
from contextlib import closing
from pathlib import Path
source, destination = map(Path, sys.argv[1:3])
if source.resolve() == destination.resolve():
    raise SystemExit('Source and destination must differ')
with destination.open('xb'):
    pass
with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro', uri=True)) as reader:
    with closing(sqlite3.connect(destination)) as target:
        reader.backup(target)
        integrity = target.execute('PRAGMA integrity_check').fetchall()
        if integrity != [('ok',)] or target.execute('PRAGMA foreign_key_check').fetchall():
            raise SystemExit('Review backup failed verification; preserve it and stop')
        print(json.dumps({'integrity':'ok', 'windows_events':target.execute('SELECT COUNT(*) FROM events').fetchone()[0],
                          'linux_events':target.execute('SELECT COUNT(*) FROM linux_events').fetchone()[0],
                          'source_access':'read-only', 'review_database':str(destination)}))
'@ | & $py -B - C:\AEGIS-Runtime\aegis.db "$phase6\events.db"
if ($LASTEXITCODE -ne 0) { throw 'Review snapshot failed' }

# Review-only two-failure policy for the limited manual SSH exercise.
$policy = Get-Content -LiteralPath .\config\detection-default.json -Raw | ConvertFrom-Json
$policy.rules.'LIN-AUTH-002'.threshold = 2
$policy.rules.'CORR-AUTH-001'.threshold = 2
$policy | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath "$phase6\review-policy.json" -Encoding UTF8
& $py -B -m backend.app.detect run --events-db "$phase6\events.db" --alerts-db "$phase6\alerts.db" --config "$phase6\review-policy.json"
if ($LASTEXITCODE -ne 0) { throw 'Review detection failed' }
& $py -B -m backend.app.alerts --db "$phase6\alerts.db" list --rule-id CORR-AUTH-001
& $py -B -m backend.app.alerts --db "$phase6\alerts.db" list --rule-id WIN-PS-001
```

Do not execute the snapshot line until the activity and batch checks have
completed. The displayed baseline and the snapshot are intentionally different
checkpoints. If a partial destination is left by an error, retain it and choose
another unused review path. Do not overwrite it or any live evidence.

The review policy deliberately lowers thresholds for a small controlled exercise;
it is not a production policy recommendation. No SSH policy or cross-source
account aliases are assumed for genuine data. If testing those rules, configure
actual explicitly reviewed identities/networks in a new review policy, not guessed
usernames. Ordinary sudo/SSH negative controls are expected to remain negative.

## Evidence queries on the review copy only

Use Python sqlite3 mode=ro. For the encoded PowerShell child, inspect image,
the encoded token and hidden/bypass flags; the decoded marker may not appear in
plain command-line SQL search. Restrict matches to IDs/times after the fresh baseline.

```sql
SELECT id,computer,timestamp_utc,image,parent_image,username,command_line
FROM events WHERE lower(image) LIKE '%powershell.exe' ORDER BY id DESC LIMIT 20;
SELECT id,hostname,timestamp_utc,category,message FROM linux_events
WHERE message LIKE '%AEGIS_PHASE6_SUDO_%' ORDER BY id DESC;
SELECT id,hostname,timestamp_utc,message FROM linux_events
WHERE message LIKE 'Failed password %' OR message LIKE 'Accepted %'
ORDER BY timestamp_utc DESC LIMIT 30;
PRAGMA integrity_check;
SELECT fingerprint,COUNT(*) FROM events GROUP BY fingerprint HAVING COUNT(*)>1;
SELECT fingerprint,COUNT(*) FROM linux_events GROUP BY fingerprint HAVING COUNT(*)>1;
```

Expected genuine behavior: WIN-PS-001 from encoded plus bypass context; no alert
for plain Get-Date or ordinary sudo id/printf/PAM session-open; informational
failure observations; repeated-failure and failure-to-success findings only when
the explicit identities, timestamps and review threshold match. Successful SSH
alone is not malicious. Suspicious sudo/log-clearing/recovery/setuid positives
remain **synthetic-only** exercises; never perform destructive actions for a screenshot.

Run detection twice on the **same frozen review copy and unchanged config**:
second execution should insert zero alerts and record every finding as a duplicate.
Do not re-import old source batches or copy old batches back into an incoming folder.
Inspect alert evidence against both source record_id and fingerprint. Check the
first_run_id for the original source location and run observations for later copies.

## Phase 6 acceptance checklist

- [ ] Actual deployed Phase 1 hashes and checkpoint compatibility verified on each VM.
- [ ] Exactly one host collector, correct input directories/DB/interval, OS lock held.
- [ ] Database/backup integrity, before/after counts and unchanged source identities recorded.
- [ ] Original VM cursors preserved; expected incremental advancement only after publication.
- [ ] New genuine marked Windows process and sudo/PAM records ingested and located.
- [ ] New successful SSH and controlled failure records correlated by explicit details.
- [ ] Benign controls negative; PAM startup capability false positive rejected.
- [ ] Correct detections and mappings in the separate review alert store.
- [ ] Replay zero inserts, duplicate groups zero, foreign-key integrity ok.
- [ ] Lifecycle history and stale-version handling inspected on review alerts only.
- [ ] Private evidence clearly distinguishes SYNTHETIC, HISTORICAL and GENUINE NEW records.
- [ ] Remaining false positives/format gaps documented; operational sign-off recorded.

Until these boxes are backed by actual results, Phase 1 live acceptance and
Phase 2/3 genuine operational acceptance remain pending. No release merge to main
or operational closure is implied by synthetic test success.
