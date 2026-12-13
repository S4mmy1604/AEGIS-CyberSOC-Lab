> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 4 incident investigation and threat hunting completion

13 December 2026. Source implementation and isolated engineering acceptance are
complete on feature/phase4-investigation-hunting, starting at da7989c. Genuine
operational acceptance remains deferred. No live DB, exporter, deployed cursor,
collector configuration or scheduled task was changed. Phase 5 was not begun.

## Implemented features

- Unique case IDs; multi-alert links; severity, priority, status, ownership,
  classification/resolution; transactional expected-version updates and audit chain.
- Append-only summaries, notes, hypotheses, findings and escalation recommendations;
  verified original-evidence bookmarks and immutable alert/execution snapshots.
- Chronological Windows/Linux events, alert observations, alert lifecycle actions
  and analyst actions with UTC timestamps, explicit time bases and fingerprints.
- Read-only endpoint/account/IP/process/command/hash/type/time hunting, typed JSON
  filters, stable pagination and explicit scan ceilings. Historical +PAM false
  positives remain searchable journal records, without inferred authentication.
- Local IP/domain/hash IOC import, provenance/confidence/expiry, duplicate/conflict
  handling, exact observation matching and explicit analysis as-of controls.
- Explainable related-alert leads and private JSON/Markdown reports separating
  observed facts from analyst conclusions and recommendations; synthetic labels,
  verified audit/evidence checksums and exclusive report-directory creation.
- Schema-versioned CLI/library contracts suitable for a separately scoped Phase 5.

See [architecture and interface handover](phase4-architecture.md) and
[complete copy-ready PowerShell exercises](phase4-practical-exercises.md).

## Actual regression results

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s backend/tests -v
```

**419 tests passed; 0 failures, 0 errors, 0 skipped; 31.699 seconds.**
All 339 existing tests remain intact and pass, including the Phase 1 tests and
11 detection/correlation rules. The 80 new tests are:

| Module | Tests |
|---|---:|
| test_cases | 29 |
| test_hunting_iocs | 26 |
| test_investigation_reports | 13 |
| test_investigate_cli | 12 |
| Total new | 80 |

Coverage includes case IDs/lifecycle/classifications; immutable links/bookmarks;
stale and actual concurrent updates; transaction rollback; source/hardlink/runtime
guards; read-only schema preflight; missing/invalid fields; literal injection-like
queries; Windows/Linux process/account handling; time/expiry boundaries; Unicode;
IOC provenance conflicts and replay; no DNS access; snapshot/audit corruption and
deleted evidence; inherited risk/time/mapping integrity; chronological deduplication;
archived source availability; related leads; Markdown safety and export refusal.
Tests use synthetic fixtures and temporary SQLite only. The complete verbose test
transcript is retained privately outside the repository.

## Actual PowerShell functional exercise

A new synthetic temporary lab was generated; no existing user exercise or its
resolved Alert 18 was changed. The real CLI workflow completed with:

- Two linked alerts, including synthetic Alert 18 at Critical 90/100 and cross-platform evidence.
- One bookmarked failure; five failures found in a read-only hunt.
- Three local IOC imports, then three recognized duplicates; seven observations
  (six IP, one domain), with absent hash as a negative control.
- Four separate analyst entries, benign_positive resolution, then closed case
  at version 10; 18 timeline rows with preserved references and audit history.
- report.json, report.md and checksums.json; source event and alert SHA256 unchanged.

All five documented PowerShell exercise blocks were also executed successfully,
substituting only the output base with TEMP. Report checksums and unchanged
source/alert hashes passed. This is synthetic functional acceptance, not genuine VM validation. The historical
1367/110 runtime counts were not queried or recounted by this sprint. Prior-phase
source/test/script files and source fingerprints remain unchanged. No packages
were installed, commits pushed, branches merged or destructive commands executed.

## Known limitations and next boundary

Source/alert scans and report construction are local bounded/in-memory operations,
not a production capacity claim. Literal IOC sightings can be benign quoted text
or filenames; domains/IPs do not prove contact and named hashes are not computed
from host binaries. Domain matching is exact, not automatic suffix/subdomain
expansion. Supported hash types are MD5/SHA1/SHA256; import is local JSON only.

Checksums and audit chains detect inconsistency but are not signatures, storage
access control or authenticated analyst identity. Reports are not automatically
redacted. Linking captures the alert state at review, not future source changes.
Mistakes are corrected through new notes/reopening, not evidence deletion. IOC
matches do not automatically create alerts, change classifications or execute
recommendations. No external escalation messages are sent.

Phase 5 can reuse the tested case/hunt/IOC/report APIs after separately designing
authentication, authorization, path allowlists, presentation escaping, quotas,
pagination and retention. No dashboard, service or network listener exists here.
Deployment and genuine end-to-end acceptance still belong to Phase 6.
