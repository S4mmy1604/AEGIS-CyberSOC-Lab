> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 2 detection engineering completion

13 December 2026. Source implementation and isolated acceptance complete;
genuine operational validation deferred to Phase 6 by explicit user direction.
Phase 1 deployment/BUG-001 through BUG-005 live acceptance remain pending.
BUG-006 remains closed. No active database, exporter, cursor or collector changed.

## Implemented scope

Eight base/sequence detectors share a portable Windows/Linux event interface:
PowerShell multi-indicator detection, log-clearing/recovery commands, Office shell
activity, individual and repeated authentication failures, high-risk root sudo
commands and explicitly policy-driven SSH authentication. They inspect text only.
Ordinary administration, successful SSH alone and incidental PAM text are negative
controls, not automatic malicious classifications.

JSON policy supports rule enable/disable, base risk scores, failure thresholds,
source-time windows, explicit SSH network/account policy, deliberate account
aliases and scoped reasoned suppressions with optional expiry. Validation rejects
unknown IDs/fields, invalid types, naive times, unsafe bounds and malformed networks.
The engine reports per-rule evaluations, matches, emissions, suppressions, elapsed
time and source-quality counts. CLI and library outputs use schema version 1.

MITRE mappings are pinned to Enterprise v19.0 and reviewed against primary sources,
including the updated T1685.005 log-clearing and T1685.004 Linux audit IDs.
Password Guessing is not assigned to a single failure or publickey failures.
Source fingerprints and Phase 1 parser/database interfaces are unchanged.
Catalogue, exact predicates/limitations and references: [rules](rule-catalogue.md).

## Actual automated results

Full command:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s backend/tests -v
```

**339 tests passed, 0 failures, 0 errors, 0 skipped, 22.122 seconds.**
The 170 original Phase 1 tests remain intact and passed. Added coverage: 169 tests
across Phase 2/3 and exercises. Phase 2's earlier integration run passed 254 tests
(170 original + 84 initial detection tests); the final result supersedes that count.

| New test module | Tests |
|---|---:|
| test_detection_events | 28 |
| test_detection_config | 12 |
| test_detection_rules | 43 |
| test_detection_cli | 6 |
| test_correlation | 24 |
| test_alert_store | 31 |
| test_alert_cli | 16 |
| test_detection_exercise | 9 |
| Total new | 169 |

Tests use temporary/in-memory SQLite databases, synthetic source JSON, bounded
subprocesses and safe mocks. Coverage includes positives/negatives, malformed and
missing fields, unsupported EventId, source fingerprint mismatches, timestamp
offsets/microseconds, boundaries, boots/endpoints, duplicate inputs, rule tuning,
suppression expiry, case/alias controls and default administrative negatives.
The full verbose transcript is retained privately outside the repository. Eleven
PowerShell documentation blocks passed syntax parsing without VM execution.
The guide SQL and backup snippets were also exercised against synthetic stores;
no genuine runtime snapshot was made.

## Functional validation and deployment status

An actual PowerShell CLI smoke run used a new temporary exercise directory:
5 synthetic Windows + 9 synthetic Linux events, all 11 combined rule IDs, 20 first
alert inserts and 0 inserts/20 duplicates on replay. Counts by severity were
5 Informational, 3 Medium, 7 High and 5 Critical. A tuning preview covers Low.
No suspicious command string in the fixture was executed. Synthetic source SHA256
remained unchanged. This is not genuine VM validation or live monitoring acceptance.

The runtime 1367 Windows / 110 Linux counts are the user's last verified baseline;
this sprint did not query/recount that DB or create alerts in it. No existing Phase 1 ingestion code,
deployed script or checkpoint was modified. No collector restart, scheduled
task, package installation or push occurred.

Usage, expected results, screenshots and genuine Phase 6 exercises:
[practical guide](practical-exercises.md), [Phase 6 plan](phase6-validation.md).
Data flow, source-time semantics and API contracts: [architecture](architecture.md).
Phase 4 source readiness: [handover](phase4-readiness.md).
