> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 3 alerting and event correlation completion

13 December 2026. Source/isolated validation complete; genuine acceptance pending
the consolidated Phase 6 procedure. No operational alert delivery is claimed.

## Implemented scope

- A separate explicit SQLite alert store with recognized schema version 1.
- Informational, Low, Medium, High and Critical risk bands, named score factors
  and explanations. Risk is prioritization, not probability of compromise.
- Failure-to-success, endpoint/account and cross-endpoint account correlation.
  Source time, complete evidence spans and explicit identity constraints are required.
- Deterministic alert fingerprints independent of scan time, source path, row IDs,
  risk tuning and lifecycle; repeat and concurrent executions deduplicate.
- Original event references and immutable full source snapshots; changed evidence
  under an archived Linux cursor identity fails explicitly rather than disappearing.
- Audited lifecycle transitions with actor/note/expected-version and reopen support.
  Replayed detections preserve resolved/false-positive status and initial risk.
- Persistent running/completed/failed execution history, configuration digest,
  source path, scan options, statistics, errors and per-run finding observations.
- Read-only search by severity/state/rule/host/account/source/time/literal text,
  bounded pagination, full alert/evidence retrieval and run inspection.
- Structured schema-versioned CLI/library interfaces for Phase 4/5 reuse.

No notifications, listener, service, dashboard, automatic detection schedule,
response action or source-event cleanup is implemented. The existing collector
does not invoke detection. Optional --alerts-db is the explicit persistence boundary.
No migration of Phase 1 source tables is needed. Runtime/source paths and hardlink
aliases are rejected as writable alert output; unknown schemas are not repurposed.

## Verified behavior

The complete shared suite passed **339 tests in 22.122 seconds**, with **0 failures,
0 errors, 0 skipped**, including all 170 original regressions. See
[the full test breakdown](phase2-completion.md). Coverage includes sequence order,
inclusive windows and half-open query bounds, equal timestamps, missing identity/
time, PAM/SSH isolation, explicit cross-source aliases, source snapshot preservation,
SQL rollback, foreign keys, concurrent deduplication, restart/replay, risk tuning,
source clones with changed row IDs, stale lifecycle versions and Unicode over
legacy Windows console pipes. A post-commit interrupt retains completed history;
an earlier interrupt records failure without partial alert writes.

The native PowerShell functional exercise actually created **20** synthetic alerts,
then replayed with **0 inserted / 20 duplicates**, retained the source SHA256,
searched five Critical alerts and acknowledged/resolved one alert through versions
1 -> 2 -> 3. Synthetic SQLite integrity and foreign-key/duplicate checks are covered
by the actual CLI integration tests. These observations are synthetic, not live.

## Operational limitations and handover

Scans are offline bounded snapshots, not a streaming watermark or exhaustive
attack graph. Latest-partner correlation can omit other valid combinations;
overlapping failure windows and late evidence can produce new distinct evidence
sets. Locale/message format gaps, static shell-text false positives, clock skew,
NAT/shared accounts and reviewed alias correctness remain analyst concerns.
Abrupt process death can leave a running execution requiring review. Local actor
strings provide audit attribution, not authenticated authorization. No retention,
notification delivery or production capacity benchmark is claimed.

The last genuine 1367/110 counts were not rechecked by this sprint. Existing source
records, fingerprints, deployed exporters, cursors and running collector were left
alone. No source merge to main, deployment, phase closure of pending live bugs or
GitHub publication occurred. Tested commits remain on the Phase 2/3 feature branch.

Next: [Phase 4 readiness](phase4-readiness.md). Actual execution:
[practical exercises](practical-exercises.md), [deferred Phase 6 acceptance](phase6-validation.md).
