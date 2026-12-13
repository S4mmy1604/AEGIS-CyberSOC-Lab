> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 4 source-engineering readiness - historical Phase 2/3 handover

Phase 4 has now been implemented and tested on its own feature branch. This file
retains the original handover plan; current status is in [Phase 4 completion](phase4-completion.md)
and [case architecture / Phase 5 interfaces](phase4-architecture.md).

Phase 2/3 are ready to support an offline investigations/case-management layer.
This is source/API readiness, not production readiness or live acceptance. Phase 1
deployment and genuine end-to-end validation remain deferred to Phase 6. The new
user authorization supersedes the earlier roadmap's prerequisite for source work.

## Reusable contracts

| Phase 4 need | Existing interface |
|---|---|
| Find triage candidates | alert_store.list_alerts with validated filters/pagination |
| Read explanation/risk/source snapshots | get_alert, schema_version 1 |
| Establish provenance | first_run_id -> get_run source_database/config/options; source+record_id+fingerprint locators |
| Review latest replay/tuning | get_run observations and immutable initial finding |
| Track analyst triage | transition with actor, note and optimistic expected_version |
| Read source data | detection.events read-only adapters; whitelist source table and verify ID plus fingerprint |
| Recognize risk/correlation semantics | Versioned rule catalogue and named factors; unknown values remain null |

Suggested next bounded implementation: case records, explicit case-alert links,
analyst notes, investigation status/audit and exportable incident timelines in
additive/separate storage. Preserve original event/alert fingerprints, snapshots
and lifecycle history; do not reinterpret correlation as proven causation.
Notes and human assessments should be separate from immutable evidence.

Before adding a UI/API in Phase 5, design authentication, authorization, concurrent
edits, evidence redaction, pagination and local/external exposure. Current actor
strings are not an authenticated identity system. Do not expose arbitrary SQL,
filesystem paths or unbounded source scans to a dashboard. No network server or
case workflow is implemented by the Phase 2/3 sprint.

## Review gates for the next phase

- Preserve all 339 passing tests and the Phase 1 restrictions.
- Use isolated synthetic stores, cases and fixtures; no live DB migrations.
- Keep source-time uncertainty, explicit aliases and full evidence provenance visible.
- Version any finding/interface changes and keep alert deduplication portable.
- Keep Phase 6 deployment/live acceptance separate from new source work.
- Review retention and measured performance before scaling beyond this local lab.

References: [architecture](architecture.md), [Phase 2 report](phase2-completion.md),
[Phase 3 report](phase3-completion.md), [Phase 6 plan](phase6-validation.md).
