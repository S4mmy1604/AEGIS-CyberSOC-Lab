# Phase 2 implementation roadmap — not started

Gate: complete [Phase 1 live acceptance](phase1-acceptance.md), retain redacted
evidence, record the deployed commit/hashes and verify a recent restorable backup.
Keep ingestion, database and checkpoints stable while reviewing Phase 2 scope.

| Order | Deliverable | Acceptance |
|---|---|---|
| 1 | Read-only investigation queries across existing Windows/Linux tables | Parameterized filters, bounded results, endpoint/time/source clarity; no source mutation |
| 2 | Reviewed detection specifications | Explicit evidence prerequisites and synthetic benign/positive fixtures for each rule |
| 3 | Local rule evaluation and triage records in additive storage | Deterministic alert identities, repeat-run deduplication, explainable event references |
| 4 | Incident workflow and analyst notes | Clear provenance, timestamps and status changes; authentication/authorization design reviewed before UI/API |
| 5 | Optional dashboard/API design | Exposure/authentication decisions and data redaction approved before adding listeners or dependencies |
| 6 | Portfolio release and operational handover | Redacted evidence, documented recovery, retention and performance measurements |

Candidate rules for review: repeated failed SSH authentication, successful SSH
following failures, unusual sudo commands and suspicious Sysmon process ancestry.
Define baselines and false-positive handling before implementation. Do not infer
malicious intent solely from a PAM session or an administrative command.

Use feature branches, isolated synthetic tests, schema additions with rollback
plans and separate source/deployment reviews. No Phase 2 rule, alert, service,
network listener, dashboard, attack simulation or scheduled job is implemented by
the Phase 1 sprint. Do not publish genuine logs or credentials to demonstrate rules.
