# AEGIS architecture: ingestion, detection, alerts, investigations and dashboard

Python 3.12 standard library only. Phase 2/3/4 are offline CLI/library layers.
Phase 4 case/hunting/report contracts are documented in [its architecture](phase4-architecture.md).
Phase 5 adds a local standard-library HTTP adapter and browser UI; see
[dashboard architecture and security boundaries](phase5-architecture.md).
Phase 1 deployment and all genuine operational acceptance are deferred to Phase 6.
The existing collector is not connected to the new detection engine automatically.

```mermaid
flowchart LR
    W[Windows Sysmon exporter] --> F[Completed shared-folder batches]
    L[Kali journal exporter] --> F
    F --> C[Existing Phase 1 collector]
    C --> E[(Existing event SQLite)]
    E -->|read-only consistent snapshot| A[Common event adapters]
    A --> D[Base and sequence detections]
    P[Validated JSON tuning] --> D
    D --> S[Base tuning and suppression]
    S --> R[Source-time correlation]
    A -->|authentication records| R
    R --> T[Correlation tuning and suppression]
    S --> J[Structured JSON findings]
    T --> J
    J -->|explicit alerts-db only| B[(Separate alert SQLite)]
    B --> Q[Read-only search and evidence retrieval]
    B --> H[Audited lifecycle and run history]
    B -->|read-only snapshots| P4[Phase 4 investigations]
    E -->|read-only hunting| P4
    P4 --> P4DB[(Separate case and IOC SQLite)]
    P4DB --> P4R[UTC timeline and Markdown/JSON reports]
    UI[Local SOC dashboard: 127.0.0.1] -->|read-only| A
    UI -->|explicit versioned triage| H
    UI -->|existing case, hunt and IOC APIs| P4
```

The diagram describes supported interfaces, not an automatic running workflow.
Tests and this sprint's functional runs use synthetic temporary source stores.
The genuine runtime DB, shared exporters and deployed cursors are not updated.

## Source and common event contract

`detection/events.py` reads the inspected Phase 1 `events.source_json` and
`linux_events.original_json` columns, with their row IDs/fingerprints. It does
not invent a Computer column in Linux or assume missing EventId means Sysmon 1.
Original source JSON supplies common fields, rather than silently trusting a
second, potentially inconsistent scalar copy in a database column.

| Interface field | Meaning |
|---|---|
| source | windows_sysmon or linux_journal |
| record_id, fingerprint | Original table ID and unchanged Phase 1 source identity |
| time | Aware datetime in UTC internally; ISO UTC with six fractional digits in JSON, or null |
| hostname, endpoint | Original hostname and source-scoped correlation identity, or null |
| account, account_key | Explicit account; Windows casefold retains domain, Linux retains case |
| remote_ip, service, outcome, auth_method | Parsed authentication evidence only; no session-to-success inference |
| image, command_line, parent_image | Sysmon fields, or explicit sudo COMMAND; otherwise null |
| target_account | Explicit sudo USER target, never inferred from the invoking UID |
| original, notices | Complete original JSON object and adaptation limitations |

Linux endpoint keys prefer the trusted journal machine-id when present, falling
back to an explicit hostname. Boot identity stays in source fingerprints but not
the endpoint key, permitting time-bounded investigation across boots. Windows
endpoints use source-prefixed casefolded Computer. Short names/FQDNs and different
sources are not silently merged. Optional malformed scalar values stay in
original JSON and become null in the common interface. Missing source time never
falls back to ingestion time. Naive timestamps are ineligible, not assumed UTC.

SSH Accepted/Failed messages require sshd identity/unit context. PAM auth-failure
messages parse service, user= and rhost= only when present. PAM session-open does
not establish successful SSH authentication. Sudo command parsing requires the
source identity and explicit origin, USER and COMMAND fields.

Source fingerprint algorithms remain Phase 1 algorithms. Windows hashes canonical
normalized source except derived Warnings. Linux hashes source/machine/host/boot/
cursor identity, not the entire message. The adapter verifies those identities;
the alert store additionally rejects changed original Linux content under an
already archived identity. Hashes identify consistency; they are not signatures
proving source authenticity. Every alert retains full source values for review.

## Detection execution

`catalogue.py` holds versioned rule metadata; `rules.py` provides independent
single-event evaluators and a bounded failure sequence evaluator. `engine.py`
deduplicates common events, rejects conflicting identities, sorts by source time
then stable identity, applies enable/score tuning and suppression, and records
per-rule evaluated/matched/suppressed/emitted statistics. Adding a reviewed rule
requires a stable ID, metadata, evaluator and positive/negative/boundary tests.
JSON configuration cannot load code, SQL or plugins.

`config/detection-default.json` is safe policy-neutral tuning: no denied networks,
no trusted-network assumptions and no account aliases or suppressions. An SSH
policy rule emits only when explicit network/account policy supplies an indicator.
Single failures are informational and have no brute-force ATT&CK claim.
See [the rule catalogue](rule-catalogue.md) for exact predicates and mappings.

Source reads use mode=ro and one BEGIN snapshot covering both event tables.
Missing/corrupt original JSON or source fingerprint mismatch aborts CLI analysis,
with an explicit error and failed execution history if persistence was requested.
Optional missing fields are handled as null with notices. The default 100,000-row
source ceiling is checked before reading: exceeding it fails rather than silently
truncating a correlation window. --max-events can be explicitly raised to 1,000,000.
This is an offline scan, not a streaming checkpoint/watermark engine.

## Correlation semantics

- Source selection is [since, until), with explicit timezone offsets.
- Rule windows include their exact outer boundary: max(time)-min(time) <= window.
- Failure-to-success additionally requires failures strictly earlier than success.
  Equal timestamps cannot establish ordering. A success ends that failure sequence.
- Repeated failure findings use the latest configured N distinct eligible records
  within the window. Each later closing failure can form another overlapping
  finding. PAM sshd companion records are not counted as extra SSH attempts;
  supported local PAM groups count records, not guaranteed independent attempts.
- Password Guessing mapping requires password failure evidence; publickey failures
  do not receive that mapping. SSH success can still be correlated without it.
- Endpoint/account correlation requires distinct rules and distinct source events.
  Account correlation requires distinct endpoints and a matching source-scoped
  account, or deliberate account_aliases. No domain stripping or user guessing.
- Related activity uses latest representatives and emits at most one compatible
  partner per anchor, not every possible pair or an exhaustive attack graph.
  The full contributing evidence span must fit; unknown times are ineligible.
- Informational/Low findings do not amplify related-activity correlations.
  Correlation findings never recursively feed other correlations.

Grouping by account/IP does not establish actor identity, causality or compromise.
NAT, shared accounts, authorized maintenance and corrected passwords need review.
For a bounded rescan, include at least the longest enabled lookback before the
period being investigated. Events excluded by --since/--until cannot correlate.
Late-arriving evidence can create a new evidence set; prior alerts are retained.

## Explainable risk and tuning

Score = min(100, max(0, sum(named risk factors))). Thresholds: Informational 0-9,
Low 10-29, Medium 30-59, High 60-84, Critical 85-100. Scores prioritize review;
they are not probabilities or confirmed incident ratings. Each finding includes
its factors, rationale, rule/version, ATT&CK mapping version and source evidence.
Rule score tuning replaces its named base factor, retaining contextual bonuses.

Suppression requires explicit rule IDs, a reason and at least one scoped matcher.
Hostname/account/image globs and literal command_contains are supported. Every
contributing event must match, preventing one benign side from hiding a mixed
correlation. Expiry is compared with analysis time; equality means expired.
Suppression decisions remain in output/statistics. Suppressing a base detection
removes it from activity correlation; raw authentication correlation has its own
enable/suppression control and is not silently disabled by an informational rule.

## Separate persistence and audit

`alert_store.py` implements schema version 1 in a separate explicit file:

| Table | Responsibility |
|---|---|
| aegis_alert_schema | Recognized schema version |
| detection_runs | Engine/config/options, source path, timestamps, statistics, completed/failed/running state |
| alerts | Immutable initial finding/risk, unique alert fingerprint, lifecycle/version |
| alert_evidence | Original event locators and full portable source snapshots |
| alert_entities | Parameterized hostname/account/source/endpoint/IP filtering |
| run_alerts | Each execution's observation, duplicate flag and current evidence locators |
| alert_history | Actor, note, previous/new state, timestamp and optimistic version |

Alert identity is SHA256 over schema version, rule ID/version and sorted unique
source+fingerprint identities. It excludes analysis time, row IDs, source file
path, score and lifecycle. Replays preserve existing alerts and audit state;
new runs record new observations and tuned scores without rewriting the initial
finding. Row IDs can differ in a restored source copy: the first snapshot remains
unchanged and that run records its own source path and current row locators.

The CLI refuses the runtime event path, same-file aliases/hardlinks and a supplied
source DB as writable alert output. Schema initialization rejects Phase 1 or
unknown tables. No Phase 1 schema migration or collector integration is needed.
Writes use parameterized SQL, foreign keys and transactions. A run-start record
commits first; alerts/evidence/observations and completed status then commit
atomically. Errors roll back alert writes and mark the run failed. Concurrent
runs serialize writes and deduplicate through the unique fingerprint constraint.

Ctrl+C before commit records failure; after a completed commit it preserves the
completed history and returns an interruption message. Abrupt process death can
leave running history: inspect it before rerunning. Nothing automatically edits
other executions or deletes alerts. Output failures do not undo completed commits.

Lifecycle: open -> acknowledged/in_progress/resolved/false_positive;
acknowledged -> in_progress/resolved/false_positive; in_progress -> resolved/
false_positive; resolved/false_positive -> open with an explicit note. All changes
require actor, note and expected_version. Stale updates fail. Duplicate detections
never reopen a closed alert. Marking false_positive does not create a suppression
or change historical source events. Actor is local audit attribution, not RBAC.

## Phase 4 interfaces

Public JSON output carries schema_version=1. `load_events`, `engine.run`,
`list_alerts`, `get_alert`, `get_run`, `list_runs` and `transition` are reusable
library boundaries. get_alert includes first_run_id, evidence and lifecycle
history; get_run provides source_database plus the configuration and current
observation locators. To verify an original, query the mapped source table using
both record_id and fingerprint over a read-only connection. Evidence survives
source archival in its immutable snapshot; no cross-database foreign key is assumed.

Phase 4 now provides versioned cases, notes, bookmarks, read-only hunting, local
IOC matching and reports without changing source identity. See its separate
architecture and completion report. Phase 5 now presents these APIs through a
localhost-only dashboard with Host/Origin/CSRF checks and safe text rendering.
No notification delivery, enterprise authentication service or automated response
is implemented. Genuine deployment/acceptance remains deferred to Phase 6.
