# Phase 4 architecture and Phase 5 interface handover

Phase 4 is an offline standard-library Python layer on the existing Phase 2/3
interfaces. Events, alerts, exporters, checkpoints and the collector are unchanged.
No Phase 5 UI, listener, account service or automated response is implemented.

```mermaid
flowchart LR
    E[(Source events)] -->|read-only verified adapters| H[Hunting and entity extraction]
    A[(Phase 3 alerts)] -->|read-only snapshot and integrity checks| C[Case management]
    H -->|explicit bookmark| C
    I[Local IOC JSON] --> V[Validated local catalogue]
    V --> M[Read-only observation matching]
    H --> M
    C --> S[(Separate case SQLite)]
    S --> T[UTC investigation timeline]
    S --> R[Versioned JSON and Markdown reports]
```

## Modules and boundaries

| Module | Contract |
|---|---|
| investigation/evidence.py | Rebuild common events, verify source/finding fingerprints, metadata, score and time bounds; capture read-only alert/execution provenance |
| investigation/store.py | Separate schema, optimistic case updates, immutable snapshots/bookmarks, append-only entries and audit hash chain |
| investigation/hunting.py | Verified bounded source scans and literal typed filters; event types, hashes and network text observations |
| investigation/iocs.py | Local JSON imports, provenance/confidence/expiry, duplicate/conflict handling and exact matching |
| investigation/reporting.py | Deduplicated source chronology, related-alert leads and exclusive local report export |
| backend.app.investigate | Structured schema_version=1 CLI adapter; no hidden runtime DB defaults |

Source access reuses detection.events.load_events (SQLite mode=ro, consistent
snapshot, source fingerprint verification). Filtering happens over verified common
events; no user-supplied SQL is executed. Unknown filter names/types fail. Endpoint
matches hostname or source-scoped identity exactly; account matching retains
Windows domain and Linux case semantics. Process matching uses Windows Image or
explicit Linux _COMM/_EXE, never guessed process ownership. command-line matching
is literal/case-sensitive. Hash search uses attributed MD5/SHA1/SHA256 text, not
source fingerprints. Time filters are [since,until), aware, UTC-normalized.
Default source scan ceiling is 100000; refusal is explicit, not silent truncation.

## Separate case schema and concurrency

Schema version 1 contains cases, case_alerts, case_bookmarks, case_entries,
case_audit, iocs and ioc_imports. No migration of Phase 1 or Phase 3 DBs is required.
All paths are explicit. Writable case paths reject runtime/source/alert paths and
same-file aliases/hardlinks. Existing files are inspected over read-only connections
before any writable connection; unknown/alert/event schemas are refused. Empty
files cannot be initialized by an edit. init is the explicit creation boundary.

Cases use AEGIS-CASE-UUID identifiers, five severities, P1..P4 priorities, owner,
status, classification, resolution, origin label and an integer version. Every
mutation requires actor, audit note and current expected_version. BEGIN IMMEDIATE
serializes writers; a stale reader cannot overwrite a newer edit. Version/audit
changes and their entry/link/bookmark commit together or roll back together.
Duplicate alert links/bookmarks are idempotent and do not advance the version,
but still reject stale expected versions.

Lifecycle: open -> in_progress/escalated/resolved; in_progress -> escalated/
resolved; escalated -> in_progress/resolved; resolved -> closed/in_progress;
closed -> in_progress. Resolutions require a finding, non-unclassified decision
and resolution text. Closed content is frozen until explicit reopen. Escalation
is a recorded status/recommendation, not a message or executed response.
True-positive, false-positive, benign-positive and inconclusive classifications
are human assessments. Source alerts retain their independent lifecycle.

Entries support note, summary, hypothesis, finding and recommendation. They are
append-only; corrections are new entries rather than erased analyst history.
Case audit payloads include the resulting case snapshot, action details and
previous digest. Retrieval checks chain/version, case snapshot, item checksums
and audit membership, including deleted evidence. These checks detect accidental
or incomplete changes; a local attacker able to rewrite all data can recompute
unkeyed hashes. Actor strings are attribution, not authentication/RBAC.

## Evidence and timeline integrity

Links snapshot an alert, original common-event payloads and first-execution source
path/version/config digest. Alert metadata is checked against stored details and
verified source evidence, including UTC bounds, score factors and technique IDs.
Bookmarks require an exact source+fingerprint lookup and retain the full original
event. Linux source identities do not hash the whole message; conflicting content
under an already archived identity is explicitly rejected. Derived Windows
Warnings can vary without changing the original source identity.

Snapshots remain usable after source archival. Alert snapshots describe the state
at linking, not a live mirror of later triage. Original IDs plus fingerprints and
source paths remain available for read-only verification. Repeated source events
deduplicate in the timeline while retaining every alert/bookmark reference.
Source events, alert activity, recorded alert lifecycle actions and recorded case
actions have explicit time_basis. Unknown source time remains null and sorts last;
it is never replaced with analyst/ingestion time. No causality is inferred.

Related-alert discovery reads one alert snapshot, checks evidence, excludes linked
fingerprints and returns explicit intersections of endpoint, source-scoped account,
source IP and evidence identity. min_reasons is configurable. Shared entities can
reflect NAT, common infrastructure or authorized administration, not common actor.
The default maximum inventory is 10000 alerts; large scans fail rather than omit.

## IOC behavior

Input is a JSON array or {version:1, indicators:[...]}. Fields: type ip/domain/hash,
value, required provenance and integer confidence 0..100, optional aware expires_at.
IP addresses normalize with ipaddress; domains normalize lower-case IDNA and must
be domain names rather than IPs or wildcards; hashes normalize to algorithm:hex.
Supported hashes: MD5/SHA1/SHA256. Exact domain matching does not imply subdomains.
All imports are transactional. Same type/value/provenance deduplicates identical
data and rejects conflicting metadata; a revised feed needs explicit provenance.

Expiry is assessed at analysis as-of, not automatically at the source event time.
Equality is expired. Inventory listing can show expired data; matching uses active
indicators and minimum confidence. Provenance/confidence are local feed claims,
not reputation API results or proof of compromise. Source text/URL hostnames,
explicit IP text, source IP and named hash text yield observations; literal
filenames/domains or quoted commands can produce false positives. No file hash
is computed from host binaries. No DNS resolution, fetch, paid API or external
transmission occurs. Matching supports 10000 IOC records and 100000 results by
default, then fails explicitly; it does not create alerts or cases automatically.
Bookmark relevant events and record IOC provenance in an analyst finding.

## Report and dashboard handover

Reports are generated from one verified read snapshot. JSON and Markdown include
executive observed facts plus a separately labeled analyst assessment, original
evidence, chronology, inherited MITRE mappings, findings, recommendations and audit.
Synthetic labels are explicit; any synthetic marker in archived data/path metadata
conservatively forces a SYNTHETIC EXERCISE banner even if the analyst declared
genuine. Other origin labels remain analyst declarations, not attestation.
Text/HTML in titles is escaped; source and analyst data is inside nonclosing JSON
fences. Report directories must be new and outside project/runtime/incoming data;
files are written exclusively with a checksum sidecar. Partial exports on I/O error
are retained, not treated as successful exports. No redaction is automatic.

Phase 5 can reuse get_case/list_cases, update_case, link_alert, bookmark, add_entry,
search, import_iocs/list_iocs/match, timeline, related_alerts and build_report.
CLI JSON envelopes carry schema_version=1; audit version drives optimistic edits.
Use the guarded open_store contexts and server-owned allowlists for source paths;
do not expose arbitrary filesystem paths or SQL to a dashboard. Authenticate and
authorize actors, escape untrusted evidence, enforce workload limits/pagination
and design retention before implementing a service. Reports contain private data.
No Phase 5 implementation or genuine operational sign-off is part of this sprint.
