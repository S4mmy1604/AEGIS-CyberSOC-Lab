# Phase 5: local dashboard architecture

The dashboard adds a presentation and HTTP adapter over the Phase 2–4 APIs.
Python 3.12's standard library HTTP server and local HTML/CSS/JavaScript keep the
existing dependency-free installation. No framework, package installer, CDN,
remote font, analytics, external reputation service or build step is required.

```mermaid
flowchart LR
    Browser[Local browser: seven SOC pages] -->|same-origin JSON and CSRF| HTTP[dashboard.py: 127.0.0.1 only]
    HTTP --> Service[dashboard_service.py: explicit configured paths]
    Service -->|read-only| Source[(Source event SQLite)]
    Service --> Alerts[Existing alert_store API]
    Service --> Cases[Existing investigation APIs]
    Alerts --> AlertDB[(Separate alert SQLite)]
    Cases --> CaseDB[(Separate case and IOC SQLite)]
    Cases -->|verified reports| Reports[Private server-owned report directory]
```

The server opens only explicitly configured stores. `--init-exercise` calls the
existing synthetic fixture generator, detection engine and alert persistence APIs
in a NEW directory. Its second detection execution records duplicate observations.
It seeds one synthetic case linked to Alert 18 and two local exercise IOCs.
No runtime paths are silently selected, source migrations performed, detection
jobs launched from the UI or collector/exporter processes controlled.

## Store access and evidence integrity

- Source events always use existing read-only SQLite adapters and verified source
  fingerprints. Invalid original evidence aborts statistics rather than presenting
  partially verified counts.
- Alert GETs use read-only connections. Explicit triage POSTs delegate to existing
  transactions with actor, note and integer expected_version. Stale edits return
  HTTP 409 and do not overwrite another decision.
- Case/IOC mutations use the separate case store and its existing parameterized
  SQL, transactions, audit chains, snapshot verification and version controls.
  A browser bookmark supplies an exact source/fingerprint; the server obtains
  the evidence itself instead of trusting a client-provided snapshot or path.
- A case resolution does not resolve linked alerts. False-positive alert status
  and true/false/benign/inconclusive case classification retain existing semantics.
- Database aliases, protected writable paths and unrecognized schemas fail at
  startup. No Phase 1 schema change or data migration is needed.

Dataset labelling inspects source originals, alert evidence, case declarations,
bookmarks, entries and IOC markers. Synthetic markers take precedence over a
`genuine` declaration; mixed/unverified provenance is explicitly labelled. A
genuine declaration remains **GENUINE_DECLARED**, never operational acceptance.
Markers are conservative text checks, not signed provenance or an exhaustive
proof that data is genuine. Labels refresh after mutations and manual refresh.

## HTTP interface, schema version 1

| Routes | Existing capability used |
|---|---|
| GET `/api/bootstrap`, `/api/dataset` | Session bootstrap / aggregate provenance |
| GET `/api/overview`, `/api/health` | Actual counts, UTC activity, freshness, integrity, replay statistics |
| GET `/api/alerts`, `/api/alerts/{id}` | Bounded search, risk filtering, evidence, history |
| POST `/api/alerts/{id}/transition` | Versioned lifecycle changes |
| GET/POST `/api/cases` | Filter register / create case |
| GET `/api/cases/{id}` and `/timeline`, `/related` | Investigation details, UTC chronology, related leads |
| POST `/api/cases/{id}/update`, `/entry`, `/link-alert`, `/bookmark` | Existing audited case operations |
| POST `/api/cases/{id}/report` | Verified Markdown/JSON report generation |
| GET `/api/reports/{report_id}/markdown` or `/json` | Checksum-verified generated artifact download |
| GET `/api/hunt` | Literal read-only source search with pagination |
| GET `/api/iocs`, `/api/iocs/matches`; POST `/api/iocs/import` | Local indicator inventory, matching and import |
| GET `/api/rules`, `/api/runs`, `/api/runs/{id}` | All 11 implemented rules, effective tuning and persisted execution history |

Unknown fields, duplicate query/JSON keys, invalid types and bounds fail explicitly.
Queries never accept database/output paths. UI forms expose the common filters;
structured API responses retain the complete backend evidence and history.
Rules and tuning are displayed read-only; existing reviewed configuration/CLI
workflows remain responsible for rule changes and detection execution.

## Browser and request controls

The listener is hardcoded to IPv4 `127.0.0.1`; the CLI has no public bind option.
Only exact loopback Host headers with the actual port are accepted. Foreign
Origins and cross-site fetches are rejected; CORS is not enabled. Mutations
require a same-origin Origin, an eight-hour HttpOnly/SameSite=Strict local session
cookie and the matching unpredictable CSRF header. Session memory is bounded to
64 entries. Requests have a ten-second socket timeout, an 8 KiB target limit,
32 query fields and a 1 MiB JSON body cap; ambiguous transfer framing is rejected.

All frontend evidence uses DOM textContent, text nodes or form values. No log
content enters innerHTML, executable handlers, CSS or shell commands. A restrictive
self-only Content Security Policy forbids inline scripts and frames; no-sniff,
no-store and no-referrer headers apply to responses. Assets are fixed allowlisted
filenames. Path traversal and arbitrary report paths are rejected. Downloads
require a server-generated identifier, known kind, containment and checksum.
The download registry is intentionally memory-only: after restart, regenerate a
report to obtain new links; existing private report files remain intact.

There is **no enterprise authentication, authorization, RBAC, TLS or remote
access**. Actor names are audit attribution, not authenticated identities. Other
local users or malware are outside the CSRF threat boundary. This development
HTTP server has no production denial-of-service guarantee or rate limiting;
expensive scans are synchronous per request and threads are not concurrency-capped.
Keep the host trusted and avoid port forwarding/proxies. Reports contain private
evidence and require manual review/redaction before portfolio publication.

## Snapshot and operational limits

Source scans retain the existing 100,000-event default ceiling. Dashboard alert
inventory is capped at 10,000 and case inventory at 1,000; oversized inventories
fail rather than silently truncate totals. Existing hunt/IOC/report limits apply.
Lists are paginated; timelines display up to 100 entries while full JSON and
generated reports preserve the complete available case chronology.

Each store is read consistently within its transaction, but there is no atomic
snapshot across event, alert and case databases. IOC observations and counts can
therefore differ during concurrent changes. Source age is based on event time,
not a collector heartbeat or ingestion latency. IOC sightings and risk scores
remain investigation leads; no causal attribution or compromise is inferred.

Dashboard verification uses isolated synthetic stores and temporary browser
profiles only. Phase 1 live acceptance and genuine VM/dashboard validation remain
deferred to Phase 6. The dashboard is not an operational acceptance claim.
