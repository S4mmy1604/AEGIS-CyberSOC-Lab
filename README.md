<p align="center"><img src="docs/portfolio/assets/aegis-wordmark.svg" alt="AEGIS CyberSOC Lab" width="680"></p>

<h1 align="center">AEGIS CyberSOC Lab</h1>
<p align="center"><strong>Automated Event Gathering and Investigation System</strong><br>Detect. Correlate. Investigate. Defend.</p>
<p align="center"><code>Python 3.12</code> · <code>SQLite</code> · <code>Windows + Linux</code> · <code>MIT</code></p>
<p align="center"><strong>486 Windows hosted tests passed · 2,777 genuine records collected · 11 detection rules · 2 completed investigations</strong></p>

[![Synthetic regression](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/workflows/tests.yml/badge.svg?branch=main&event=workflow_dispatch)](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/workflows/tests.yml)

**Author:** Swayam | **GitHub:** [S4mmy1604](https://github.com/S4mmy1604) | **Public release:** [v0.1.0](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/releases/tag/v0.1.0)

## From raw security logs to an analyst decision

AEGIS is a working Security Operations Centre (SOC) laboratory that I developed with AI-assisted engineering to understand how security monitoring systems work behind the interface. Instead of relying entirely on an existing SIEM, I built a Python-based pipeline that collects Windows and Linux telemetry, normalises records, detects suspicious activity, correlates related events and supports an analyst through triage, investigation and case closure.

The project combines software engineering with hands-on blue-team practice: configuring virtual machines, inspecting Sysmon and Linux journal evidence, validating detections, investigating alerts, analysing network traffic and documenting defensible decisions. The application runs locally using Python's standard library and SQLite. It is a validated laboratory platform, not a production SIEM.

| 2,777 source records | 486 Windows hosted tests | 11 detection rules | 7 dashboard modules |
| :---: | :---: | :---: | :---: |
| 2,374 Windows + 403 Linux | Zero failures, errors or skips | 4 with genuine alert evidence | From triage to system health |
| **6 resolved alerts** | **2 closed cases** | **33 case audit records** | **20 alert lifecycle rows** |

**Laboratory acceptance: PASS (14 December 2026).** Release-commit hosted CI is verified: Windows **486 passed**; Ubuntu **473 passed, 13 Windows-only skips**; zero final failures or errors. [Actual release run](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/runs/49180341777). These results belong to released commit `8208d0092ef27121ae9d354d8a9f9b51cf2e1584`, not an unexecuted run of a later documentation revision.

[Architecture](#system-architecture) · [Features](#what-i-built) · [Investigations](#genuine-investigations) · [Engineering fixes](#engineering-challenges-and-bug-fixes) · [Testing](#testing-and-fixtures) · [Run the lab](#run-a-safe-demonstration)

### Objectives and evidence at a glance

I wanted to understand the complete path from an original security record to a defensible
analyst decision: why an exporter can miss sudo records, how a cursor survives a deployment,
why duplicate events must not become duplicate alerts, and why a valid detection can close
as benign positive. The aim is practical SOC analysis and junior detection engineering,
not a claim to replace an enterprise SIEM.

| Verified outcome | What it demonstrates |
|---|---|
| 2,374 Windows + 403 Linux = **2,777 genuine source records** | Cross-platform acquisition and source-preserving storage |
| **11 rules; four with genuine alert evidence** | Honest separation of implementation coverage from live positive validation |
| **Seven dashboard modules** | Collection-to-investigation workflow through reusable backend interfaces |
| **Six resolved alerts; two closed benign-positive cases** | Analyst triage, authorisation review and lifecycle management |
| **33 case audit records; 20 alert lifecycle rows** | Versioned decisions and preserved history |
| **Six bookmarks; ten investigation entries** | Evidence selection, hypotheses, findings and recommendations |
| **Zero duplicate event/alert fingerprint groups** | Repeat imports and detection replay preserve identity |
| **17 approved redacted derivatives; 93 private originals** | Privacy review and evidence custody boundaries |
| **Ten validated architecture diagrams** | Implementation-derived technical communication |
| **v0.1.0 public release; laboratory acceptance PASS** | A reproducible portfolio checkpoint, not production certification |

## Working SOC dashboard

![AEGIS genuine SOC overview showing collected Windows and Linux events and alert statistics](docs/portfolio/assets/screenshots/genuine-soc-overview.png)

*Actual redacted screenshot of the earlier 2,698-record PowerShell review workspace. The final combined collection reached 2,777 records. The figures in historical screenshots are intentionally preserved.*

## What I built

| Component | What it does | Why it matters |
| --- | --- | --- |
| Windows telemetry | Exports Sysmon process-creation evidence through PowerShell | Investigate command lines, process relationships and execution indicators |
| Linux telemetry | Exports SSH, sudo and PAM journal records using a persisted cursor | Investigate authentication and privilege-related activity |
| Collection and normalisation | Parses source-specific batches; detection adapters expose a common event interface while preserving originals | Enables consistent cross-platform analysis |
| SQLite event storage | Stores events with stable fingerprints, unique constraints and batch receipts | Prevents duplicate ingestion and supports reproducible review |
| Detection engine | Evaluates configurable rules, explains risk factors and maps applicable ATT&CK techniques | Turns observations into interpretable investigation leads |
| Correlation engine | Links related observations within a defined time window | Adds context beyond individual events |
| Alert management | Persists findings, lifecycle versions, notes and replay history | Preserves analyst decisions across repeated detection runs |
| Investigations | Links alerts and evidence, records hypotheses and findings, builds timelines and reports | Supports evidence-based case closure |
| Threat hunting and IOC intelligence | Searches events read-only and matches locally managed indicators | Supports proactive investigation without altering source data |
| Dashboard | Provides seven local browser-based analyst workspaces | Makes the pipeline usable beyond command-line tools |

## System architecture

```mermaid
flowchart TD
    W[Windows VM: Sysmon] --> WE[PowerShell exporter]
    L[Linux VM: journald] --> LE[Journal exporter]
    WE --> B[Completed JSON batches on shared storage]
    LE --> B
    B --> C[Host parser and exclusive collector]
    C --> E[(Runtime SQLite event store)]
    E --> S[Frozen review snapshot]
    S --> D[Explicit detection and correlation execution]
    D --> A[(Persistent alert store)]
    S --> H[Read-only hunting and IOC matching]
    A --> I[Case investigation and evidence linking]
    H --> I
    I --> K[(Case store and audit history)]
    K --> R[Markdown and JSON reports]
    S --> U[Localhost SOC dashboard]
    A --> U
    K --> U
    H --> U
```

The host collector polls completed export batches. Detection is an explicit operation against a review snapshot, not a continuously scheduled service. Event, alert and case databases remain separate; there is no atomic transaction spanning all three stores.

### Windows Sysmon and Linux journal ingestion

**Windows:** the PowerShell 5.1 exporter reads genuine Event ID 1 records from
`Microsoft-Windows-Sysmon/Operational`. EventRecordID, original account/path checks and
checkpoint anchors protect incremental continuity. A first deliberate run selects a bounded
recent batch; later runs select new records. It preserves EventID, Computer, TimeCreated and
Message. The parser accepts arrays or a single event and validates `EventID`, `EventId` and
`Id` aliases; conflicting, missing or unsupported IDs are explicitly skipped, never guessed.

**Linux:** the Python exporter reads relevant SSH, sudo and PAM operations from journals
accessible to its established execution identity. It preserves original journal JSON and
fields including `__CURSOR`, `_HOSTNAME`, `_SYSTEMD_UNIT`, `SYSLOG_IDENTIFIER`, `MESSAGE`,
`_BOOT_ID` and timestamps when present. Cursor/machine/anchor checks fail visibly on
continuity problems; journal rotation or invalidation is not treated as permission to reset.
All-accessible scope does not imply recovery of every previously omitted historical event.

**Delivery:** both exporters publish unique batch names via temporary files and same-filesystem
rename. The host ignores incomplete `.tmp` files and checks stability before importing JSON.
Windows and Linux have separate source routing and successful-batch receipts. Malformed or
failed batches stay available for retry; the collector never deletes or rewrites incoming
originals. The Linux subdirectory is configured explicitly rather than interpreted as Sysmon.

### Normalisation, stable identity and replay protection

| Stage | Concrete implementation | Forensic boundary |
|---|---|---|
| Windows fields | Image, CommandLine, ParentImage, ProcessGuid, ProcessId, User and UtcTime parsed from Message; Computer preserved from source | Original Message retained; missing fields remain null |
| Windows time | PowerShell `/Date(milliseconds)/` and supported ISO input normalised to UTC; storage selects UtcTime, falling back to TimeCreated | Invalid timestamps produce explicit warnings; original source JSON is retained |
| Linux event | Source, hostname, UTC time, category, message, cursor and original JSON | Normalised values are regenerated/checked against original JSON on import |
| Windows fingerprint | SHA256 of canonical normalised source content, excluding derived Warnings | Not ProcessId alone, not timestamp alone; stable source changes can change identity |
| Linux fingerprint | SHA256 of source + machine + hostname + boot + cursor identity | Same cursor in different boot/endpoint scope is distinct; changed content under the same identity is rejected |
| Event storage | Separate `events`/`linux_events` tables, UNIQUE fingerprints, parameterised SQL and batch transactions | Invalid imports roll back; no fabricated endpoint or username |
| Batch receipts | Separate Windows/Linux path-and-content-hash receipts | Successfully processed unchanged files skip across collector restarts |
| Detection replay | Persistent finding fingerprints and original evidence snapshots | Existing analyst decisions stay intact; repeats become duplicate observations |

SQLite backup-API review copies separate investigations from live collection. The collector
holds one nonblocking OS lock per resolved database path; SQLite transaction locking is a
separate control. A launcher/worker process pair can be one collector, and a leftover lock
filename is not proof of live ownership. Source fingerprints prove consistency, not source
authenticity. None of the demonstration commands below points to a genuine runtime store.

### Technology stack

| Technology | Role in AEGIS |
| --- | --- |
| Python 3.12 | Parsing, detection, correlation, investigation services, dashboard backend and testing |
| SQLite | Local persistent storage, uniqueness constraints, integrity checks and backup snapshots |
| Sysmon | Windows process-creation telemetry (Event ID 1) |
| PowerShell | Windows evidence export and operational verification |
| Linux journald / Python | SSH, sudo and PAM collection with cursor-based checkpointing |
| VirtualBox | Isolated Windows and Kali Linux laboratory machines and shared folders |
| HTML / CSS / JavaScript | Interactive local dashboard |
| MITRE ATT&CK | Technique references for applicable detection rules |
| Nmap / tcpdump | Separate authorised network discovery and packet-analysis exercises |
| Git / GitHub | Version control, review, release preparation and verified standard-runner CI |

## Seven development phases and deliverables

| Phase | Delivered | Local passing test milestone |
| --- | --- | ---: |
| 1 — Foundation | Windows/Linux exporters, parsing, normalisation, persistence, checkpoints, locking and deduplication | 170 |
| 2 — Detection engineering | Modular rules, configurable thresholds, explainable scoring and ATT&CK mapping | 339 (combined 2–3) |
| 3 — Alerting and correlation | Persistent alerts, time-window correlation, lifecycle history and idempotent replay | 339 (combined 2–3) |
| 4 — Investigation and hunting | Case management, bookmarks, analyst entries, timelines, IOC matching and reports | 419 |
| 5 — Dashboard | Seven localhost workspaces and reusable backend adapters | 472 |
| 6 — Operational validation | Genuine VM telemetry, positive/negative controls, two closed investigations, network practicals and integrity review | 472 |
| 7 — Portfolio engineering | Privacy safeguards, MIT licensing, architecture documentation, case studies, reviewed screenshots, public CI and v0.1.0 release | 486 |

These milestones are successive regression suite totals, not additive counts.

## Detection engineering and correlation

AEGIS contains 11 implemented rules (eight base/sequence rules and three correlation rules). All have synthetic regression coverage; four have genuine alert evidence. Rules generate leads, not automatic conclusions about malicious intent. Risk scores are explainable rule scores, not probabilities of compromise.

| Rule with genuine evidence | Finding | Score / severity | ATT&CK |
| --- | --- | --- | --- |
| WIN-PS-001 | PowerShell with combined suspicious indicators | 50 / Medium | T1059.001 — PowerShell |
| LIN-AUTH-001 | Linux authentication failure observation | 5 / Informational | No technique asserted |
| LIN-AUTH-002 | Repeated primary Linux authentication failure records | 45 / Medium | T1110.001 — Password Guessing |
| CORR-AUTH-001 | Authentication failures followed by SSH success | 70 / High | T1110.001, T1021.004 — SSH |

The complete catalogue below covers all eleven rules; the [coverage matrix](docs/rule-coverage.md) supplies additional implementation references. The two-failure / 300-second review threshold was chosen for controlled lab validation; it is not a recommended production threshold.

### Complete implemented 11-rule catalogue

The table follows the actual rule evaluators, not a generic ATT&CK wishlist. The code pins
its catalogue to Enterprise v19.0. Base score is not always the final score: named factors
can add points, bounded by the risk model. MITRE associations describe observed behaviour,
not proven intent, execution success or a confirmed intrusion.

| Rule | Actual trigger / default policy | Base score | Actual ATT&CK mapping | Genuine positive evidence |
|---|---|---:|---|---|
| WIN-PS-001 | Valid UTF-16LE encoding plus hidden/bypass flag, or URL + download primitive + expression execution | 40 | T1059.001 PowerShell | Yes: authorised encoded/hidden exercise, final risk 50 |
| WIN-LOG-001 | Observed wevtutil clear-log or supported PowerShell event-log removal command | 75 | T1685.005 Clear Windows Event Logs | Synthetic coverage |
| WIN-RECOVERY-001 | Quiet bulk shadow-copy deletion request or disabling Windows recovery | 80 | T1490 Inhibit System Recovery | Synthetic coverage |
| WIN-PROC-001 | Office parent spawning PowerShell/cmd with encoding or download/execution indicators | 60 | T1059.001 for PowerShell; T1059.003 for cmd | Synthetic coverage |
| LIN-AUTH-001 | One parsed Linux authentication-failure record | 5 | None: a failure alone does not justify an attack technique | Yes: informational failure observations |
| LIN-AUTH-002 | Five failures in 300s by default; endpoint/account/service/source grouping | 45 | T1110.001 only for primary SSH password failures; otherwise none | Yes: explicit review tuning 2/300s |
| LIN-SUDO-001 | Root-targeted sudo COMMAND: remote content piped to shell, auditd stop/disable/mask, or setuid/setgid permission change | 65 | Conditional T1059.004, T1685.004, T1548.001 respectively | Synthetic coverage; ordinary genuine sudo is a negative control |
| LIN-SSH-001 | Accepted SSH matching configured denied network or sensitive account outside configured trusted networks | 45 | T1021.004 SSH | Synthetic coverage; ordinary accepted SSH alone is not suspicious |
| CORR-AUTH-001 | Three primary SSH failures strictly before success within 300s by default | 70 | T1021.004; adds T1110.001 when all contributing failures are password failures | Yes: explicit review tuning 2/300s |
| CORR-ENDPOINT-001 | Distinct independently evidenced base detections on one endpoint/account within 600s | 60 | Union of actual contributing technique mappings; no fixed extra technique | Synthetic coverage |
| CORR-ACCOUNT-001 | Related base detections for one explicit account identity across distinct endpoints within 900s | 60 | Union of actual contributing mappings; not automatic lateral-movement attribution | Synthetic coverage |

Ordinary `Get-Date`, benign sudo and policy-compliant SSH are not automatically malicious.
Rules can be enabled/disabled and scores, supported thresholds and windows tuned through
validated JSON. Scoped suppressions require rule IDs, a reason and at least one explicit
matcher; optional UTC expiry keeps tuning reviewable. Cross-source account aliases must be
explicitly configured. Malformed input and missing identities/times are not filled in.

Correlations use source UTC, deterministic evidence identities and bounded windows. Only
base detections with qualifying risk/identity contribute to related-activity correlations;
correlation findings never recursively amplify one another. Evidence for the same source
event is not counted as two independently observed behaviours. Detection execution records
statistics, notices, finding counts and replay history; it never executes captured commands.

## Seven analyst workspaces

| Workspace | Analyst workflow |
| --- | --- |
| SOC Overview | Review event volumes, findings and case workload |
| Alert Management | Inspect source evidence, risk factors and lifecycle decisions |
| Incident Investigation | Create cases, link alerts, bookmark evidence and record findings |
| Threat Hunting | Filter source events by relevant attributes and time range |
| IOC Intelligence | Maintain and match local indicators against available events |
| Rules & ATT&CK | Inspect implemented detection logic and technique coverage |
| System Health | Inspect review-store integrity and duplicate/replay information |

### Threat hunting, IOC intelligence and analyst workflow

Hunting searches Windows and Linux sources by endpoint, account, observed IP, process,
literal command text, attributed file-hash text, source fingerprint, event type and time.
Filters are typed, bounded and paginated; UTC ranges are `[since, until)` with an explicit
ISO 8601 offset. A source fingerprint is not an executable-file hash. Missing source fields
remain unknown. Hunting reads source evidence; it cannot edit the original event.

Local IOC imports support IPs, domains and file hashes with provenance, confidence and
optional expiry. Matching happens locally without a paid API or external transmission.
An indicator string observed in a command is not proof of network contact, execution or
compromise. Conflicting provenance cannot silently overwrite an existing indicator.

Cases have stable identifiers, ownership, severity/priority, status, classification and
resolution. Analysts link multiple alerts, bookmark source evidence and append hypotheses,
notes, findings and recommendations. Timelines combine Windows/Linux evidence, alerts and
analyst actions chronologically while preserving source UTC and fingerprints. Version checks
reject stale concurrent edits. True positive, false positive, benign positive and inconclusive
are distinct outcomes. Resolution requires findings and documented reasoning; closing a case
does not automatically resolve every alert. Markdown/JSON reports separate observed evidence
from analyst conclusions and retain link-time alert snapshots.

## Genuine investigations

Both investigations below were controlled, authorised laboratory exercises using genuine collected telemetry. Both were closed as **benign positive**: the detection was valid, but the reviewed activity was authorised. No unauthorised compromise was established.

### Case 1 — Suspicious PowerShell execution

**Medium / P3 · WIN-PS-001 · T1059.001 · Closed**

The rule identified encoded PowerShell with an additional evasion indicator. I reviewed original Sysmon process evidence, parent/child context and command intent. The encoded payload was decoded as text and matched a harmless authorised exercise marker. Ordinary PowerShell and sudo activity were reviewed as negative controls. The investigation demonstrated why suspicious execution flags alone do not establish an attack.

![PowerShell alert risk factors and ATT&CK mapping](docs/portfolio/assets/screenshots/powershell-risk.png)

*Explainable risk: 40 base points plus 10 for combined indicators, yielding Medium 50.*

| Analyst reasoning | Case closure |
| --- | --- |
| ![PowerShell hypothesis finding and recommendation](docs/portfolio/assets/screenshots/powershell-assessments.png) | ![PowerShell closed benign positive case](docs/portfolio/assets/screenshots/powershell-case-closed.png) |
| Notes, hypotheses, findings and recommendations preserve reasoning. | Closed case version 11 with a documented benign-positive conclusion. |

The original alert eventually reached resolved version 5. [Full PowerShell case study](docs/portfolio/case-studies/authorised-powershell.md).

### Case 2 — SSH failures followed by successful authentication

**High / P2 · LIN-AUTH-002 + CORR-AUTH-001 · Closed**

Two primary password-failure records were followed by a successful SSH authentication within **13.77 seconds**. A related PAM failure observation was not counted as another independent attempt. The correlation was validated against genuine source evidence, including the shared account, endpoint and source context.

```mermaid
flowchart LR
    P[PAM companion observation] -. excluded from attempt count .-> F1[Primary failure 1]
    F1 --> F2[Primary failure 2]
    F2 --> S[Successful SSH authentication]
    F2 --> R[Repeated-failure alert: Medium 45]
    S --> C[Failure-to-success correlation: High 70]
    C --> A[Analyst review: authorised activity]
    A --> B[Closed benign positive]
```

| Repeated-failure detection | Correlation |
| --- | --- |
| ![Repeated SSH failures excluding PAM companions](docs/portfolio/assets/screenshots/ssh-repeated-failures.png) | ![SSH failure-to-success correlation](docs/portfolio/assets/screenshots/ssh-correlation-risk.png) |

![Original redacted journal records supporting two failures and one success](docs/portfolio/assets/screenshots/ssh-primary-evidence.png)

*Source evidence retains UTC timestamps. Display order is not chronological. Private values are masked.*

| Case closure | Versioned alert lifecycle |
| --- | --- |
| ![Historical SSH case closure](docs/portfolio/assets/screenshots/ssh-case-closed.png) | ![SSH alert resolution history](docs/portfolio/assets/screenshots/ssh-alert-lifecycle.png) |
| Capture shows version 15 with ownership pending; final accepted case version 22 has assigned ownership. | Correlation alert resolved at version 5; previous transitions remain visible. |

Removing either primary failure prevented both threshold findings in validation. All five authentication alerts were resolved. [Full SSH case study](docs/portfolio/case-studies/ssh-authentication.md).

## Engineering challenges and bug fixes

The project involved debugging the collection pipeline and strengthening evidence handling, not just building a dashboard.

| Bug | Documented root cause | Correction and continuity safeguards | Verification method |
|---|---|---|---|
| BUG-001 — PAM false positives | Broad PAM/pam-module matching admitted systemd startup `+PAM` capabilities and unrelated mentions as authentication | Require actual PAM operation/authentication context with precise source/message selection; genuine session open/close and failure still classify. Preserve original records and the known historical false positive; retain filter version and fingerprints | Tests first reproduced the false positive, then checked session open/close, failures, sudo/SSH, malformed fields and older batches. Isolated fixture regressions plus read-only deployed classification probes verified rejection |
| BUG-002 — runtime paths | Database CLI and collector had different stale/project/account-dependent defaults | Share the host runtime default through runtime.py; retain explicit `--db` for isolated stores. `--require-existing-db`, mode=rw/no-create startup, integrity/table guards stop accidental empty production baselines | Temporary database tests verify defaults, overrides, account independence, missing/empty database refusal, existing Linux receipt tables and read-only count/recent queries. No migration or schema/fingerprint change |
| BUG-003 — collector exclusivity | Documentation asked operators to avoid overlap but the old collector had no process lock | Hold nonblocking OS lock before DB access/scanning: Windows byte-range locking or POSIX flock on the resolved per-database lock path. Closing the handle releases ownership; never delete the lock to force entry | Real isolated subprocess tests cover contention, release, exceptions, aliases, independent stores and Ctrl+C. Controlled cutover verified one live ownership tree; launcher + child is one instance, not two |
| BUG-004 — journal identity/permissions | sudo changed home-relative default selection and made the established cursor root-owned, risking a different baseline | Require explicit checkpoint path; production `--require-checkpoint`; check effective UID, reject symlinks and unsafe writable modes, preserve owner/mode on atomic replacement. No automatic chown, reset or elevation | Isolated explicit-path/no-reset/UID/mode/symlink/replacement tests; POSIX policy mocked on Windows. Actual guest permissions and mounted-filesystem behaviour remain platform-specific operational checks |
| BUG-005 — deployed version drift | Home-directory and shared-folder exporter/helper copies disagreed, so executing a different copy could invalidate assumptions | Clean-commit release manifest with SHA256, verified exporter/helper pair, shared checkpoint lock, backups, synthetic probes and read-only exact-anchor diagnosis before/after promotion. Rename each file atomically; pair promotion is not one filesystem transaction | Isolated hash/tamper/traversal/overwrite tests, active exporter contention, partial promotion recovery, failed diagnosis and code-only rollback. Checkpoint bytes/identity stay unchanged; hashes establish consistency, not trusted authorship |
| BUG-006 — missing sudo scope | `journalctl --system` selected system-only records while genuine sudo was visible in the complete accessible journal; classification probes alone did not reveal that scope gap | Read all-accessible journals for export, anchors and diagnostics. Accept an exact legacy system-scope anchor, preserve machine identity/cursor/fingerprints and record the scope transition; resume strictly after the existing cursor | Real evidence comparison established the scope mismatch. Isolated scope/anchor/machine/invalid JSON/publication/replay tests and live read-only diagnosis verified compatibility. Pre-cursor coverage stays unassessed; no silent rewind or historical recovery claim |

The full suite passed after implementation. Phase 6 also verified runtime paths, locking, shared release hashes and current PAM classification. Some guest-specific checks were not independently repeated during final host verification; historical pre-cursor journal coverage remains unassessed.

### Hosted Windows CI: short and expanded paths

The first public Windows run exposed two **test assertion** failures: temporary paths used
the runner's 8.3 alias while application/PowerShell output used its expanded canonical path.
The expected source-database locator and task checkpoint path now use `Path.resolve()`.
This preserves exact filesystem identity checks rather than skipping the tests or weakening
checkpoint verification. No runtime, source fingerprint or exporter code changed. The failed
run remains visible; the corrected matrix and exact v0.1.0 commit both passed. Ubuntu's
13 skips are existing Windows PowerShell harness tests, not hidden failures.

### Evidence integrity lessons

- **Duplicate prevention:** stable fingerprints and unique constraints prevent repeated records; batch receipts track completed ingestion. Detection replay recognises existing findings rather than resetting analyst decisions.
- **Authentication counting:** a PAM companion record and its primary SSH failure are not necessarily separate attempts. Sequence rules exclude the companion records.
- **Historical snapshots:** linking an alert captures its state at that time. A later resolution does not silently rewrite the case's original evidence; current-disposition supplements show the newer state.
- **Audit correction:** an incorrect PowerShell reference in a Linux alert note was clarified in a separate acceptance addendum rather than editing the original history or reopening a case.
- **Case integrity:** case audit hash chains and versioned alert lifecycle records provide consistency checks. They do not constitute signed identity or proof of source authenticity.

![Historical review database integrity and duplicate checks](docs/portfolio/assets/screenshots/genuine-system-health.png)

*Historical review-store integrity and replay checks; this is not a live collector heartbeat.*

## Testing and fixtures

The project uses Python's `unittest` suite and isolated synthetic fixtures to validate behaviour without modifying genuine telemetry. Fixtures are controlled test inputs with expected results, not evidence of real attacks.

| Test area | Behaviour exercised |
| --- | --- |
| Ingestion | Windows/Linux parsing, normalisation, source identity and malformed input handling |
| Storage | Stable fingerprints, unique constraints, batch replay and collector locking |
| Detection | Positive and negative rule examples, configurable thresholds and risk factors |
| Correlation | Time-window relationships, authentication companion exclusion and deduplication |
| Alert lifecycle | Persistent transitions, version checks and replay preserving analyst decisions |
| Investigations | Case workflows, evidence links, bookmarks, timelines, IOC matching and report consistency |
| Dashboard | Local API and UI-related workflows and security boundaries |
| Publication | Private-file exclusions and exact-file screenshot allowlist checks |

### Actual fixtures and safe harnesses in the repository

| Real fixture or harness file | Purpose and concrete examples | Isolation boundary |
|---|---|---|
| `backend/tests/fixtures/synthetic_journal_auth.json` | 9 named journal-shape cases: `_COMM=sudo`, SYSLOG_IDENTIFIER, SSH service/PAM fields, accepted SSH, kernel noise, listening and service-start exclusions | Explicit SYNTHETIC notice; invented cursors/identities, not exported host data |
| `backend/tests/detection_fixtures.py` | Builds Windows/Linux common events with controlled UTC offsets, synthetic source fingerprints and documentation-range IPs | Generates deterministic source records in memory; never queries journald or the runtime DB |
| `backend/tests/investigation_fixtures.py` | Creates a synthetic source/alert/case environment, links evidence and exercises versioned case workflows | TemporaryDirectory owns all test databases; explicit synthetic labels |
| `backend/app/exercise.py` | Seeds the runnable 14-event demonstration and rule tuning, not genuine evidence | Refuses existing/protected paths; fixture command text is stored, never executed |
| `backend/tests/test_parser.py` and `test_database.py` | Inline synthetic PowerShell exports, alias IDs, timestamps, optional fields, duplicate and rollback inputs | No raw security evidence is edited; SQLite state is temporary |
| `backend/tests/exporter_harness.ps1` and `task_harness.ps1` | Mock event access and prepare scheduled-task XML to check continuity and configuration | No genuine event acquisition or scheduled-task registration |
| `backend/tests/dashboard_ui_harness.js` | Exercises client behaviour through a development-only Node harness | Optional test tooling, not a Python runtime or frontend package dependency |
| `backend/tests/test_publication_safety.py` | Uses private-shaped filenames, exact screenshot exceptions and PNG/hash metadata checks | Temporary synthetic Git repositories; checks the real ignore policy without changing operational data |

Tests cover positive, negative, malformed, missing-field and boundary cases; UTC windows,
repeated imports, replay, source isolation, optimistic concurrency and evidence tampering.
Fixtures deliberately exercise suspicious command *strings* without running attacks. No
package installation, real journal scan or privileged task deployment is required to test
the application. Windows-only harness skips are explicitly reported on Ubuntu.

### Reproducible synthetic demonstration

| Expected result | Value |
| --- | ---: |
| Synthetic events | 14 |
| Windows / Linux | 5 / 9 |
| Initial alerts | 20 |
| Cases | 1 |
| IOCs | 2 |
| Replay new alerts | 0 |
| Replay duplicates recognised | 20 |

The v0.1.0 hosted matrix actually ran **486 tests on each platform**: Windows **486 passed,
0 skipped, 57.205s**; Ubuntu **473 passed, 13 skipped, 7.362s**; no final failures/errors.
[Exact run and logs](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/runs/49180341777)
identify the tested release commit. Historical development counts above are not additive.
The 2,777 genuine records are a separate accepted dataset, never the demonstration seed.

## Network security practicals

I also performed authorised discovery and traffic analysis within the isolated lab. These were separate practical exercises, not an integrated packet-detection feature of AEGIS.

| Nmap service discovery | TCP handshake analysis |
| --- | --- |
| ![Redacted Nmap lab service review](docs/portfolio/assets/screenshots/nmap-service-review.png) | ![Redacted tcpdump handshake and SSH banner](docs/portfolio/assets/screenshots/tcp-handshake.png) |
| Identified two lab hosts and reviewed SSH service exposure. | Identified SYN, SYN-ACK, ACK and SSH banner exchange. |

The screenshots support the operator-performed practicals. Raw scan files and PCAP artifacts were not supplied; the handshake screenshot alone does not establish authenticated access.

## Run a safe demonstration

The runtime uses Python's standard library. Python 3.12 was used for validation. The synthetic demonstration does not require Sysmon, VirtualBox, a Kali VM or original security data. Those platforms are needed only for the relevant genuine collection workflows.

### Windows — PowerShell, from a new source checkout

```powershell
git clone https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab.git
cd AEGIS-CyberSOC-Lab
python --version  # Use Python 3.12
python -m venv .venv
$py = (Resolve-Path .venv/Scripts/python.exe).Path
& $py -B -m unittest discover -s backend/tests -v
$demo = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises/recruiter-' + [guid]::NewGuid().ToString('N'))
& $py -B -m backend.app.dashboard --exercise-dir $demo --init-exercise --port 8780
```

### Linux — Terminal, synthetic application workflow

```bash
git clone https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab.git
cd AEGIS-CyberSOC-Lab
python3 --version  # Use Python 3.12 with venv support
python3 -m venv .venv
.venv/bin/python -B -m unittest discover -s backend/tests -v
demo=$(mktemp -d)/aegis-demo
.venv/bin/python -B -m backend.app.dashboard --exercise-dir "$demo" --init-exercise --port 8780
```

No `pip install`, npm install, paid API or private data is needed. Open
**http://127.0.0.1:8780/**. Startup prints a loopback URL and the workspace must say
**SYNTHETIC**: 14 events (5 Windows/9 Linux), 20 alerts, one case, two IOCs and eleven rules.
Initialisation also runs a replay: zero extra alerts, twenty recognised duplicate findings.
The terminal remains occupied while this foreground server runs. Ctrl+C stops **only this
demo**. Use an unused port; never stop a genuine dashboard to free one. Linux validation
covers the synthetic application, not Windows exporter deployment.

To restart the same synthetic workspace, omit `--init-exercise`:

```powershell
& $py -B -m backend.app.dashboard --exercise-dir $demo --port 8780
```

```bash
.venv/bin/python -B -m backend.app.dashboard --exercise-dir "$demo" --port 8780
```

The variables refer to the same terminal session; in a new terminal pass your saved synthetic
workspace path explicitly. Initialise a fresh path only once. Do not point demos at genuine
runtime/review stores or use exporter/deployment commands just to try the interface.

**Five-minute analyst walkthrough:** review overview counts; inspect an alert's original
source, named risk factors and mapping; open the seeded case; distinguish observation from
hypothesis; run a read-only Linux hunt; inspect local IOC observations; explain replay and
why a match is not proof of compromise. Questions for discussion: which record supports the
finding, which facts are missing, what negative control helps, and when is escalation justified?

**Troubleshooting:** choose another unused port if bound; use the source root if imports
fail; verify Python 3.12 and the virtual-environment interpreter; retain the same workspace
on restart; treat reported platform skips honestly. No test fixture command is executed.
The [quickstart](docs/getting-started.md) and [five-minute guide](docs/recruiter-demo.md)
supplement these complete commands; they are not required to find the launch procedure.

## Repository structure

```text
AEGIS-CyberSOC-Lab/
├── backend/                 Application and automated tests
├── config/                  Detection configuration
├── scripts/                 Windows and Linux collection tooling
├── docs/                    Architecture, operations and portfolio evidence
├── .github/workflows/       Prepared CI workflows
├── README.md                Project showcase
├── LICENSE                  MIT license for authorised original code
└── SECURITY.md              Security reporting guidance
```

Browse the [application and tests](backend/), [configuration](config/), [collection scripts](scripts/) and [documentation](docs/) for implementation details.

## Security boundaries and future improvements

| Current limitation | Potential future improvement |
| --- | --- |
| Explicit offline detection execution | Continuous scheduling and notification pipeline |
| Loopback-only dashboard, no enterprise RBAC or TLS | Authenticated deployment and transport security |
| Local SQLite review stores | Scale testing, retention strategy and availability engineering |
| Frozen snapshots, separate databases | Better cross-store consistency and current-state reporting |
| No automated containment | Carefully authorised response workflows |
| Limited genuine rule coverage | Expand controlled validation without destructive live tests |
| No raw packet ingestion | Separately scoped network telemetry integration |

This is a laboratory project, not a claim of enterprise production readiness. Original telemetry, private reports and screenshots remain outside public Git. The displayed images are reviewed redacted derivatives, with separate checksums and preserved historical states. See the [evidence catalogue](docs/portfolio/evidence-catalogue.md).

## Skills and personal contributions

I personally performed the authorised VM setup and practical workflows, collected and examined Windows/Linux telemetry, reviewed detection evidence, carried out threat hunts, documented analyst reasoning, resolved alerts and closed cases, and performed Nmap/tcpdump exercises. AI assisted source implementation and documentation. I used test results, source evidence, screenshots and verification reports to review the work rather than treating generated output as proof by itself.

The project demonstrates SOC triage, endpoint and authentication analysis, detection engineering, ATT&CK mapping, evidence preservation, Python/SQL fundamentals, Linux/Windows administration, network analysis, debugging, Git and reproducible testing.

## Supporting documentation

| Resource | Content |
| --- | --- |
| [Technical report](docs/technical-report.md) | Detailed engineering and validation narrative |
| [Architecture diagrams](docs/architecture-overview.md) | Full architecture and workflows |
| [Rule coverage](docs/rule-coverage.md) | All implemented rules and evidence coverage |
| [Phase 6 validation](docs/portfolio/phase6-validation.md) | Laboratory acceptance scope and limitations |
| [Case studies](docs/portfolio/case-studies/) | Detailed genuine investigations |
| [Evidence catalogue](docs/portfolio/evidence-catalogue.md) | Redacted screenshot provenance and checksums |
| [Operating guidance](docs/operations/current-guidance.md) | Current safe operational boundaries |
| [Historical engineering](docs/history/README.md) | Dated development checkpoints |
| [Dependencies](DEPENDENCIES.md) / [Security](SECURITY.md) | Prerequisites and security reporting |
| [CI](docs/ci.md) | Workflow preparation and cost gates |

---

**Swayam** · [GitHub profile](https://github.com/S4mmy1604) · [MIT License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)

*AEGIS CyberSOC Lab — Detect. Correlate. Investigate. Defend.*
