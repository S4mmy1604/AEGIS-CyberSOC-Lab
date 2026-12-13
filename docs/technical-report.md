# AEGIS CyberSOC Lab ? Technical project report

Author: Swayam ? Detect. Correlate. Investigate. Defend.

## 1. Executive summary

AEGIS CyberSOC Lab (Automated Event Gathering and Investigation System) is a standard-library Python SOC laboratory by Swayam. It connects Windows/Linux source collection to explainable detection, local alert correlation and analyst investigations. Phase 6 passed laboratory operational acceptance; this is not enterprise production certification.

## 2. Objectives and scope

Demonstrate SOC L1/L2 triage, junior detection engineering, evidence handling and reproducible testing. The system is file-based and local. It does not provide an enterprise SIEM, endpoint containment or remote authenticated access. AI assisted implementation/documentation; the user personally performed the authorised VM and analyst exercises.

## 3. Laboratory environment and topology

A Windows host runs SQLite, the collector and loopback dashboards. Windows and Kali VMs deliver completed JSON through existing VirtualBox shared folders. Private endpoint/account identifiers are withheld. See [ten architecture diagrams](architecture-overview.md). Nmap and tcpdump are practical-learning tools, not application dependencies.

## 4. Architecture and data flow

Exporters publish unique closed batches through temporary files and rename. The host routes Windows and Linux separately, normalises original evidence and inserts transactionally. Consistent review copies feed offline detections. Separate alert/case stores serve investigations and the dashboard; source evidence remains read-only to these consumers.

## 5. Windows Sysmon collection

The existing Windows PowerShell exporter selects genuine Sysmon Event ID 1 from the Operational channel. EventRecordID checkpointing and anchor verification protect incremental continuity. It retains EventID, Computer, TimeCreated and Message. Run only under the established authorised account; do not bypass execution policy or invent a replacement checkpoint.

## 6. Linux journald collection

The Python exporter selects sudo, SSH and precise PAM operation messages from all journals accessible to its established account. Local cursor, machine/anchor checks, explicit checkpoint identity and successful-publication ordering protect continuity. All-accessible is not a claim that every historical source was covered.

## 7. Normalisation, fingerprints and SQLite

PowerShell arrays/single records and timestamps are normalised while original messages remain. Linux retains original journal JSON and cursor identity. Windows and Linux use distinct tables and stable fingerprint algorithms. UNIQUE constraints and parameterised transactions prevent repeat storage; hashes establish consistency rather than authenticity.

## 8. Collector locking and replay

One OS lock is held per resolved database path. Launcher/worker processes can represent one collector. Successful batch receipts persist independently for both sources. Failed imports remain retryable; incoming originals are never renamed or deleted. Never delete the lock file to force a second process.

## 9. Detection engineering

Eleven configurable rules support positive/negative tests, bounded thresholds, enable controls and scoped suppression. Four rule IDs have genuine alert evidence; all eleven have synthetic regression coverage. Ordinary administration is not automatically malicious. Exact source text parsing has language/application-format limitations.

## 10. MITRE ATT&CK

Mappings are pinned to the existing Enterprise v19.0 catalogue. PowerShell maps T1059.001; genuine password-failure sequences conditionally map T1110.001; SSH correlation also maps T1021.004. Related-activity correlations inherit actual contributing mappings, not the entire possible catalogue. [Coverage table](rule-coverage.md) and [notices](../THIRD_PARTY_NOTICES.md) apply.

## 11. Risk and correlation

Risk is the sum of named rule/context points, capped to the supported range, not compromise probability. Time windows use UTC source timestamps and explicit endpoint/account/source identity. The authorised SSH review used two failures in 300 seconds; defaults are higher. PAM companions do not increment primary SSH-attempt counts.

## 12. Alert lifecycle

Alerts have persistent fingerprints, evidence and execution references. Versioned transitions record actor/note/time and reject stale updates. Replay records duplicate observations without reopening resolved alerts. Numeric alert IDs are scoped to their separate databases. A case closure does not automatically resolve linked alerts.

## 13. Threat hunting

Analysts search verified source records by endpoint/account/IP/process/command/hash/type/time with typed filters and pagination. Source evidence stays read-only. Queries and input are bounded; missing identities/timestamps remain unknown. Entity overlap is an investigative lead, not causal attribution.

## 14. IOC intelligence

Local IP/domain/hash indicators retain provenance, confidence and expiry. Matching reads source evidence locally; no paid API or external transmission is necessary. A string observation does not establish a network connection, execution or compromise. Imports require review and cannot silently replace conflicting provenance.

## 15. Incident investigations

Cases combine linked alerts, bookmarks, hypotheses, findings, recommendations, ownership and classifications. Both genuine investigations were closed benign_positive after confirming authorised exercises. Resolution requires a finding and documented conclusion; optimistic versions prevent lost edits. [Case studies](portfolio/case-studies/README.md) explain the decisions.

## 16. Evidence preservation and audit integrity

[Public evidence catalogue](portfolio/evidence-catalogue.md) records provenance and
publication derivative hashes. Private mappings retain original hashes, source aliases,
explicit crop/mask coordinates and individual review decisions. No original is modified.


Case audit entries form a verified SHA256 chain and preserve immutable snapshot membership. Alert histories are versioned relational records, not signed hash chains. Reports retain link-time snapshots even after later alert resolution. An incorrect authentication note was clarified through an additive acceptance document; originals were not rewritten.

## 17. Dashboard

![Genuine historical SOC review overview](portfolio/assets/screenshots/genuine-soc-overview.png)

*Earlier 2,698-event snapshot; not the later 2,777-record acceptance total.*

![Synthetic demonstration overview](portfolio/assets/screenshots/synthetic-demo-overview.png)

*Separate SYNTHETIC exercise: 14 source events, 20 alerts. Not genuine attack evidence.*

![Synthetic workspace rule catalogue](portfolio/assets/screenshots/synthetic-rule-catalogue.png)

*Rule metadata in a synthetic workspace: 11 implemented rules, four with genuine
alert evidence elsewhere; the catalogue does not prove 11 genuine validations.*


Seven modules cover overview, alerts, investigations, hunting, IOC intelligence, rules and health. Loopback HTTP uses Host/Origin/session/CSRF controls and safe text rendering. These controls are not authentication/RBAC. Separate store reads are not one atomic transaction; source age is not a collector heartbeat.

## 18. Testing

The preserved 484-test baseline includes 472 prior regressions and 12 publication-policy tests. Two additional checks now cover exact screenshot allowlisting and derivative checksum/metadata consistency. Tests use synthetic fixtures, temporary stores, mocked exporter/task harnesses and ephemeral loopback servers. Linux CI skips Windows-specific cases honestly. The screenshot candidate passed all 486 tests in 30.263 seconds with zero failures, errors or skips on Windows/Python 3.12.3. Hosted CI is prepared but has not run; no success badge is claimed.

## 19. Genuine operational validation

The accepted dataset contains 2,777 collected source records: 2,374 Windows and 403 Linux. Six genuine alerts were resolved; two cases closed benign_positive. There are 33 case audit records, 20 alert-history rows, six bookmarks and ten entries. Duplicate event/alert groups are zero. One known legacy non-authentication record remains preserved.

## 20. Engineering challenges and bugs

Resolved engineering work addressed overly broad PAM classification, journal scope excluding sudo, runtime path consistency, collector exclusivity, Linux execution permissions and deployed-script consistency. Source history and dated bug reports preserve decisions. Pre-transition journal coverage remains unassessed; correcting future selection never justified deleting historical records.

## 21. Network discovery and packet analysis

The operator completed authorised Nmap discovery/service enumeration and tcpdump TCP-handshake analysis. All 93 supplied screenshots were individually reviewed; 17 redacted derivatives were selected. The network practicals now have screenshot support, but raw scan/PCAP artifacts were not supplied. No exercise was repeated.

![Operator Nmap discovery and service exposure review](portfolio/assets/screenshots/nmap-service-review.png)

*Two discovered lab hosts; SSH exposed on the reviewed VM. The screenshot crop omits
an additional localhost service comparison. Private IP/MAC details are masked.*

![Operator tcpdump TCP handshake review](portfolio/assets/screenshots/tcp-handshake.png)

*SYN, SYN-ACK, ACK and SSH banner exchange; screenshot support does not establish
successful authentication or independently verify raw capture bytes.*

## 22. Security limits

No enterprise authentication, TLS, production HA/rate limiting, retention policy or continuous detection scheduler is implemented. Actor text is attribution, not authenticated identity. Commands may match quoted benign content; missing or localised messages may be missed. Do not expose the dashboard, restore stale databases or reset checkpoints.

## 23. Future improvements

After separate approval: reviewed evidence derivatives, hosted CI confirmation, clearer lifecycle reporting and operational observability. Production features require a threat model, access control and deployment validation, not a change of marketing language. No Phase 7.8/7.9 work is included.

## 24. Skills demonstrated

Log interpretation, source normalisation, SQLite transactions, deduplication, checkpoint design, UTC correlation, detection tuning, negative controls, analyst triage, incident documentation, evidence integrity, privacy review and reproducibility. AI assistance is disclosed; personally performed analyst exercises are distinguished from generated code and synthetic tests.

## 25. Conclusion and references

The laboratory demonstrates an auditable collection-to-investigation workflow, including benign-positive judgment rather than unsupported compromise claims. Refer to [dependencies](../DEPENDENCIES.md), [architecture](architecture-overview.md), [rule catalogue](rule-catalogue.md), [Phase 6 summary](portfolio/phase6-validation.md), [security](../SECURITY.md) and source modules. Private originals and sealed acceptance packages are not public attachments.
