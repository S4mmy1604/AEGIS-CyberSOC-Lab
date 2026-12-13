# AEGIS CyberSOC Lab

[![Synthetic regression](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/workflows/tests.yml/badge.svg?branch=main&event=workflow_dispatch)](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/workflows/tests.yml)

![Original AEGIS wordmark](docs/portfolio/assets/aegis-wordmark.svg)

**Automated Event Gathering and Investigation System**  
Detect. Correlate. Investigate. Defend.

Author: Swayam | GitHub: S4mmy1604 | Repository: AEGIS-CyberSOC-Lab

A Python standard-library SOC laboratory demonstrating Windows/Linux ingestion,
explainable detections, authentication correlation and audited investigations.
Designed for SOC L1/L2, Cybersecurity Analyst and junior Detection Engineer readers.

## Navigate

- [Getting started](docs/getting-started.md)
- [Architecture diagrams](docs/architecture-overview.md)
- [Rules and validation coverage](docs/rule-coverage.md)
- [Public Phase 6 summary](docs/portfolio/phase6-validation.md)
- [Current operating boundaries](docs/operations/current-guidance.md)
- [Dependencies](DEPENDENCIES.md), [security](SECURITY.md), [contributing](CONTRIBUTING.md)
- [Historical engineering](docs/history/README.md)
- [Licence decision](docs/licensing/README.md)

## Verified laboratory results

2,777 genuine collected source records: 2,374 Windows and 403 Linux. Eleven rules
are implemented; four have genuine alert evidence. Seven dashboard modules,
six resolved alerts, two closed benign-positive cases, 33 case audit records,
20 alert lifecycle rows, six bookmarks and ten investigation entries were verified.
Duplicate fingerprint groups: zero. Phase 6 laboratory operational acceptance: PASS.
One historical non-authentication PAM false positive remains preserved.

The preserved Phase 7.2 baseline is 484 tests; the screenshot candidate passes **486 tests** after two additional publication-policy regressions. Hosted Windows and Ubuntu validation passed; the badge links to actual manual runs. Genuine evidence remains private; synthetic coverage is labelled.
Nmap/tcpdump practicals were operator-performed; reviewed redacted screenshots now support them. Raw scan and packet-capture artifacts were not supplied.

## Inside the laboratory

These are **reviewed redacted copies of genuine historical captures**, not recreated
screens or evidence of an unauthorised compromise. Crops, opaque masks and labelled
footers protect private identities. Click an image for readable full resolution.
The overview is the earlier **2,698-event PowerShell review snapshot**; the accepted
combined dataset later reached 2,777. Lifecycle versions shown are capture-time states.

[![Genuine SOC overview: Windows and Linux review sources](docs/portfolio/assets/screenshots/genuine-soc-overview.png)](docs/portfolio/assets/screenshots/genuine-soc-overview.png)

*SOC triage: cross-platform visibility, prioritisation and explicit local trust boundaries.*

| PowerShell triage | SSH failure-to-success correlation |
|---|---|
| [![WIN-PS-001 risk factors and ATT&CK mapping](docs/portfolio/assets/screenshots/powershell-risk.png)](docs/portfolio/assets/screenshots/powershell-risk.png) | [![CORR-AUTH-001 genuine authentication sequence](docs/portfolio/assets/screenshots/ssh-correlation-risk.png)](docs/portfolio/assets/screenshots/ssh-correlation-risk.png) |
| Explainable Medium 50 risk; encoding plus an evasion indicator requires context. | High 70 lead; two primary failures then success under explicit 2/300-second review tuning. |

<details>
<summary><strong>Explore the evidence workflow and operator network practicals (9 more images)</strong></summary>

| Repeated failures | Original authentication observations |
|---|---|
| [![LIN-AUTH-002 excludes PAM companions](docs/portfolio/assets/screenshots/ssh-repeated-failures.png)](docs/portfolio/assets/screenshots/ssh-repeated-failures.png) | [![Two primary SSH failures and accepted password record](docs/portfolio/assets/screenshots/ssh-primary-evidence.png)](docs/portfolio/assets/screenshots/ssh-primary-evidence.png) |
| Threshold reasoning excludes PAM companion records. | UTC times preserved; display order is not chronological. Private account/source values are masked. |

| Analyst reasoning | PowerShell case closure |
|---|---|
| [![Append-only hypothesis finding and recommendation](docs/portfolio/assets/screenshots/powershell-assessments.png)](docs/portfolio/assets/screenshots/powershell-assessments.png) | [![PowerShell closed benign-positive case version 11](docs/portfolio/assets/screenshots/powershell-case-closed.png)](docs/portfolio/assets/screenshots/powershell-case-closed.png) |
| Separate observations, hypothesis, findings and recommendations. | Valid detection of an authorised exercise; no compromise established. |

| SSH case closure | Alert lifecycle |
|---|---|
| [![Historical SSH case closed at version 15](docs/portfolio/assets/screenshots/ssh-case-closed.png)](docs/portfolio/assets/screenshots/ssh-case-closed.png) | [![Correlation alert history through final resolved version 5](docs/portfolio/assets/screenshots/ssh-alert-lifecycle.png)](docs/portfolio/assets/screenshots/ssh-alert-lifecycle.png) |
| Historical v15 still says owner pending; final accepted v22 has assigned ownership. | All transitions retained, including historical reopening; this integration made no lifecycle changes. |

| Integrity and replay visibility | Authorised service enumeration |
|---|---|
| [![Genuine historical integrity and zero duplicate alert groups](docs/portfolio/assets/screenshots/genuine-system-health.png)](docs/portfolio/assets/screenshots/genuine-system-health.png) | [![Operator Nmap discovery and SSH service review](docs/portfolio/assets/screenshots/nmap-service-review.png)](docs/portfolio/assets/screenshots/nmap-service-review.png) |
| Earlier review-store integrity and replay checks; not a collector heartbeat. | Screenshot-supported discovery of two hosts and review of SSH exposure; no raw scan file supplied. |

[![Operator tcpdump SYN SYN-ACK ACK and SSH banner exchange](docs/portfolio/assets/screenshots/tcp-handshake.png)](docs/portfolio/assets/screenshots/tcp-handshake.png)

*Packet interpretation: SYN, SYN-ACK, ACK and SSH banner exchange. Endpoint columns
are redacted. This screenshot does not independently verify a raw PCAP or establish
a successful authenticated session.*

</details>

[Evidence catalogue and derivative checksums](docs/portfolio/evidence-catalogue.md)
explain provenance, historical states and the two separately labelled synthetic images.

## Boundaries

Detection is an explicit offline CLI, not continuously scheduled by the collector.
The loopback dashboard has no enterprise authentication/RBAC or TLS. Findings
are investigation leads, not proof of compromise. Risk is not attack probability.
Case-linked alerts are immutable snapshots; current dispositions are separate.
No production readiness, automatic containment or complete historical coverage
is claimed. Original project code is MIT-licensed; applicable third-party notices remain separate. The repository is public following explicit owner approval. The v0.1.0 release is gated on successful hosted validation of its final commit.

## Portfolio and reproducibility

- [Technical project report](docs/technical-report.md)
- [PowerShell case study](docs/portfolio/case-studies/authorised-powershell.md)
- [SSH correlation case study](docs/portfolio/case-studies/ssh-authentication.md)
- [Public evidence catalogue](docs/portfolio/evidence-catalogue.md)
- [Five-minute synthetic demo](docs/recruiter-demo.md)
- [Prepared CI and cost gates](docs/ci.md)
- [Public release setup and owner checklist](docs/publication/public-release.md)

AI assisted source implementation and documentation; Swayam personally performed
the authorised VM, network-practical and analyst exercises. Hosted CI results distinguish Windows execution from Ubuntu platform skips; no
unreviewed screenshot evidence is claimed.

[Phase 7.7 publication acceptance](docs/publication/phase7-7-acceptance.md).
