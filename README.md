# AEGIS CyberSOC Lab

![Original AEGIS wordmark](docs/portfolio/assets/aegis-wordmark.svg)

**Automated Event Gathering and Investigation System**  
Detect. Correlate. Investigate. Defend.

Author: Swayam ? GitHub: S4mmy1604 ? Proposed repository: AEGIS-CyberSOC-Lab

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

The Phase 7.2 regression baseline is 484 passing tests. No CI/build badge is
claimed. Genuine evidence remains private; synthetic coverage is labelled.
Nmap/tcpdump practicals were operator-performed and await separate evidence review.

## Boundaries

Detection is an explicit offline CLI, not continuously scheduled by the collector.
The loopback dashboard has no enterprise authentication/RBAC or TLS. Findings
are investigation leads, not proof of compromise. Risk is not attack probability.
Case-linked alerts are immutable snapshots; current dispositions are separate.
No production readiness, automatic containment or complete historical coverage
is claimed. Original project code is MIT-licensed; applicable third-party notices remain separate. No remote publication has occurred.

## Portfolio and reproducibility

- [Technical project report](docs/technical-report.md)
- [PowerShell case study](docs/portfolio/case-studies/authorised-powershell.md)
- [SSH correlation case study](docs/portfolio/case-studies/ssh-authentication.md)
- [Public evidence catalogue](docs/portfolio/evidence-catalogue.md)
- [Five-minute synthetic demo](docs/recruiter-demo.md)
- [Prepared CI and cost gates](docs/ci.md)

AI assisted source implementation and documentation; Swayam personally performed
the authorised VM, network-practical and analyst exercises. No hosted CI pass or
unavailable screenshot evidence is claimed.
