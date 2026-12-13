# v0.1.0 ? AEGIS CyberSOC Lab

Automated Event Gathering and Investigation System. Detect. Correlate. Investigate. Defend.

- Python 3.12 standard-library Windows Sysmon/Linux journald collection and SQLite
  storage with source-preserving normalization, stable fingerprints and replay protection.
- Eleven configurable detection/correlation rules, explainable risk and ATT&CK mappings;
  four rules have genuine alert evidence, all eleven have synthetic regression coverage.
- Versioned alerts, audited investigations, read-only hunting, local IOCs and seven
  loopback dashboard modules. Safe synthetic demonstration included.
- Accepted laboratory dataset: 2,777 genuine source records; six resolved alerts,
  two closed benign-positive investigations; zero duplicate fingerprint groups.
- Original branding, ten diagrams, 17 reviewed/redacted screenshots, technical report
  and two authorised-activity case studies. Private originals are excluded.
- Hosted standard-runner CI passed: Windows 486 tests; Ubuntu 486 run with 13 legitimate
  Windows-only skips. The release links the exact final-commit run and results.
- Initial Windows CI revealed two 8.3/long-path assertion mismatches. Test expectations
  now compare canonical paths; no runtime code, checkpoint logic or fingerprints changed.
- MIT for authorised original code; third-party and MITRE ATT&CK attribution retained.

Limits: educational single-operator laboratory, no enterprise authentication/TLS/HA,
automatic containment or continuous detection scheduler. Historical journal coverage
gaps remain unassessed. Network practicals are screenshot-supported, not raw PCAP
verification. AI-assisted implementation is distinguished from Swayam's hands-on work.

Existing release-candidate tags and historical commits remain unchanged. No private
telemetry, databases, checkpoints, original reports/screenshots or audit packages are
release attachments. Final release publication requires successful exact-commit CI.

---

## Historical release-candidate preparation notes (retained)

# v0.1.0-rc.2 | local screenshot integration candidate

- Reviewed all 93 supplied originals against inventory and checksums.
- Added 17 explicitly labelled, visually reviewed crop/mask derivatives: 12 README
  images and five supporting report/case-study images; originals remain private.
- Added exact-file image exceptions and two publication-policy/checksum regressions.
- Reconciled genuine/synthetic provenance, historical counts, SSH v15 ownership,
  lifecycle snapshots and the immutable authentication documentation correction.
- Updated the technical report, both case studies, catalogue and publication gate.
- Local Windows/Python 3.12.3: 486 passed in 30.263 seconds; no failures/errors/skips.
- Runtime counts and all protected evidence remain unchanged; collector/dashboards
  preserved. No new simulations, dependencies, remote repository or push.

Hosted CI, GitHub rendering and final owner publication approval remain pending.
Network screenshots are not raw PCAP/scan verification. No production certification.
The previous rc.1 tag and all original commits/identities are preserved.

---

## Historical rc.1 checkpoint (unchanged)

# v0.1.0-rc.1 ? local publication candidate

MIT-licensed original AEGIS CyberSOC Lab source with separate upstream notices,
Windows/Linux collection, eleven detection/correlation rules, audited investigations,
local IOC/hunting and seven dashboard modules. Four rules have genuine alert evidence.

Portfolio additions: ten locally rendered diagrams, original editable SVG branding,
25-section technical report, two redacted genuine case narratives, evidence catalogue,
five-minute synthetic demonstration and manual Windows/Ubuntu CI preparation.

Local Windows regression: 484 passed. Hosted CI and Linux runner results remain
unverified. No screenshots were supplied, no genuine raw evidence is published,
and packet/scan practicals remain operator-attested. No automatic response,
continuous detection scheduler, enterprise authentication or production readiness.

Historical source commits/authors are preserved. This release candidate is local:
no remote repository, public release or hosted-CI badge is claimed.
