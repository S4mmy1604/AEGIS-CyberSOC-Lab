# Security policy | AEGIS CyberSOC Lab

Automated Event Gathering and Investigation System  
Detect. Correlate. Investigate. Defend.

This is a local educational SOC laboratory, not an enterprise production service.
The current source has no published security-supported release or response SLA.
Use only systems and accounts you own or are explicitly authorised to test.

## Deployment boundary

The dashboard binds to IPv4 loopback. Do not expose it through port forwarding,
a reverse proxy or a public tunnel. Host/Origin/session/CSRF checks are not user
authentication, authorisation, RBAC or protection against other local OS users.
Source evidence is read-only to detection/investigation; alert and case stores
remain separate. Checksums and audit chains establish consistency, not signed
source authenticity or authenticated analyst identity.

Keep genuine telemetry, credentials, databases, checkpoints, original reports,
screenshots, machine identities and redaction mappings outside Git. A genuine
declaration does not turn a synthetic fixture into operational evidence.
Rule risk and MITRE ATT&CK mappings do not establish malicious intent.

## Reporting a vulnerability

The repository is public and GitHub Private Vulnerability Reporting is enabled and
verified. Use Security ? Advisories ? Report a vulnerability for confidential reports:
https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/security/advisories/new
Do not invent an email address or put sensitive vulnerability details,
credentials, private telemetry or original screenshots in a public issue.

A future private report should describe affected revision, impact, a minimal
synthetic reproduction and suggested mitigation. Do not test against the live
collector, original databases, deployed checkpoints or other people's systems.
No security support SLA is promised.

See [publication preparation](docs/publication/README.md) and
[dependencies](DEPENDENCIES.md).

Reporting route: GitHub Private Vulnerability Reporting, verified enabled during the authorised public release.
