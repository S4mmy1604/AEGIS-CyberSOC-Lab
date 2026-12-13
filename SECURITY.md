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

The repository currently remains private. GitHub Private Vulnerability Reporting
is the approved planned route for eventual public publication; enablement has not
been verified. After separately approved public visibility, the owner must enable
and verify this route before advertising it as available.
Do not invent an email address or put sensitive vulnerability details,
credentials, private telemetry or original screenshots in a public issue.

A future private report should describe affected revision, impact, a minimal
synthetic reproduction and suggested mitigation. Do not test against the live
collector, original databases, deployed checkpoints or other people's systems.
The verified reporting route remains a public-release checklist item; no security
support SLA is promised.

See [publication preparation](docs/publication/README.md) and
[dependencies](DEPENDENCIES.md).

Planned reporting route: GitHub Private Vulnerability Reporting, pending actual
public-repository configuration and owner verification. Availability is not yet verified.
