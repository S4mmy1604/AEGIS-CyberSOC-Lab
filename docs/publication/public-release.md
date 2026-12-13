# Public release setup ? owner approval required

The repository is public following explicit owner approval. Description/topics and
Private Vulnerability Reporting were configured and verified through GitHub APIs. Do not expose operational dashboards or attach private evidence.

## Repository About description and topics

Description:

> A Python-based, multi-platform SOC laboratory featuring Windows and Linux telemetry ingestion, MITRE ATT&CK detection engineering, alert correlation, threat hunting, incident investigation and an interactive SOC dashboard.

Topics (configured):

`cybersecurity`, `soc`, `siem`, `detection-engineering`, `threat-hunting`,
`incident-response`, `mitre-attack`, `sysmon`, `linux`, `python`, `sqlite`,
`security-operations`, `blue-team`, `cybersecurity-portfolio`.

After owner review, use the gear beside About to enter the description and topics.
They describe a laboratory, not a production SIEM or enterprise security service.

## Hosted validation after approved public visibility

Follow [manual CI](../ci.md): Actions ? Synthetic regression (manual approval) ?
Run workflow ? main. Use the unchanged standard Windows/Ubuntu runners only.
Review both job results, actual totals and platform-specific skips before release.
Do not dispatch private CI without reviewing account allowance and spending controls.
[Official billing guidance](https://docs.github.com/en/billing/concepts/product-billing/github-actions).

## Private Vulnerability Reporting

After separately approved public visibility, open Settings ? Security and quality ?
Advanced Security ? Private vulnerability reporting ? Enable. Confirm the Security
Advisories page offers **Report a vulnerability** before describing the route as active.
Do not enable unrelated paid security products. Do not post genuine logs or secrets
in public issues. Reporting was verified enabled during publication.
[Official instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository).

## Pin to S4mmy1604's profile

Once the repository is public, open your profile ? Customize your pins ? select
AEGIS-CyberSOC-Lab ? Save pins. Up to six public repositories/gists may be pinned;
reorder the pin to make the project easy for recruiters to find.
[Official instructions](https://docs.github.com/en/account-and-profile/how-tos/profile-customization/pinning-items-to-your-profile).

## v0.1.0 gate

Review [draft release notes](../../RELEASE-NOTES.md), final commit/inventory, disclosed
historical identifiers, screenshots, licence and hosted CI. Obtain explicit owner
approval before changing visibility or creating a v0.1.0 tag/GitHub release. Do not
move v0.1.0-rc.1 or v0.1.0-rc.2. Preserve historical evidence and author identities.
