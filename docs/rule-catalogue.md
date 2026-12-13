# Detection and correlation rule catalogue

Engine 1.0.0; rule versions 1; reviewed 13 December 2026. All findings are review
candidates, not proof that a command succeeded or activity was malicious.
Configuration: [detection-default.json](../config/detection-default.json).
Runtime listing: `python -B -m backend.app.detect rules --config config/detection-default.json`.

| Rule | Required supporting evidence | Default risk | ATT&CK behavior |
|---|---|---|---|
| WIN-PS-001 | PowerShell/pwsh image; URL+download+expression execution, or valid UTF-16LE encoded command plus hidden/bypass flag | 50 Medium or 70 High | T1059.001 |
| WIN-LOG-001 | wevtutil clear-log/cl argument, or PowerShell Clear/Remove-EventLog with LogName | 75 High | T1685.005 |
| WIN-RECOVERY-001 | vssadmin delete shadows /all /quiet, or bcdedit /set recoveryenabled no | 80 High | T1490 |
| WIN-PROC-001 | Recorded Office parent, PowerShell/cmd child and encoded or download/execution indicator | 60 High | T1059.001 or T1059.003, according to child image |
| LIN-AUTH-001 | Source-context SSH Failed result or explicit PAM auth failure | 5 Informational | None: one failure does not establish guessing |
| LIN-AUTH-002 | N distinct eligible failure records, same endpoint/account/service/source address | 45 Medium; N=5, 300 seconds | T1110.001 only when all are primary SSH password failures |
| LIN-SUDO-001 | Genuine sudo identity, explicit root target and COMMAND containing remote-to-shell, auditd disable, or setuid/setgid change | 65 High | T1059.004, T1685.004 or T1548.001 according to command |
| LIN-SSH-001 | Accepted SSH matching an explicitly denied source, or configured sensitive account outside nonempty trusted networks | 45 Medium | T1021.004 |
| CORR-AUTH-001 | N primary SSH failures strictly before Accepted for same endpoint/account/source IP | 70 High; N=3, 300 seconds | T1021.004; T1110.001 only with password-failure evidence |
| CORR-ENDPOINT-001 | Two unsuppressed Medium+ behaviors, different rules and source events, same endpoint/account | 70-100 High/Critical; 600 seconds | Inherits contributing mappings only |
| CORR-ACCOUNT-001 | Two unsuppressed Medium+ behaviors at distinct endpoints, same explicit/source-scoped account | 70-100 High/Critical; 900 seconds | Inherits contributing mappings only; no automatic lateral-movement claim |

Every rule supports enabled and base score. Sequence/correlation windows and
failure thresholds are configurable within validated bounds. Default sensitive
SSH accounts contains root, but empty trusted/denied networks make policy-neutral
successful SSH negative. Tuning is explicit: ordinary root SSH is not automatically
classified as malicious. See [architecture](architecture.md) for exact grouping,
window boundaries, risk factors, suppression behavior and latest-partner limits.

## Negative cases and false positives

Get-Date/Get-Process, PowerShell encoding alone, bypass flag alone, log queries,
shadow-copy listing, ordinary Office shell use without payload indicators,
sudo id/apt/status, normal successful SSH and PAM session-open are negative by
default. The old systemd +PAM announcement is negative. Unknown timestamps and
missing identities never acquire invented values to force a temporal match.

Legitimate management tools can encode and hide PowerShell, approved maintenance
can clear logs/delete backups, and authorized administrators can change privileged
permissions. Static text matching cannot determine intent, parse every shell
grammar or prove an operation completed. Quoted documentation/payload strings can
match. Review source image, full command, parent, account, endpoint and change
authorization; use narrow reasoned suppressions rather than deleting evidence.

PAM modules can emit multiple records per attempt. Local PAM sequence findings
therefore explicitly count records. PAM sshd failures are excluded from repeated
SSH sequence counts to avoid inflating them alongside primary sshd results.
Publickey/keyboard-interactive failures are not labeled Password Guessing.
Localized messages and unrecognized application formats may be missed.

## Versioned MITRE ATT&CK references

Mappings are pinned to **Enterprise v19.0 technique IDs**, not an unversioned
claim of latest coverage. MITRE's v19 reorganization moved Clear Windows Event
Logs from legacy T1070.001 to T1685.005 and reorganized Disable or Modify Tools
(legacy T1562.001). This implementation uses the precise Linux audit sub-technique
T1685.004 for its auditd predicate. It does not emit those retired IDs.
Source: [MITRE v18.1-v19.0 change log](https://attack.mitre.org/docs/changelogs/v18.1-v19.0/changelog-detailed.html).

- [PowerShell T1059.001](https://attack.mitre.org/techniques/T1059/001/).
- [Windows Command Shell T1059.003](https://attack.mitre.org/techniques/T1059/003/).
- [Unix Shell T1059.004](https://attack.mitre.org/techniques/T1059/004/).
- [Clear Windows Event Logs T1685.005](https://attack.mitre.org/techniques/T1685/005/).
- [Inhibit System Recovery T1490](https://attack.mitre.org/techniques/T1490/).
- [Password Guessing T1110.001](https://attack.mitre.org/techniques/T1110/001/).
- [SSH T1021.004](https://attack.mitre.org/techniques/T1021/004/).
- [Disable or Modify Linux Audit System Log T1685.004](https://attack.mitre.org/techniques/T1685/004/).
- [Setuid and Setgid T1548.001](https://attack.mitre.org/techniques/T1548/001/).

The ATT&CK association describes observed behavior that may be abused. A normal
SSH session, sudo invocation or isolated failed password is not thereby an attack.
Sudo use alone does not justify a Sudo and Sudo Caching exploitation mapping.
Mapping/rule behavior changes after deployment require deliberate version review;
existing source fingerprints must never be repurposed as alert fingerprints.
