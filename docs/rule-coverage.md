# Implemented rule catalogue and evidence coverage

Mappings are pinned to the existing Enterprise v19.0 catalogue, not a claim of latest coverage.

| Rule | Behaviour | Possible mapping | Evidence |
|---|---|---|---|
| WIN-PS-001 | PowerShell with combined suspicious indicators | T1059.001 | Genuine alert + synthetic |
| WIN-LOG-001 | Windows event-log clearing command | T1685.005 | Synthetic positive coverage |
| WIN-RECOVERY-001 | Windows recovery deletion/disable command | T1490 | Synthetic positive coverage |
| WIN-PROC-001 | Office parent spawning a shell with a suspicious payload | T1059.001, T1059.003 | Synthetic positive coverage |
| LIN-AUTH-001 | Linux authentication failure observation | None | Genuine alert + synthetic |
| LIN-AUTH-002 | Repeated Linux authentication failure records | T1110.001 | Genuine alert + synthetic |
| LIN-SUDO-001 | Privileged sudo command with a high-risk operation | T1059.004, T1685.004, T1548.001 | Synthetic positive coverage |
| LIN-SSH-001 | Successful SSH matching explicit source/account policy | T1021.004 | Synthetic positive coverage |
| CORR-AUTH-001 | Authentication failures followed by SSH success | T1110.001, T1021.004 | Genuine alert + synthetic |
| CORR-ENDPOINT-001 | Distinct suspicious behaviors on one endpoint/account | Inherited contributing mappings only | Synthetic positive coverage |
| CORR-ACCOUNT-001 | Suspicious account activity across distinct endpoints | Inherited contributing mappings only | Synthetic positive coverage |

LIN-AUTH-002 maps Password Guessing only for primary SSH password failures.
PAM companions are excluded from SSH attempt counts. Correlations inherit only
actual contributing mappings; the possible catalogue is not an emitted finding.
WIN-PS-001 uses T1059.001 for valid encoding plus an evasion flag or download/expression context.
See [detailed thresholds and negative cases](rule-catalogue.md).
