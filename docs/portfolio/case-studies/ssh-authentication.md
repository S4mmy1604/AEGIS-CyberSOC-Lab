# Controlled SSH failures followed by successful authentication

**Evidence class: redacted genuine laboratory narrative.** Private source identifiers
and account/endpoint values are omitted. This was authorised activity, not a real
unauthorised compromise. Swayam personally generated and investigated the sequence.

## Sequence and detection

Two genuine primary SSH password-failure records were followed by an accepted
password result for the same endpoint/account/source identity. From first failure
to success: 13.771514 seconds (13.77 rounded). Original UTC source times, cursor
identities and fingerprints were verified privately.

Under explicit review tuning of two failures within 300 seconds:

| Rule | Supporting observations | Actual risk | Mapping |
|---|---|---|---|
| LIN-AUTH-002 | Two primary password failures | Medium 45, rule base score | T1110.001 |
| CORR-AUTH-001 | Those failures followed by accepted SSH | High 70, rule base score | T1110.001 and T1021.004 |

Defaults use higher thresholds. Two mistyped passwords and later success can be
benign; neither the mapping nor the score proves guessing intent or compromise.

## PAM companion exclusion

The journal also contains a PAM authentication-failure companion and module
diagnostics. LIN-AUTH-001 preserves individual informational observations, but
PAM sshd companions do not count as extra primary SSH password attempts.
Removing either primary failure prevented both threshold findings while companions
remained. Removing PAM preserved the target finding identities.

Source account/IP/endpoint grouping is implemented; the exact sequence also shared
its original connection port and sshd PID, which were checked independently.
Do not imply the engine groups by connection port.

## Investigation, replay and closure

The analyst reviewed chronology, original messages and authorisation, linked the
two principal alerts and bookmarked all three primary events. Hypothesis, findings
and recommendations documented the assessment. Replay inserted zero alerts and
recognised all five authentication findings as duplicates. All five are resolved;
the case is closed benign_positive and owned by Swayam.

One informational authentication alert's resolution note mistakenly referenced
PowerShell. Its genuine Linux PAM evidence and resolved state were verified.
A separate acceptance addendum clarified the documentation error without rewriting
the note, changing a fingerprint or reopening the alert. Immutable case snapshots
retain link-time states; later current dispositions are separate evidence.

## Limits and learning

This validates a controlled sequence, not every authentication format, production
threshold or hostile campaign. Nmap/tcpdump practicals are distinct operator work.
Reviewed screenshot derivatives now support the narrative. No raw packet/scan artifact was supplied.

## Reviewed genuine screenshot evidence

![Repeated primary failures and PAM exclusion](../assets/screenshots/ssh-repeated-failures.png)

*LIN-AUTH-002: explicit two-failure/300-second tuning; Medium 45.*

![Failures followed by success](../assets/screenshots/ssh-correlation-risk.png)

*CORR-AUTH-001: High 70, T1110.001 and T1021.004. Open v1 is historical.*

![Primary SSH records and UTC chronology](../assets/screenshots/ssh-primary-evidence.png)

*Read the UTC values: the table displays records 388, 394, 393 rather than time order.
First failure to success spans 13.771514 seconds; identities are masked.*

![Historical case closure version 15](../assets/screenshots/ssh-case-closed.png)

*This capture predates final accepted v22 ownership. Its pending-owner text is
preserved, not repainted or offered as final ownership evidence.*

![Complete correlation alert lifecycle](../assets/screenshots/ssh-alert-lifecycle.png)

*Versions 1-5 retain historical reopening and final resolution.*

![Erroneous historical Linux alert resolution note](../assets/screenshots/authentication-note-error.png)

*Documentation error, not a change in underlying Linux PAM evidence: the original
PowerShell wording remains intact. A separately sealed acceptance addendum records
the correction. This image is deliberately separate from the actual WIN-PS-001 alert.*

[Catalogue and derivative checksums](../evidence-catalogue.md).
