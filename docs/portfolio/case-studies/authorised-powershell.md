# Authorised PowerShell Execution Investigation

**Evidence class: redacted genuine laboratory narrative.** No raw report, original
machine identifier or source-event fingerprint is published here. Reviewed screenshot derivatives accompany this narrative.
AI assisted engineering/documentation; Swayam performed the hands-on analyst review.

## Trigger and hypothesis

WIN-PS-001 detected an actual Sysmon process-creation record for PowerShell carrying
a valid UTF-16LE encoded command plus a hidden-window flag. This combination
justified review, not a conclusion of malicious execution. The finding scored
Medium 50: base 40 plus 10 for combined encoding/evasion context. Mapping: T1059.001.

## Investigation

The analyst reviewed original Image, CommandLine, parent process, account context,
UTC chronology and source integrity. Static decoding showed a harmless Write-Output
instruction carrying the authorised validation marker. The payload was inspected,
not executed as part of documentation preparation. An ordinary PowerShell command
was also genuinely collected and did not trigger detection.

Cross-platform hunts examined the authorised sudo command and accepted SSH activity
alongside the Windows record. Bookmarks preserved the relevant original evidence.
These observations supported exercise context rather than proving a shared attacker
or lateral movement.

## Assessment and disposition

The analyst recorded hypothesis, finding and recommendation, retained detection
coverage and concluded benign_positive. No unauthorised compromise or containment
need was established. The case is closed, owned by Swayam; the actual alert is
resolved. All historical lifecycle actions remain intact.

The immutable case-link snapshot can still show an older acknowledged alert state.
That is intentional archive behaviour; a separately verified current-disposition
supplement records later resolution. Reopening the case or editing history merely
to change report appearance would be inappropriate.

## Interview discussion

Why is encoding alone insufficient? What does process creation fail to prove?
How does a genuine negative control improve confidence? Why preserve a valid
detection of authorised activity as benign_positive rather than erase it?

## Reviewed genuine screenshot evidence

These publication copies preserve capture-time state and apply explicit masks.

![WIN-PS-001 explains encoding and evasion risk](../assets/screenshots/powershell-risk.png)

*Initial genuine alert: Medium 50, T1059.001; open v1 at capture, later resolved.*

![Analyst hypotheses findings and recommendations](../assets/screenshots/powershell-assessments.png)

*Human assessment separates harmless decoded intent from suspicious execution flags.*

![Cross-platform original evidence bookmarks](../assets/screenshots/cross-platform-bookmarks.png)

*Original source links include a genuine ordinary PowerShell negative control and
an authorised sudo observation; private identities and unique markers are masked.*

![Case closed benign positive version 11](../assets/screenshots/powershell-case-closed.png)

*Case closure is separate from alert resolution.*

![Actual PowerShell alert lifecycle through version 5](../assets/screenshots/powershell-alert-lifecycle.png)

*Complete historical transitions, including reopening, remain visible. The final
resolved v5 corresponds to the actual PowerShell environment, not Linux Alert #1.*

See the [public evidence catalogue](../evidence-catalogue.md) for checksums and limits.
