# Authorised PowerShell Execution Investigation

**Evidence class: redacted genuine laboratory narrative.** No raw report, original
machine identifier, screenshot or source-event fingerprint is published here.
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

No screenshot was supplied for independent review. This text is derived from
the verified private investigation, not a fabricated reconstruction of its UI.
