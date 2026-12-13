# Public asset and redaction review

Original telemetry, databases, screenshots, reports, packet captures, acceptance
packages, audit records and redaction mappings stay private. No original image
or genuine log excerpt is added in Phase 7.2.

## Current allowlist: empty

All image/video/PDF formats remain ignored, including under docs/portfolio/assets.
Directory placement and a filename containing "reviewed" do not constitute approval.
Do not use a wildcard exception or forced staging to bypass this boundary.

For a later explicitly approved derivative, add only a per-file exception such as:

~~~gitignore
!/docs/portfolio/assets/reviewed-overview.png
~~~

That example is NOT active now. Review the actual bytes first. Record the exact
repository path, derivative SHA256, genuine/synthetic/operator-attested label,
review date, reviewer and an opaque private source reference in a public review
entry. Keep the original path/hash and alias mapping privately. Do not publish
the private source pathname or seal an altered payload with its original fingerprint.

## Required review of a derivative

- Preserve originals and create a new copy outside the live evidence directories.
- Remove personal paths, host/account identifiers, machine/boot/process GUIDs,
  unrelated browser/editor tabs, credentials and private network details.
- Apply irreversible redaction and strip unnecessary metadata. Review exported
  pixels/text again; a hidden layer or visual overlay is not adequate redaction.
- Use consistent aliases. Keep chronology/count relationships accurate and label
  any relative-time presentation as a derivative.
- Label genuine redacted evidence, synthetic exercises and operator-performed
  practicals separately. Missing access to an archive is not independent verification.
- Treat source and derivative checksums separately; don't claim a redacted record
  still verifies against the original source-event fingerprint.
- Approve exact files and inspect the staged diff before later publication.

The gitignore is an accidental-staging guard, not DLP. It cannot detect genuine
data renamed to an allowed filename or personal information inside Markdown.
