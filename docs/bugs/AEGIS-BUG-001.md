# AEGIS-BUG-001: overly broad PAM classification

**Status: implemented and regression-tested; pending live deployment review.**

Branch: `fix/AEGIS-BUG-001-pam-classification`, based on the verified local
baseline `73599fb`. No live records, checkpoint files or Kali scripts were
changed. This work does not merge to main or close the live-validation gate.

## Problem and root cause

The old classifier accepted any message containing the standalone word `PAM`,
or any `pam_module(` fragment. Consequently, a genuine systemd startup capability
announcement such as `systemd ... (+PAM +AUDIT ...)` was stored as authentication.
A capability flag describes how systemd was built, not an authentication operation.
Package/documentation mentions had the same false-positive risk.

The new regression tests were added before the correction. The initial run
reproduced the startup false positive (`pam` instead of no category), unrelated
PAM mentions and legacy-batch compatibility failures. All tests now pass.

## Before and after

The examples below are synthetic summaries, not copied raw security evidence.

| Message/source | Before | After |
|---|---|---|
| `systemd ... (+PAM +AUDIT ...)` | pam | excluded |
| `PAM configuration loaded` | pam | excluded |
| `Documentation: pam_unix(login:auth): ...` | pam | excluded |
| `pam_unix(login:session): session opened ...` | pam | pam |
| `pam_unix(login:session): session closed ...` | pam | pam |
| `pam_unix(login:auth): authentication failure ...` | pam | pam |
| `PAM: Authentication failure ...` | pam | pam |
| `_COMM=sudo`, `COMMAND=/usr/bin/id` | sudo | sudo |
| sshd, `Accepted publickey ...` | ssh | ssh |
| sshd, `Failed password ...` | ssh | ssh |

## Technical solution

Only `scripts/linux/journal_common.py` changes production behavior:

- PAM module events must begin with a module signature and recognized management
  group: `pam_module(service:auth/account/password/session):` followed by content.
- Plain PAM messages require an explicit authentication result, session action,
  account decision, permission denial or recognized PAM API-result signature.
- Recognized GNOME keyring PAM session messages remain supported.
- Bare words, capability lists and incidental module mentions no longer qualify.
- Sudo identification retains precedence; successful/failed SSH detection is
  unchanged. No source is inferred from missing or malformed field values.

These rules cover the supported synthetic and observed journal formats. They do
not claim to recognize every localized message or third-party PAM module format;
additional real formats should receive reviewed fixtures before broadening rules.

### Older batch compatibility

Simply narrowing `category()` would cause an older mixed batch containing the
startup false positive to fail normalization and block its genuine records.
`parse_batch()` therefore validates every journal record first, skips valid
non-authentication records with an explicit RuntimeWarning, then normalizes the
remaining authentication records. Malformed records still reject the batch.

The raw batch remains untouched. No historical database record is reclassified,
updated or deleted. An isolated regression seeds a legacy false-positive row and
verifies it remains unchanged. This is not a historical cleanup/migration tool.

## Identity, scope and checkpoint compatibility

The fingerprint algorithm in `backend/app/linux_database.py` is unchanged: SHA-256
over source, machine-id, hostname, boot-id and journal cursor. Original JSON and
categories for supported genuine records remain unchanged. A frozen pre-fix
fingerprint and duplicate import regression protect this contract.

The version-1 batch/checkpoint format and filter version remain 1. This is a
classification bug fix within the existing protocol, not a new envelope or
cursor namespace. Older valid batches are rechecked by the corrected classifier;
skips are explicit rather than silently retaining known false positives.

The BUG-006 exporter, all-accessible journal scope, cursor selection, exact anchor
hash checks, publication order and scope-transition provenance are unchanged.
Tests continue from an existing all-accessible checkpoint, exclude the capability
announcement, publish the genuine event and preserve scope-transition metadata.
No cursor rewind, reset, time-window fallback or database migration is needed.

## Regression results

Command:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s backend/tests -v
```

On 13 December 2026: **128 tests passed** (111 existing + 17 new), **0 failures,
0 errors, 0 skipped**, in **10.948 seconds**.

New tests cover PAM session open/close, module/plain/API authentication failures,
sudo precedence, successful/failed SSH, capability and documentation false
positives, missing/malformed fields and records, keyring session events, fixed
fingerprints, legacy mixed batches, historical-row preservation and BUG-006
checkpoint continuity. All databases, journal records and checkpoints used by
tests are synthetic and isolated in memory or temporary directories.

## Deployment instructions - not executed

The confirmed Kali live exporter is `/media/sf_AEGIS-Linux/export-journal.py`.
It imports `/media/sf_AEGIS-Linux/journal_common.py`. The deployed checkpoint is
`/home/kali/AEGIS-Lab/journal-checkpoint.json`; preserve its root ownership.
This correction deploys the helper only, not the exporter or checkpoint.

The currently running host collector keeps its already imported module in
memory; source edits do not hot-reload it. It was not stopped or restarted.
Producer-side correction can prevent new false-positive publication while the
existing consumer continues accepting genuine events. Activating the new host
consumer's legacy-batch skip behavior requires a later, separately approved
collector restart. Do not perform that restart as part of this implementation.

**LAPTOP, after separate deployment approval:**

```powershell
$candidate = 'C:\AEGIS-Transfer\kali\journal_common-bug001.py'
if (Test-Path -LiteralPath $candidate) { throw 'Candidate exists; review before replacing it.' }
Copy-Item .\scripts\linux\journal_common.py $candidate
Get-FileHash .\scripts\linux\journal_common.py,$candidate -Algorithm SHA256
```

**KALI-VM, after approval:** run step by step and stop on any error. First ensure
no exporter invocation is active. Retain the printed local backup directory.

```bash
pgrep -af '[p]ython[^ ]* .*export-journal[^ ]*\.py'
```

Proceed only when no exporter is running. The following block locks the existing
checkpoint, stages a helper with the deployed exporter for read-only diagnosis,
then replaces only the helper after continuity and checkpoint-preservation checks:

```bash
sudo bash -se <<'AEGIS_BUG001'
set -euo pipefail
share=/media/sf_AEGIS-Linux
checkpoint=/home/kali/AEGIS-Lab/journal-checkpoint.json
live="$share/journal_common.py"
candidate="$share/journal_common-bug001.py"
test -f "$checkpoint"
mountpoint -q "$share"
exec 9>>"$checkpoint.lock"
flock -n 9
review=$(mktemp -d /home/kali/AEGIS-Lab/BUG001-review.XXXXXX)
echo "Source backup: $review/journal_common.pre-BUG001.py"
cp "$live" "$review/journal_common.pre-BUG001.py"
cmp -s "$live" "$review/journal_common.pre-BUG001.py"
cp "$candidate" "$review/journal_common.py"
cp "$share/export-journal.py" "$review/export-journal.py"
cmp -s "$candidate" "$review/journal_common.py"
before=$(sha256sum "$checkpoint")
python3 -B "$review/export-journal.py" --checkpoint "$checkpoint" \
  --output-dir "$share" --batch-size 1000 --diagnose
test "$before" = "$(sha256sum "$checkpoint")"
staged=$(mktemp "$share/.journal_common.BUG001.XXXXXX")
cp "$candidate" "$staged"
cmp -s "$candidate" "$staged"
mv -T "$staged" "$live"
cmp -s "$candidate" "$live"
test "$before" = "$(sha256sum "$checkpoint")"
echo 'Helper deployed; checkpoint unchanged; no events exported.'
AEGIS_BUG001
```

Review deployment hashes against the LAPTOP candidate before promotion. The
read-only candidate diagnosis must pass; never edit an anchor hash to bypass it.
This document does not authorize or execute a live incremental export.

## Rollback instructions

If a separately approved helper deployment needs rollback, first ensure no
exporter is active and retain the current checkpoint. Replace only the helper
from the printed source-backup directory; substitute its actual path below:

```bash
backup=/home/kali/AEGIS-Lab/BUG001-review.REPLACE_WITH_PRINTED_SUFFIX/journal_common.pre-BUG001.py
sudo bash -se -- "$backup" <<'AEGIS_BUG001_ROLLBACK'
set -euo pipefail
share=/media/sf_AEGIS-Linux
checkpoint=/home/kali/AEGIS-Lab/journal-checkpoint.json
test -f "$1"
test -f "$checkpoint"
exec 9>>"$checkpoint.lock"
flock -n 9
before=$(sha256sum "$checkpoint")
staged=$(mktemp "$share/.journal_common.rollback.XXXXXX")
cp "$1" "$staged"
mv -T "$staged" "$share/journal_common.py"
cmp -s "$1" "$share/journal_common.py"
test "$before" = "$(sha256sum "$checkpoint")"
AEGIS_BUG001_ROLLBACK
```

Restoring the old helper restores its over-broad classification, not a historical
database state. Do not roll back the BUG-006 exporter, restore old checkpoints,
delete historical false positives, re-import historical batches or change stored
fingerprints. Any host consumer rollback/restart requires separate approval.
