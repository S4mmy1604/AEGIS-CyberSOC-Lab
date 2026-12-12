# AEGIS-BUG-001: overly broad PAM classification

**Status: implemented and regression-tested; live acceptance pending.**

Branch: `fix/AEGIS-BUG-001-pam-classification`, based on the verified local
baseline `73599fb`. No live records, checkpoint files or Kali scripts were
changed. This correction is included in the Phase 1 develop integration; main remains unchanged.
The live-validation gate remains open. On 13 December the shared-folder helper
still matched the pre-fix version, so deployment is not assumed.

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

## Consolidated deployment, rollback and closure

The Phase 1 sprint supersedes the earlier helper-only candidate procedure with a
verified exporter/helper pair release. Use the complete per-machine blocks and
rollback commands in [Phase 1 acceptance](../phase1-acceptance.md). Live scripts
remain `/media/sf_AEGIS-Linux/export-journal.py` and the adjacent helper; the
root-owned cursor remains `/home/kali/AEGIS-Lab/journal-checkpoint.json`.
Do not use an older home copy or reset the cursor. The release manager backs up
scripts, performs synthetic probes plus real read-only exact-anchor diagnostics,
locks promotion and verifies checkpoint bytes/ownership/mode remain unchanged.

The original bug-fix commit is `0dfc66313aecba3bb011f3fecae1ff9b35063655`.
The sprint's complete suite passes 170 tests (128 prior + 42 sprint additions),
with zero failures/errors/skips. See [the completion report](../phase1-completion.md).
No event fingerprint, filter_version=1 or all-accessible scope transition changes.
Historical false-positive rows remain untouched. No automatic replay recovers
pre-cursor omissions; their coverage remains unassessed.

Closure requires matching deployed hashes, unchanged deployment cursor, real
read-only continuity checks, explicit +PAM rejection with genuine PAM/sudo/SSH
preservation, controlled host cutover, successful new-event correlation and final
integrity/duplicate checks. Record actual live evidence before marking CLOSED.
Rollback restores code only and preserves the latest cursor and database rows.
