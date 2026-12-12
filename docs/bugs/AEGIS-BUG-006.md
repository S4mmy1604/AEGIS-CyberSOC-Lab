# AEGIS-BUG-006: system-only scope excluded genuine sudo telemetry

**Status: CLOSED - 13 December 2026.**

Closure is based on isolated regression results, read-only host verification of
the published records and the operator's final deployed-checkpoint readback.
This closes the scope defect, not all Phase 1 work, and does not authorize Phase 2.

## Final acceptance evidence

- Latest regression run: **111 passed** (97 existing + 14 new), **0 failures,
  0 errors, 0 skipped**, in **10.463 seconds**.
- The deployed shared exporter SHA-256 matched the tested correction:
  `03f7c603758e7eea7f65cd44531f8aa6d0f9c57999cd30b1312e228097ffdc24`.
- The all-accessible batch scanned 269 records and published 62 matches: 47 sudo
  and 15 PAM. The collector inserted all 62 with zero duplicates and no errors;
  original stored JSON exactly matched the published records and batch hash.
- Linux event ID 55 contains the genuine executed echo command marker
  `AEGIS_SUDO_VALIDATION_20261213`. Subsequent diagnostic searches containing the
  marker are distinct events, not duplicate validation.
- Successful SSH authentication from the lab host is present in Linux event ID
  40; it was ingested before this correction. Windows event ID 1362 retains
  `AEGIS_WINDOWS_VALIDATION_20261213`, confirming Windows ingestion remained intact.
- Closure snapshot: 1,367 Windows and 110 Linux events; integrity `ok`, no
  foreign-key violations, duplicate fingerprints or duplicate Linux cursor identities.
  These are historical verification counts, not live targets.
- Operator confirmed persisted `journal_scope: all-accessible`, transition
  `system` to `all-accessible`, and `pre_cursor_coverage: unassessed`.
- Transition cursor offset `i=13e53`, current offset `i=13f60`, and last-batch
  identity match the host-verified all-accessible publication.
- Deployment/read-only diagnosis preserved checkpoint contents and ownership;
  normal export subsequently advanced the existing checkpoint after publication.

All acceptance criteria have passed. Raw events, full journal cursors, databases
and unredacted screenshots remain private and excluded from version control.
The separately identified broad PAM classification rule is an unresolved
follow-up; it was not changed by this correction.


## Cause and correction

The old reader passed `journalctl --system` for export pages, cursor anchors and
diagnostic probes. Supplied evidence finds genuine sudo records AFTER the same
saved cursor in complete-journal queries but none in the system-only query;
20 historical sudo records classify successfully. Classification is not the cause.

The correction removes the scope restriction and uses journalctl's default
all-accessible local journal view. `--all` remains to preserve field values; it
controls formatting, not journal selection. No remote merge, namespace expansion,
authentication-rule changes, services or dependencies are added. Use the existing
sudo invocation for full journal access and the root-owned deployed checkpoint.

Reference: [journalctl source selection](https://www.freedesktop.org/software/systemd/man/256/journalctl.html).

## Safe checkpoint transition

Checkpoint version and filter version remain 1. An absent `journal_scope` means
legacy `system`; explicit `system` is also accepted. Unknown scopes fail closed.

The exact saved cursor AND its full canonical record SHA-256 must match in the
broader journal before reading a page. A missing cursor, nearest-entry fallback,
changed hash, wrong machine or output path aborts. There is no automatic reset,
time-based cursor reconstruction, fallback to recent records or history replay.
The corrected exporter resumes strictly AFTER that cursor, oldest-first, with
the existing page limit, and repeats anchor checks before publishing.

Only after successful normal batch publication does the local checkpoint commit
add `journal_scope: all-accessible` and `scope_transition`, containing the old
cursor and `pre_cursor_coverage: unassessed`. That provenance persists on later
pages. Diagnose and zero-record pages do not rewrite legacy state merely to add
scope metadata. The code correction/tests never alter the deployed checkpoint.

Records excluded by the old scope at/before the cursor are NOT recovered by this
forward-only correction. This is an explicit historical coverage limitation,
not a claim of complete history. The supplied after-cursor sudo evidence shows
that forward continuation can collect the pending records. Earlier recovery
requires separate authorization; do not reset state or re-import historical batches.

Original journal JSON, machine/boot identities, cursor strings, classification
and fingerprint inputs are unchanged. The batch envelope gains a scope audit
field, which existing host parsing accepts. No database migration or collector
restart is needed. Do not start another collector or change Windows scheduling.

Delivery stays at-least-once: a checkpoint-write failure after publication can
replay a batch under a new name. Existing unique event fingerprints prevent
duplicate storage; conflicting content for an identity still fails explicitly.
Duplicate batch publication is possible; duplicate event storage is prevented.

## Pre-edit source backup and tests

Hash-verified originals are preserved at:

`C:\AEGIS-Backup\AEGIS-BUG-006-source-20261213-005735-07f87580`

The backup contains the pre-fix exporter, unchanged common helper, original Linux
test module and pre-edit ingestion guide. The new `test_journal_scope.py` uses
synthetic split system/user journals, mocked subprocess calls and temporary or
in-memory databases. Coverage includes sudo after a legacy cursor, subprocess
scope, read-only diagnosis, exact/changed/missing anchors, machine mismatch,
unknown scopes, multiple boots, publication/checkpoint failures, replay
deduplication, original JSON and Windows isolation.

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s backend/tests -v
```

Kali permissions, expanded-scope anchor compatibility and mounted-filesystem
publication were subsequently verified during the approved live deployment. No genuine journal query, live database import
or deployed checkpoint update is performed by these tests.

Implementation run on 13 December 2026: **111 tests passed** in **11.129 seconds**.
The final pre-deployment rerun also passed all 111 tests in **10.463 seconds**, with
zero failures, errors or skips.

## Verified deployment and correct live paths

The live target is **`/media/sf_AEGIS-Linux/export-journal.py`**, mapped to
**`C:\AEGIS-Transfer\kali\export-journal.py`**. An earlier proposal targeted a
home-directory copy; that was corrected before the confirmed shared-script deployment.
The original root-owned checkpoint remains
**`/home/kali/AEGIS-Lab/journal-checkpoint.json`**. It was not reset, restored from
backup, moved, or replaced with a default root-home checkpoint.

The deployed-source backup is retained outside the repository at
`C:\AEGIS-Backup\BUG006-deployment-20261213-011031-4024d89b\export-journal.py`.
A candidate was staged separately, diagnosed against the existing cursor, and
promoted to the exact shared script. The existing host collector stayed running.
No database migration, additional collector or Windows task change was needed.

Read-only diagnosis of the established live deployment, if needed:

```bash
sudo python3 -B /media/sf_AEGIS-Linux/export-journal.py \
  --checkpoint /home/kali/AEGIS-Lab/journal-checkpoint.json \
  --output-dir /media/sf_AEGIS-Linux --batch-size 1000 --diagnose
```

## Rollback limit

Before any new exporter execution, an explicitly approved source rollback can
restore the saved script without altering the checkpoint. After expanded-scope
collection advances, do NOT resume the old system-only exporter or restore an
old checkpoint: the old code ignores scope provenance and may exclude records
again. Preserve state and investigate read-only. No automatic rollback/reset exists.
