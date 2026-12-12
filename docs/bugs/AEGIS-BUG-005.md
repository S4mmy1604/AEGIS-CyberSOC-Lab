# AEGIS-BUG-005: inconsistent deployed Linux script copies

Status: source tooling ready; promotion of a verified script pair pending.

Older documentation used home-directory script copies, while successful live
exports use `/media/sf_AEGIS-Linux/export-journal.py` and its adjacent helper.
The canonical source remains `scripts/linux/` in Git. The live path remains the
verified mounted share. No home-directory copies are used by current commands.

`python -B -m backend.app.prepare_release --destination NEW_DIRECTORY` requires a
clean working tree, records the full Git commit and SHA256 of the exporter,
helper and standalone `manage-journal.py`. Creation refuses an existing release
directory. Stage releases in `C:\AEGIS-Transfer\kali\.aegis-releases\COMMIT`;
the collector does not descend into this directory.

On Kali, the manual manager verifies the complete manifest, locks the existing
checkpoint using the same exporter OS lock, backs up the existing pair locally,
runs synthetic classification probes and real read-only cursor diagnostics,
then promotes both scripts using same-directory temporary files and rename.
It verifies live bytes and reruns diagnosis before releasing the lock. It never
exports or writes checkpoint content. Checkpoint bytes, owner and mode must stay
unchanged. Failed promotion attempts restore the prior pair. Keep the printed
backup path; rollback restores code only and backs up the replaced code too.

The pair cannot be replaced in one filesystem transaction. The shared checkpoint
lock prevents cooperating exporters from running during the two renames. Do not
run manual diagnosis or other script-copy operations concurrently with deployment.
Do not edit the release after verification. Hashes prove consistency with the
reviewed source, not authenticity: compare release.json SHA256 on LAPTOP/KALI.
Do not execute untrusted release tooling merely because a manifest exists.

Thirteen synthetic regressions cover release hashes, overwrite/tamper/traversal
refusal, backup and rollback, anchor rejection, partial promotion recovery,
checkpoint preservation, active exporter contention, failed live diagnostics,
classification probes and dirty-source refusal.
No Windows exporter behavior changes. Existing scheduled task paths remain
authoritative and the task remains disabled during manual acceptance.

Exact commands: [Phase 1 deployment and acceptance](../phase1-acceptance.md).
