# AEGIS-BUG-004: Linux execution identity and checkpoint permissions

Status: source implemented; Kali permission acceptance pending.

The live cursor is `/home/kali/AEGIS-Lab/journal-checkpoint.json`, root-owned after
successful sudo execution. A home-relative default under sudo could select a
different cursor and silently create another baseline. The CLI now requires an
explicit --checkpoint. Existing explicit commands remain valid. Production
commands add --require-checkpoint, including diagnostics; first-ever isolated
setup can omit that flag after deliberately selecting a new cursor path.

Use `sudo python3 -B /media/sf_AEGIS-Linux/export-journal.py` with the established
checkpoint and output path. Do not chown/chmod the deployed cursor to work around
errors. Export checks effective UID against existing checkpoint ownership on
POSIX, refuses symlinks and group/world-writable checkpoint files. Existing
ownership and mode are retained during atomic replacement; new checkpoints are
created mode 0600. Ordinary account operation is supported only with its own
checkpoint and verified access to all required journals; root is this lab's
established execution account, not an automatic elevation mechanism.

All-accessible scope still means journals accessible to the invoking account.
Journalctl warning/permission failures remain fatal. Anchor hashes, machine ID,
filter_version=1, cursor selection and event fingerprints do not change.
Eight isolated tests cover explicit paths, no-reset guards, UID/mode/symlink
refusal and state replacement. POSIX policy is mocked on Windows; actual Kali
kernel permissions and VirtualBox mount behavior remain manual acceptance items.

Deployment/rollback: [consolidated acceptance](../phase1-acceptance.md). Roll back
scripts as a pair, retaining the current cursor byte-for-byte; never restore an
older checkpoint after publishing batches.
