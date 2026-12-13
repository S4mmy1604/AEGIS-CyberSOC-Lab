> Historical engineering/plan checkpoint: 13 December 2026. Original results remain below. For current scope see [Phase 6 summary](portfolio/phase6-validation.md) and [current operations](operations/current-guidance.md). Do not repeat historical deployment or simulation commands.

# Phase 1 engineering completion report

Historical Phase 1 sprint report. Subsequent user authorization on 13 December
permits offline Phase 2/3 engineering and defers Phase 1 live deployment to Phase 6.
The current full suite is 339 tests; the 170-test results below remain the actual
Phase 1 checkpoint. See [Phase 2](phase2-completion.md) and [Phase 3](phase3-completion.md).

13 December 2026. Engineering complete; deployment/live acceptance remains open.
This is not a claim that Phase 1 operational acceptance or Phase 2 has begun.

| Item | Source result | Live result |
|---|---|---|
| BUG-001 PAM false positives | Precise PAM operation filter; 17 existing regressions | Old shared helper still present at inspection; acceptance pending |
| BUG-002 runtime paths | Both host CLIs share C:\AEGIS-Runtime\aegis.db; explicit overrides | Existing process already uses correct explicit path |
| BUG-003 single instance | OS handle lock per database, crash/exit release | Existing pre-lock collector retained; controlled cutover pending |
| BUG-004 Linux permissions | Explicit checkpoint; no-reset flag; preserve UID/GID/mode | Kali root execution and existing cursor retained; new policy pending |
| BUG-005 deployed versions | Clean-commit release + hashes; pair backup/promotion/rollback | No scripts promoted in this sprint |
| BUG-006 scope | Existing all-accessible scope and anchor verification unchanged | Previously closed; pre-cursor coverage remains unassessed |

The recovered baseline passed **128 tests in 10.467s**. It contains the previous
111-test suite plus 17 BUG-001 tests. This sprint adds **42**, for **170 passed,
0 failures, 0 errors, 0 skipped in 12.322s**. Exact full command:

`.\.venv\Scripts\python.exe -B -m unittest discover -s backend/tests -q`

New coverage: runtime paths/production guards (8), process locking (8), exporter
identity/permissions (8), releases/deployment/rollback (13), read-only diagnostics
and explicit Linux skip logging (5). Journalctl is mocked; SQLite stores and
checkpoints are temporary or in memory. PowerShell harnesses mock event access
and produce task XML only. No automated test targets the live DB, share, cursor,
scheduled task or VM. An early new-harness run exposed unclosed test connection
handles on Windows; explicit closing fixed those isolated cleanup errors before
the successful full run. No baseline failures were found.

Read-only live checks during the sprint: integrity `ok`; Windows 1367, Linux 110,
total 1477; Windows batch checkpoints 66, Linux batch checkpoints 7; duplicate
fingerprint groups zero in each event table. One existing collector process tree
(venv launcher PID 18068, Python child PID 24964) remained running with the existing
Windows root, kali subdirectory, runtime DB and 10-second interval. No second
production collector was started. Counts must be re-recorded at live acceptance,
since legitimate new exports can arrive at any time.

All existing event rows, source JSON, messages, fingerprints, checkpoint tables
and VM cursors are preserved. No schema migration is needed. Git main is retained;
tested source is integrated into develop with separate improvement commits and
no remote publication. Local commit history is authoritative; no history invented.

Operational procedure, exact per-machine blocks, rollback and evidence checklist:
[Phase 1 acceptance](phase1-acceptance.md). The source changes and actual guest
deployment are separate. Windows scripts/tasks require no modification for this
sprint. Automatic exporter scheduling remains disabled during manual validation.

Remaining limits: Windows automation cannot prove Linux kernel permissions or
VirtualBox fsync/rename behavior; exact cursor availability depends on real journal
retention; the filter supports reviewed formats, not every locale or PAM plugin.
Historical false positives remain, and expanded scope does not recover records
before the retained transition cursor. No historical replay is performed here.
The hidden pre-lock collector needs an accessible graceful shutdown path before
cutover. Until all live checklist items pass, do not formally close BUG-001–005
or announce full Phase 1 operational completion.
