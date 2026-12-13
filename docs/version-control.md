# AEGIS-GIT-001: local source-control baseline

The initial Git commit records the recovered, reviewed Phase 1 project as it
exists now. It does not reconstruct or invent commits for earlier development.
No recoverable AEGIS Git metadata, Git bundle or remote configuration was found
in the inspected project, ancestors, common local repository locations and AEGIS
backup locations. A separate neighboring project is not AEGIS history.

`main` holds the initial baseline. `develop` is the working branch for subsequent
Phase 1 improvements. No remote is configured and nothing is published or pushed.

Track source, synthetic tests/fixtures, scripts and reviewed documentation only.
`.gitignore` excludes local environments, all project data, SQLite databases and
sidecars, journal/security logs, checkpoint manifests, credentials/keys, local
settings, evidence images, backups, archives and temporary artifacts. Synthetic
JSON fixtures under `backend/tests/fixtures` remain versioned. Ignoring a file
is not secret detection: review every future change before staging it.

`.gitattributes` fixes script/document text checkouts to LF for reproducible
Windows/Kali source transfer. Compare deployment SHA-256 hashes against the
actual working-tree artifact being copied, not a Git commit or blob identifier.

Useful local commands:

```powershell
git status --short --branch
git diff
git diff --cached
git log --oneline --decorate --all
git remote -v
```

Review/redact portfolio evidence separately before explicitly allowing it into
version control. Do not force-add runtime databases, raw telemetry, checkpoints,
credentials or original screenshots. Keep backups outside the repository.

Keep `--db C:\AEGIS-Runtime\aegis.db` explicit for operational commands. Git
operations do not migrate, reset or back up the runtime database, and must not
stop the collector or replace deployed exporter checkpoints.


## Phase 2/3 isolated engineering branch

`feature/phase2-phase3-detection-alerts` starts at tested develop `39b6f49`.
Logical commits implement common-event detections, separate alert persistence and
correlation, synthetic practical exercises, portability/interruption safeguards
and documentation. Use `git log --oneline --decorate` for exact local history.
The 339-test suite passes. No merge into main/develop or push is part of this
sprint; Phase 1 deployment and genuine acceptance are deferred to Phase 6.

Generated training stores, execution transcripts, genuine telemetry, alerts and
screenshots remain outside Git. The exercise generator refuses project, runtime
and incoming-evidence directories. Only explicitly synthetic fixture helpers and
reviewed source/config/docs are versioned. Rule mapping changes are versioned
separately from immutable event fingerprints; consult the rule catalogue.


## Phase 4 engineering branch

`feature/phase4-investigation-hunting` starts at `da7989c`. It adds only separate
case/hunting/IOC/report code, synthetic tests and documentation. The 339 baseline
code/tests remain unchanged; the current complete suite has 419 passing tests.
Logical local commits separate case/hunting/IOC storage, timeline/report/CLI work,
conservative journal event typing and documentation. No merge or push is part of
this sprint. Generated case DBs, IOC data and reports stay outside Git/OneDrive.
