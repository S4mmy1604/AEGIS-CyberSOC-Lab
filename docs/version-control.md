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
