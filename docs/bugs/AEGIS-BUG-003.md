# AEGIS-BUG-003: collector single-instance locking

Status: implemented; existing pre-lock collector still requires controlled cutover.

Each collector invocation, including --once, holds a nonblocking OS lock at
`<resolved database>.collector.lock` before opening SQLite, initializing tables
or scanning evidence. Windows uses msvcrt byte-range locking; POSIX uses flock.
Contention fails with exit 1 and an actionable log. Other database files can have
independent collectors. SQLite retains its own transaction locking; busy timeout
is ten seconds. Startup logs PID, interval, source directories and lock location.

The file persists after exit. Its PID is diagnostic metadata, not proof of a live
owner. Never delete a lock to bypass contention. Closing the handle releases the
lock on Ctrl+C, exceptions or process exit. Relative aliases are resolved; using
hard links to the same database or changing the lock file externally is unsupported.

Eight isolated regressions exercise real subprocess contention/release, exception
cleanup, aliases, independent stores, refusal before DB access and Ctrl+C.
These tests do not target the active collector or runtime paths.

Important: an older collector does not acquire this lock. The first deployment
must verify its shutdown manually before starting the new foreground command.
A virtual-environment launcher and its Python child represent one instance.
See [controlled deployment and rollback](../phase1-acceptance.md).
