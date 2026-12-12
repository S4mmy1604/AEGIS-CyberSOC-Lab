# AEGIS-BUG-002: consistent host database paths

Status: source implemented; controlled collector cutover pending.

The database CLI defaulted to a stale OneDrive `data/aegis.db`, while the collector
defaulted to account-dependent LOCALAPPDATA. Both now share
`C:\AEGIS-Runtime\aegis.db` through `backend/app/runtime.py`. Explicit `--db`
continues to support isolated review stores. No database is moved or opened by
importing this module. Count/recent use SQLite read-only connections.

Production collector commands use `--require-existing-db` to reject an absent
store rather than silently establish an empty baseline. Init/import retain their
explicit creation behavior and create missing parent directories. Six isolated
regressions cover shared defaults, account independence, explicit overrides,
missing-store refusal and read-only queries. No schema/fingerprint change.

Deployment and rollback: follow [the consolidated procedure](../phase1-acceptance.md).
Always pass the established database explicitly, including when reverting source.
Do not copy an older project database over the runtime store.
