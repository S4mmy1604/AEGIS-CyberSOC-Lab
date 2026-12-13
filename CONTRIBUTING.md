# Contributing to AEGIS CyberSOC Lab

Author and project owner for review: Swayam. Proposed GitHub location:
S4mmy1604/AEGIS-CyberSOC-Lab. The remote repository has not been created or configured.

## Current approval boundary

Phase 7.2 prepares local publication protections only. Root README replacement,
runbook reconciliation, redacted evidence publication, CI, branch integration
and GitHub publication require their later approvals. The owner approved MIT for original code they have rights to license; root LICENSE applies. Third-party terms remain separate.

## Safe changes

- Work on a separate branch/worktree, not the checkout serving live processes.
- Keep application changes separate from publication/docs changes.
- Use synthetic fixtures and temporary SQLite databases for tests.
- Never reset deployed cursors, re-import historical batches, alter original
  evidence, prune Git objects or change analyst decisions to make tests pass.
- Do not add third-party packages without a demonstrated requirement and review.
- Use parameterised SQL, explicit writable-store boundaries and existing
  optimistic versions and audit APIs.
- Submit only material you own or have permission to redistribute, with notices.
- Never use forced staging to bypass an evidence or asset ignore rule.

## Validation

From the candidate worktree, use an existing Python 3.12 interpreter:

~~~powershell
& $aegisPy -B -m unittest discover -s backend/tests -v
& $aegisPy -B -m unittest discover -s backend/tests -p test_publication_safety.py -v
~~~

The variable represents your existing interpreter path; it is not a new package
installation. The complete suite includes the publication tests. Git is needed
for those tests, which initialise temporary synthetic repositories only.
PowerShell-dependent tests report skips where Windows PowerShell is unavailable;
do not relabel platform skips as passes. Do not target a live runtime database.

## Evidence, identity and review

Only original synthetic fixtures stay in backend/tests. Public genuine case
studies must be approved redacted derivatives, labelled with their provenance.
Review [asset controls](docs/portfolio/assets/README.md) before adding any image.
The ignore file cannot detect personal data embedded in otherwise allowed text.

Use the exact GitHub-provided noreply email for future commits if you choose
that identity. Do not invent it, rewrite old authors or change shared worktree
configuration without review. See [identity instructions](docs/publication/git-identity.md).

A change summary should explain the problem, behaviour, safety boundary,
meaningful tests and limitations. Use factual statements about your engineering
and hands-on work; acknowledge assistance where applicable. Do not claim
enterprise readiness, real compromise or independent validation of unavailable
network-practical screenshots.
