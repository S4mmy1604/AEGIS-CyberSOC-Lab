# Manual CI and cost gates

The unchanged `.github/workflows/tests.yml` has only `workflow_dispatch`, read-only
contents permission, Python 3.12 and standard `ubuntu-latest`/`windows-latest` runners.
It runs `python -B -m unittest discover -s backend/tests -v`, installs no project
packages, requires no secrets, and uploads no artifacts or caches. Fixtures and
stores are isolated. Windows-only PowerShell checks can legitimately skip on Linux.
The local baseline passed 486 tests. [Hosted run 49179769249](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/runs/49179769249)
passed on both standard runners: Windows 486 passed (88.535s); Ubuntu 486 run,
473 passed and 13 Windows-only skips (9.318s); no failures/errors. An initial Windows
run exposed two short/long-path assertion mismatches, corrected in test expectations
without runtime changes. That failed run remains visible; no results were erased.
The final tagged commit must also pass both matrix jobs; its run is linked in the release.

## Run only after public visibility is separately approved

1. Confirm the repository is public and the selected main commit is the reviewed one.
2. Open Actions, select **Synthetic regression (manual approval)**, then **Run workflow**.
3. Select main and dispatch once. Review both matrix jobs, totals, skips and logs.
4. Record the tested commit. Add a CI badge only after a real applicable hosted result.

Standard GitHub-hosted runners in public repositories are free. Larger runners are
billable; do not replace the configured standard labels. Private/internal runner
usage consumes account allowance and can incur charges. No private run is authorised
by this guide. Account billing was not independently verified; keep private dispatch
on hold. No automatic push/PR triggers were added.

[GitHub billing terms](https://docs.github.com/en/billing/concepts/product-billing/github-actions).
The workflow's tagged checkout/setup-python actions are external tooling, not app
dependencies. Review/pin full trusted SHAs before enabling untrusted contribution workflows.
