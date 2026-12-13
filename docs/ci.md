# Prepared CI, not hosted validation

The manual workflow tests Python 3.12 on standard Windows/Ubuntu runners with
read-only repository permissions. It installs no project packages and requires
no secrets. All data is synthetic and temporary. Windows-specific PowerShell
cases skip on Linux; the local Windows result does not certify hosted Linux.
Workflow structure was reviewed locally; no hosted run or success badge exists.

Manual dispatch deliberately prevents initial private-repository pushes from
starting potentially billable CI. Review the owner account's included minutes,
storage and budgets before running private CI. Standard public runners have a
free tier; larger runners and storage can incur charges. No paid run is authorised.
Only after approval should automatic push/PR triggers be enabled.

Actions checkout/setup-python are external CI tooling under their upstream terms,
not vendored application packages. Their tagged versions should be reviewed and
pinned to trusted full commit SHAs before enabling untrusted contribution workflows.
