# Phase 7.7 publication acceptance

## Verified publication controls

The owner explicitly approved public visibility and the disclosed historical lab
address/account examples. Anonymous API and repository-page access passed. Description
and fourteen topics are configured. Private Vulnerability Reporting is enabled and
verified. Only main and explicitly reviewed release tags are published; rc.1/rc.2
remain unchanged. No original operational service or evidence was deployed or edited.

All 17 public PNGs were independently downloaded without authentication and matched
approved SHA256 values. Branding, both case studies, architecture and technical report
were publicly retrieved. The ten diagrams match the previously individually inspected
GitHub official-renderer output; screenshot provenance remains explicit. README now
includes an actual GitHub Actions badge, added only after a successful matrix run.

## Actual hosted results

[Run 49179769249](https://github.com/S4mmy1604/AEGIS-CyberSOC-Lab/actions/runs/49179769249)
on test-portability commit c3a000c passed:

| Runner | Run | Passed | Failed/errors | Skipped | Test time |
|---|---:|---:|---:|---:|---:|
| windows-latest | 486 | 486 | 0 | 0 | 88.535s |
| ubuntu-latest | 486 | 473 | 0 | 13 | 9.318s |

The preceding run failed two Windows assertions because RUNNER~1 and the expanded
runner profile represented the same location. Expected paths now use canonical
resolution; original source/checkpoint identity assertions remain strict. No tests
were removed, disabled or skipped to hide a failure. Ubuntu's 13 skips are existing
Windows PowerShell-only harness cases. Initial failures remain in GitHub history.

The badge/acceptance documentation commit receives its own matrix validation before
v0.1.0 tagging. The GitHub release and private final receipt identify that exact run,
commit and final totals. CI runs only on the standard public Windows/Ubuntu runners;
no larger runners, caches, uploaded artifacts or private workflow dispatch are used.

## Decision and scope

Public portfolio preparation passes the stated laboratory controls. Final release
creation is conditional on both exact-commit CI jobs succeeding. This does not certify
enterprise production readiness or validate all eleven rules against genuine attacks.
Known limits and upstream notices remain in the README, technical report and release
notes. Private originals, full hashes/mappings and sealed acceptance packages remain
outside Git. Pattern scans are bounded checks, not guarantees of exhaustive detection.

## Pin the project

On your GitHub profile, choose Customize your pins, select AEGIS-CyberSOC-Lab and
Save pins. This is the owner's remaining presentation action, not an automated change.
