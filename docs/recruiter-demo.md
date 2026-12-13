# Five-minute synthetic demonstration

No genuine private dataset, external API, password or package installation is needed.
Use existing Python 3.12 and a current source checkout. See [prerequisites](../DEPENDENCIES.md).

## Minute 1: start an isolated demo

Windows PowerShell, from project root:

~~~powershell
$py = (Resolve-Path .venv/Scripts/python.exe).Path
$demo = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises/recruiter-' + [guid]::NewGuid().ToString('N'))
& $py -B -m backend.app.dashboard --exercise-dir $demo --init-exercise --port 8780
~~~

Use an unused port. Never stop the genuine dashboards to free a demo port.
If an address is already in use, select another unused port. Open the printed
loopback URL. Expected: SYNTHETIC label, 14 source events, 20 alerts, one seeded
case, two IOCs and 11 rules. No fixture command is actually executed.

## Minutes 2?4: explain the analyst workflow

Inspect an alert's source evidence, risk factors and mapped behaviours. Open the
seeded investigation and distinguish original evidence from analyst conclusions.
Demonstrate a filtered Linux hunt and local IOC observations. Explain why a
string match or correlation does not prove compromise.

## Minute 5: explain engineering confidence

Discuss negative controls, PAM companion exclusion, replay/deduplication and
separate source/alert/case stores. The seeded detection replay recognises 20
duplicate findings without adding alerts. The full suite currently has 486 tests (including two screenshot-publication checks).

Ctrl+C stops only this foreground synthetic server. To reuse it, restart with the
same exercise path and omit --init-exercise. Keep synthetic data separate from genuine.
Missing interpreter: use the portable [quickstart](getting-started.md).
Missing PowerShell on Linux: conditional tests skip; do not report skipped tests as passed.
Hosted Actions have not run; there is no hosted success badge.

AI assisted implementation; the user's personally performed genuine analyst
exercises are documented separately from this synthetic demonstration.
