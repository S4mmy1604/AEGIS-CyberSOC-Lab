# Portable synthetic quickstart

Use Python 3.12 and Git; no pip/npm dependencies are required. See
[platform prerequisites](../DEPENDENCIES.md). Start from the source root.

Windows PowerShell:

~~~powershell
python -m venv .venv
$py = (Resolve-Path .venv/Scripts/python.exe).Path
& $py -B -m unittest discover -s backend/tests -v
$lab = Join-Path $env:LOCALAPPDATA ('AEGIS-Exercises/demo-' + [guid]::NewGuid().ToString('N'))
& $py -B -m backend.app.dashboard --exercise-dir $lab --init-exercise --port 8765
~~~

Linux terminal (synthetic tests/dashboard only; Windows production deployment is separate):

~~~bash
python3 -m venv .venv
.venv/bin/python -B -m unittest discover -s backend/tests -v
lab=$(mktemp -d)/aegis-demo
.venv/bin/python -B -m backend.app.dashboard --exercise-dir "$lab" --init-exercise --port 8765
~~~

These are future user-executed setup commands, not actions run during documentation.
Use an unused port; never stop an existing dashboard to run a demo. Open localhost
on the selected port. Expected synthetic seed: 14 events, 20 alerts, 11 rules,
one case and two IOCs. Ctrl+C stops only this foreground demo. Restart with the
same exercise directory and omit --init-exercise. Windows-specific tests may skip
on Linux; report those skips honestly. Do not point exercises at genuine stores.
