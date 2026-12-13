# Current operational guidance

This page records boundaries, not authorisation to restart the accepted pipeline.
The established host database is C:/AEGIS-Runtime/aegis.db. Preserve all existing
source tables and collector batch receipts. Historical project data/aegis.db is
not the active database and must not be restored over it.

The verified collector configuration is:

~~~powershell
& $py -B -m backend.app.collector --input-dir C:/AEGIS-Transfer --linux-subdir kali --db C:/AEGIS-Runtime/aegis.db --require-existing-db --interval 10
~~~

Execute only during an approved cutover after checking current process identities
and lock ownership. Never start a competing instance or delete its persistent
lock. The launcher and Python worker are one instance. Ctrl+C in the owning
console is the normal controlled stop. This phase executes none of those actions.

Windows exporter defaults may supply omitted task parameters. Resolve them from
the verified exporter under the original task account; verify executable hash,
existing checkpoint identity and EventRecordID anchor before incremental export.
Do not guess a checkpoint or initialise a replacement. Preserve the shared output
protocol: close a temporary file, then publish a unique completed JSON file.

Do not change or bypass execution policy to run live validation. Use the already
verified manual PowerShell functions/receipts under the established account.
There is no universal safe copy-paste replacement for its account-specific gates.
Older bypass commands below historical banners are not current recommendations.
Isolated automated test-child flags are distinct from live VM policy changes.

Linux live scripts are the verified adjacent exporter/helper pair in the mounted
share. Use the established local cursor with explicit --checkpoint and
--require-checkpoint under its established owner. All-accessible means accessible
to that account; pre-transition historical journal coverage remains unassessed.
Never rewind a cursor, change ownership to evade checks or replay old batches.

For public SSH examples configure approved values rather than copy private addresses:

~~~powershell
$KaliHost = Read-Host 'Authorised lab endpoint'
$LabAccount = Read-Host 'Approved lab account'
ssh -o StrictHostKeyChecking=yes "$LabAccount@$KaliHost"
~~~

No password belongs in a command. This is a normal session example, not a request
for further failed logins. No simulations are required for publication preparation.
