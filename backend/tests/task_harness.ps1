# SYNTHETIC task-preparation fixture. Does not access Task Scheduler or Sysmon.
param([string]$TaskScript, [string]$TestRoot)
$ErrorActionPreference = 'Stop'
$exporter = Join-Path $TestRoot 'exporter.ps1'
$checkpoint = Join-Path $TestRoot 'checkpoint.json'
$xml = Join-Path $TestRoot 'task.xml'
[IO.File]::WriteAllText($exporter, '# Synthetic placeholder; never executed')
$state = [ordered]@{
    Version = 1; Machine = $env:COMPUTERNAME; LogName = 'Microsoft-Windows-Sysmon/Operational'
    LastRecordId = 123; AnchorHash = ('a' * 64); OutputDirectory = '\\VBOXSVR\AEGIS-Transfer'
}
$original = ConvertTo-Json -InputObject $state
[IO.File]::WriteAllText($checkpoint, $original)
& $TaskScript -ExporterPath $exporter -CheckpointPath $checkpoint -XmlPath $xml
if ([IO.File]::ReadAllText($checkpoint) -cne $original) { throw 'Checkpoint changed during preparation' }
if (-not [IO.File]::Exists($xml)) { throw 'No task XML generated' }
