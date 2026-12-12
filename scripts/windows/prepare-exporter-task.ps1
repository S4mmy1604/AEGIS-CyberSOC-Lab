#requires -Version 5.1
<# Generates a DISABLED task XML only. Never registers, enables or runs a task. #>
[CmdletBinding()]
param(
    [string]$ExporterPath = 'C:\AEGIS-Lab\scripts\export-sysmon.ps1',
    [string]$CheckpointPath = (Join-Path $env:LOCALAPPDATA 'AEGIS-Lab\sysmon-export.checkpoint.json'),
    [Parameter(Mandatory = $true)][string]$XmlPath
)
$ErrorActionPreference = 'Stop'
try {
    if (-not (Test-Path -LiteralPath $ExporterPath -PathType Leaf)) { throw 'Exporter script missing' }
    if (-not (Test-Path -LiteralPath $CheckpointPath -PathType Leaf)) {
        throw 'Existing exporter checkpoint required; do not create a fresh baseline for scheduling.'
    }
    $state = Get-Content -LiteralPath $CheckpointPath -Raw | ConvertFrom-Json
    if ($state.Version -ne 1 -or $state.Machine -cne $env:COMPUTERNAME -or
        $state.LogName -cne 'Microsoft-Windows-Sysmon/Operational' -or
        [string]$state.LastRecordId -notmatch '^[1-9][0-9]*$' -or
        [string]$state.AnchorHash -notmatch '^[a-f0-9]{64}$') {
        throw 'Checkpoint is invalid or belongs to another machine/channel.'
    }
    $exporter = [IO.Path]::GetFullPath($ExporterPath)
    $checkpoint = [IO.Path]::GetFullPath($CheckpointPath)
    foreach ($argument in @($exporter, $checkpoint, [string]$state.OutputDirectory)) {
        if ($argument.Contains('"') -or $argument.Contains("`r") -or $argument.Contains("`n")) {
            throw 'Paths must not contain quotes or newlines'
        }
    }
    # Resolve the currently logged-in account locally; no password is requested.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $start = (Get-Date).AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss')
    $command = [Security.SecurityElement]::Escape((Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'))
    $arguments = [Security.SecurityElement]::Escape(
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $exporter +
        '" -OutputDirectory "' + $state.OutputDirectory + '" -CheckpointPath "' + $checkpoint + '"')
    $working = [Security.SecurityElement]::Escape([IO.Path]::GetDirectoryName($exporter))
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>AEGIS Sysmon export every minute. Prepared disabled; manually review before registration.</Description></RegistrationInfo>
  <Triggers><TimeTrigger><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>$start</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
  <Principals><Principal id="ExporterAccount"><UserId>$sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <Enabled>false</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="ExporterAccount"><Exec><Command>$command</Command><Arguments>$arguments</Arguments><WorkingDirectory>$working</WorkingDirectory></Exec></Actions>
</Task>
"@
    $path = [IO.Path]::GetFullPath($XmlPath)
    $stream = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($xml)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    Write-Host "Prepared DISABLED task XML: $path. Account SID=$sid. Checkpoint unchanged: $checkpoint"
    Write-Host 'No task registered or started. InteractiveToken requires this account to remain logged in.'
}
catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
