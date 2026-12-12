#requires -Version 5.1
# SYNTHETIC fixtures only. Get-WinEvent is mocked; no genuine logs/share accessed.
param([string]$Exporter, [string]$TestRoot, [string]$Scenario)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. $Exporter
$output = Join-Path $TestRoot 'transfer'
$checkpoint = Join-Path $TestRoot 'state\checkpoint.json'
[void][IO.Directory]::CreateDirectory($output)
$script:Records = @()
$script:ReadDenied = $false
$script:Queries = @()

function New-SyntheticRecord {
    param([long]$Id, [int]$EventId = 1)
    $record = [pscustomobject]@{
        RecordId = $Id; Id = $EventId; MachineName = 'SYNTHETIC-VM.example.invalid'
        TimeCreated = [datetime]::SpecifyKind([datetime]::Parse('2024-01-01T00:00:00'), [DateTimeKind]::Utc)
        Message = "Process Create:`r`nUtcTime: 2024-01-01 00:00:00.000`r`nImage: C:\Synthetic\demo.exe`r`nCommandLine: demo.exe`r`nParentImage: C:\Synthetic\parent.exe`r`nProcessGuid: synthetic-$Id`r`nProcessId: 42`r`nUser: SYNTHETIC\user"
    }
    $record | Add-Member ScriptMethod ToXml { '<SyntheticEvent>' + $this.RecordId + ':' + $this.Message + '</SyntheticEvent>' }
    return $record
}

function Get-WinEvent {
    [CmdletBinding()]
    param([string]$LogName, [string]$FilterXPath, [int]$MaxEvents, [switch]$Oldest)
    if ($script:ReadDenied) { throw [UnauthorizedAccessException]::new('Synthetic log permission denial') }
    if ($LogName -ne 'Microsoft-Windows-Sysmon/Operational') { throw 'Wrong log channel' }
    $script:Queries += $FilterXPath
    $selected = @($script:Records)
    if ($FilterXPath -match 'EventID=1') { $selected = @($selected | Where-Object Id -eq 1) }
    if ($FilterXPath -match 'EventRecordID > (\d+)') {
        $cursor = [long]$Matches[1]
        $selected = @($selected | Where-Object RecordId -gt $cursor)
    }
    elseif ($FilterXPath -match 'EventRecordID=(\d+)') {
        $cursor = [long]$Matches[1]
        $selected = @($selected | Where-Object RecordId -eq $cursor)
    }
    $selected = @($selected | Sort-Object RecordId -Descending:(-not $Oldest) | Select-Object -First $MaxEvents)
    if ($selected.Count -eq 0) {
        $errorRecord = New-Object Management.Automation.ErrorRecord ([Exception]::new('Synthetic empty query')), 'NoMatchingEventsFound', ([Management.Automation.ErrorCategory]::ObjectNotFound), $null
        $PSCmdlet.ThrowTerminatingError($errorRecord)
    }
    $selected
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}
function Export-TestBatch { Invoke-AegisExport -OutputDirectory $output -CheckpointPath $checkpoint -InitialBatchSize 2 -BatchSize 2 }
function Get-State { [IO.File]::ReadAllText($checkpoint) | ConvertFrom-Json }
function Assert-Failure {
    param([scriptblock]$Action, [string]$Pattern)
    $failed = $false
    try { & $Action }
    catch {
        $failed = $true
        Assert-True ($_.Exception.Message -match $Pattern) "Unexpected failure: $($_.Exception.Message)"
    }
    Assert-True $failed 'Expected operation to fail'
}
$script:Records = @(New-SyntheticRecord 1; New-SyntheticRecord 2 3; New-SyntheticRecord 3; New-SyntheticRecord 5)

switch ($Scenario) {
    'initial' {
        Export-TestBatch
        Assert-True ((Get-State).LastRecordId -eq 5) 'Initial checkpoint'
        $files = @(Get-ChildItem $output -Filter '*.json')
        Assert-True ($files.Count -eq 1) 'One completed batch'
        $data = [IO.File]::ReadAllText($files[0].FullName) | ConvertFrom-Json
        Assert-True (($data.EventRecordID -join ',') -eq '3,5') 'Small recent batch ascending'
        Assert-True (@(Get-ChildItem $output -Filter '*.tmp').Count -eq 0) 'Closed and renamed temporary file'
    }
    'incremental' {
        Export-TestBatch
        $script:Records += @(New-SyntheticRecord 6; New-SyntheticRecord 7; New-SyntheticRecord 8)
        Export-TestBatch
        Assert-True ((Get-State).LastRecordId -eq 7) 'Oldest backlog first, never skip 6'
        Export-TestBatch
        Assert-True ((Get-State).LastRecordId -eq 8) 'Backlog drained'
        $before = [IO.File]::ReadAllText($checkpoint)
        Export-TestBatch
        Assert-True ([IO.File]::ReadAllText($checkpoint) -ceq $before) 'No new events leaves state unchanged'
        Assert-True (@(Get-ChildItem $output -Filter '*.json').Count -eq 3) 'No empty batch'
    }
    'zero' {
        $script:Records = @()
        Export-TestBatch
        Assert-True (-not (Test-Path $checkpoint)) 'No initial checkpoint without events'
        Assert-True (@(Get-ChildItem $output).Count -eq 0) 'No empty files'
    }
    'share' {
        $output = Join-Path $TestRoot 'unreachable'
        Assert-Failure { Export-TestBatch } 'unavailable'
        Assert-True (-not (Test-Path $checkpoint)) 'Unreachable share does not advance'
    }
    'permission' {
        Export-TestBatch
        $before = [IO.File]::ReadAllText($checkpoint)
        $script:ReadDenied = $true
        Assert-Failure { Export-TestBatch } 'permission denial'
        Assert-True ([IO.File]::ReadAllText($checkpoint) -ceq $before) 'Log access errors preserve checkpoint'
    }
    'writefailure' {
        Export-TestBatch
        $before = [IO.File]::ReadAllText($checkpoint)
        $script:Records += New-SyntheticRecord 6
        function Publish-AegisBatch { throw [UnauthorizedAccessException]::new('Synthetic share write permission failure') }
        Assert-Failure { Export-TestBatch } 'share write permission'
        Assert-True ([IO.File]::ReadAllText($checkpoint) -ceq $before) 'Failed final publication preserves state'
        Assert-True (@(Get-ChildItem $output -Filter '*.json').Count -eq 1) 'No extra final batch'
    }
    'rollover' {
        Export-TestBatch
        $before = [IO.File]::ReadAllText($checkpoint)
        $script:Records = @(New-SyntheticRecord 6; New-SyntheticRecord 7)
        Assert-Failure { Export-TestBatch } 'continuity lost'
        Assert-True ([IO.File]::ReadAllText($checkpoint) -ceq $before) 'No automatic rollover reset'
    }
    'reset' {
        Export-TestBatch
        $script:Records = @(New-SyntheticRecord 1; New-SyntheticRecord 5)
        $script:Records[1].Message = 'SYNTHETIC changed log generation'
        Assert-Failure { Export-TestBatch } 'continuity lost'
    }
    'corrupt' {
        Export-TestBatch
        [IO.File]::WriteAllText($checkpoint, '{broken')
        Assert-Failure { Export-TestBatch } '.'
        Assert-True ([IO.File]::ReadAllText($checkpoint) -ceq '{broken') 'Corrupt checkpoint not replaced'
    }
    'collision' {
        $final = Join-Path $output 'existing.json'
        $tmp = Join-Path $output 'new.tmp'
        [IO.File]::WriteAllText($final, 'original evidence')
        Assert-Failure { Publish-AegisBatch $tmp $final 'new evidence' } '.'
        Assert-True ([IO.File]::ReadAllText($final) -ceq 'original evidence') 'Existing batch never overwritten'
        Assert-True (Test-Path $tmp) 'Unpublished temporary file retained'
    }
    'checkpointfailure' {
        Export-TestBatch
        $before = [IO.File]::ReadAllText($checkpoint)
        $script:Records += New-SyntheticRecord 6
        $save = ${function:Save-AegisCheckpoint}
        function Save-AegisCheckpoint { throw 'Synthetic checkpoint write failed' }
        Assert-Failure { Export-TestBatch } 'checkpoint write failed'
        Assert-True ([IO.File]::ReadAllText($checkpoint) -ceq $before) 'Published batch but cursor unchanged'
        Set-Item function:Save-AegisCheckpoint $save
        Export-TestBatch
        Assert-True ((Get-State).LastRecordId -eq 6) 'Replay recovers'
        Assert-True (@(Get-ChildItem $output -Filter '*.json').Count -eq 3) 'Replay uses unique new batch'
    }
    'lock' {
        Export-TestBatch
        $handle = [IO.File]::Open($checkpoint + '.lock', 'Open', 'ReadWrite', 'None')
        try { Assert-Failure { Export-TestBatch } '.' }
        finally { $handle.Dispose() }
        Assert-True (@(Get-ChildItem $output -Filter '*.json').Count -eq 1) 'Concurrent invocation rejected'
    }
    default { throw "Unknown test scenario: $Scenario" }
}
Write-Host "PASS: $Scenario (synthetic fixtures only)"
