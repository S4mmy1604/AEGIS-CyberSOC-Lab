#requires -Version 5.1
<#
Manual Sysmon exporter. Dot sourcing defines functions without running an export.
Publish immutable batches via same-directory .tmp -> .json rename.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = '\\VBOXSVR\AEGIS-Transfer',
    [string]$CheckpointPath = (Join-Path $env:LOCALAPPDATA 'AEGIS-Lab\sysmon-export.checkpoint.json'),
    [ValidateRange(1, 10000)][int]$InitialBatchSize = 20,
    [ValidateRange(1, 10000)][int]$BatchSize = 1000
)

function Read-AegisEvents {
    param([string]$LogName, [string]$XPath, [int]$Limit, [switch]$Oldest)
    $query = @{ LogName = $LogName; FilterXPath = $XPath; MaxEvents = $Limit; ErrorAction = 'Stop' }
    if ($Oldest) { $query.Oldest = $true }
    try { Get-WinEvent @query }
    catch {
        # Only an empty result is normal. Access/channel/provider errors must fail.
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
}

function Get-AegisRecordHash {
    param($Record)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Record.ToXml())
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Write-AegisNewFile {
    param([string]$Path, [string]$Content)
    # CreateNew refuses to overwrite even an unexpected filename collision.
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($Content)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
}

function Publish-AegisBatch {
    param([string]$TemporaryPath, [string]$FinalPath, [string]$Json)
    Write-AegisNewFile -Path $TemporaryPath -Content $Json
    # Same-directory rename; File.Move fails if the final path already exists.
    [IO.File]::Move($TemporaryPath, $FinalPath)
}

function Save-AegisCheckpoint {
    param([string]$Path, $State)
    $temporary = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    Write-AegisNewFile -Path $temporary -Content (ConvertTo-Json -InputObject $State -Depth 4)
    if ([IO.File]::Exists($Path)) {
        [IO.File]::Replace($temporary, $Path, [NullString]::Value)
    }
    else { [IO.File]::Move($temporary, $Path) }
}

function Assert-AegisAnchor {
    param([string]$LogName, [long]$RecordId, [string]$Hash)
    $anchor = @(Read-AegisEvents -LogName $LogName -XPath "*[System[EventRecordID=$RecordId]]" -Limit 1)
    if ($anchor.Count -ne 1 -or (Get-AegisRecordHash $anchor[0]) -ne $Hash) {
        throw 'Log continuity lost: checkpoint record is missing or changed (rollover/clear/reset). No automatic reset. Preserve state, recover archived EVTX and reconcile before starting a new checkpoint.'
    }
}

function Invoke-AegisExport {
    [CmdletBinding()]
    param(
        [string]$OutputDirectory,
        [string]$CheckpointPath,
        [ValidateRange(1, 10000)][int]$InitialBatchSize = 20,
        [ValidateRange(1, 10000)][int]$BatchSize = 1000
    )
    $ErrorActionPreference = 'Stop'
    $logName = 'Microsoft-Windows-Sysmon/Operational'
    $output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
    $checkpoint = [IO.Path]::GetFullPath($CheckpointPath)
    if ($checkpoint.StartsWith('\\') -or $checkpoint -notmatch '^[A-Za-z]:\\') {
        throw 'CheckpointPath must be on a local Windows VM drive, not a network share.'
    }
    if ($checkpoint.StartsWith($output + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Keep the local checkpoint outside the transfer directory.'
    }
    $parent = [IO.Path]::GetDirectoryName($checkpoint)
    [void][IO.Directory]::CreateDirectory($parent)
    # Exclusive file handle prevents two exporters from racing the same cursor.
    $lock = [IO.File]::Open($checkpoint + '.lock', [IO.FileMode]::OpenOrCreate,
                          [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        if (-not [IO.Directory]::Exists($output)) {
            throw "Transfer directory unavailable or inaccessible: $output. Checkpoint unchanged."
        }
        $state = $null
        if ([IO.File]::Exists($checkpoint)) {
            $state = [IO.File]::ReadAllText($checkpoint) | ConvertFrom-Json -ErrorAction Stop
            if ($state.Version -ne 1 -or $state.LogName -cne $logName -or
                $state.Machine -cne $env:COMPUTERNAME -or $state.OutputDirectory -ine $output -or
                [string]$state.LastRecordId -notmatch '^[1-9][0-9]*$' -or
                [string]$state.AnchorHash -notmatch '^[a-f0-9]{64}$') {
                throw 'Invalid checkpoint or machine/channel/destination mismatch. Refusing to reset it.'
            }
            $lastId = [long]$state.LastRecordId
            Assert-AegisAnchor -LogName $logName -RecordId $lastId -Hash $state.AnchorHash
            # Oldest first is essential: a bounded newest-first query would skip backlog.
            $records = @(Read-AegisEvents -LogName $logName -XPath "*[System[(EventID=1) and (EventRecordID > $lastId)]]" -Limit $BatchSize -Oldest)
        }
        else {
            Write-Warning "First run intentionally selects only the latest $InitialBatchSize Event ID 1 records; older history is not exported."
            $records = @(Read-AegisEvents -LogName $logName -XPath '*[System[EventID=1]]' -Limit $InitialBatchSize)
        }
        if ($records.Count -eq 0) {
            Write-Host 'No new Sysmon Event ID 1 records. No batch written; checkpoint unchanged.'
            return
        }
        $records = @($records | Sort-Object RecordId)
        $previousId = if ($null -ne $state) { [long]$state.LastRecordId } else { 0L }
        $payload = @(
            foreach ($record in $records) {
                if ($record.Id -ne 1 -or [long]$record.RecordId -le $previousId -or
                    $null -eq $record.TimeCreated -or $null -eq $record.Message) {
                    throw 'Unexpected/missing event metadata or message; refusing partial export.'
                }
                $previousId = [long]$record.RecordId
                [pscustomobject][ordered]@{
                    EventID = [int]$record.Id
                    Computer = $record.MachineName
                    # Keep DateTime typed: PS 5.1 ConvertTo-Json emits /Date(milliseconds)/.
                    TimeCreated = $record.TimeCreated
                    Message = $record.Message
                    EventRecordID = [long]$record.RecordId
                }
            }
        )
        $lastRecord = $records[-1]
        $anchorHash = Get-AegisRecordHash $lastRecord
        # Recheck continuity after reading/rendering, before publishing anything.
        if ($null -ne $state) {
            Assert-AegisAnchor -LogName $logName -RecordId ([long]$state.LastRecordId) -Hash $state.AnchorHash
        }
        Assert-AegisAnchor -LogName $logName -RecordId ([long]$lastRecord.RecordId) -Hash $anchorHash
        $name = 'sysmon-' + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ') + '-' + [guid]::NewGuid().ToString('N')
        $temporary = Join-Path $output ($name + '.tmp')
        $final = Join-Path $output ($name + '.json')
        $json = ConvertTo-Json -InputObject $payload -Depth 4
        Publish-AegisBatch -TemporaryPath $temporary -FinalPath $final -Json $json
        # If this commit fails, retain the published batch and old checkpoint.
        # The next invocation may replay; host event fingerprints deduplicate it.
        $nextState = [ordered]@{
            Version = 1; Machine = $env:COMPUTERNAME; LogName = $logName
            OutputDirectory = $output; LastRecordId = [long]$lastRecord.RecordId
            AnchorHash = $anchorHash; LastBatch = [IO.Path]::GetFileName($final)
        }
        Save-AegisCheckpoint -Path $checkpoint -State $nextState
        Write-Host "Published $($payload.Count) events: $final; checkpoint EventRecordID=$($lastRecord.RecordId)"
    }
    finally { $lock.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-AegisExport -OutputDirectory $OutputDirectory -CheckpointPath $CheckpointPath -InitialBatchSize $InitialBatchSize -BatchSize $BatchSize
    }
    catch {
        Write-Error "Export failed; do not reset the checkpoint or remove evidence. Retry after resolving the error. $($_.Exception.Message)" -ErrorAction Continue
        exit 1
    }
}
