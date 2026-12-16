#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Exe,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [ValidateRange(1,5)][int]$Rounds = 3,
    [ValidateSet('3','8','14')][int[]]$FileCounts = @(3,8,14),
    [string]$ReportPath = '.\diagnostics-benchmark.json'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$FileCounts.Count -or @($FileCounts | Sort-Object -Unique).Count -ne $FileCounts.Count) { throw 'Specify distinct workload sizes' }
$exePath = (Resolve-Path -LiteralPath $Exe).ProviderPath
$hash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
if ($hash -ine $ExpectedSha256) { throw 'Unexpected executable SHA-256' }
$reportFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
if (Test-Path -LiteralPath $reportFull) { throw 'Report already exists; choose a new path' }
$os = Get-CimInstance Win32_OperatingSystem
$cpu = @(Get-CimInstance Win32_Processor | Select-Object -First 1)[0]
if ($cpu.Architecture -ne 9) { throw 'Expected x64 Windows' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this benchmark without elevation'
    }
} finally { $identity.Dispose() }
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('LockPeek-benchmark-' + [guid]::NewGuid().ToString('N'))
if ($root -notmatch '^[A-Za-z]:\\' -or $root.Length -gt 200) { throw 'Unsupported temporary path' }
New-Item -ItemType Directory -Path $root | Out-Null
$streams = [System.Collections.Generic.List[System.IO.FileStream]]::new()
$records = [System.Collections.Generic.List[object]]::new()
$ownedFiles = [System.Collections.Generic.List[string]]::new()
$ownedDirectories = [System.Collections.Generic.List[string]]::new()
function PlainDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected fixture directory type'
    }
}
function PlainAncestors([string]$Path) {
    $directory = [System.IO.DirectoryInfo]::new($Path)
    while ($null -ne $directory) {
        PlainDirectory $directory.FullName
        $directory = $directory.Parent
    }
}

function Invoke-Observation([string]$Mode, [string[]]$Paths, [string]$Directory) {
    PlainAncestors $root
    if ($Mode -eq 'folder') {
        $argument = '--diagnose-folder "' + $Directory + '"'
    } else {
        $argument = '--diagnose ' + (($Paths | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    }
    # Own the process reference directly. Windows PowerShell 5.1
    # Start-Process -PassThru can lose the exit-code observation.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $exePath
    $start.Arguments = $argument
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $started = $false
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $started = $process.Start()
        if (!$started) { throw 'Observation process not started' }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(150000)) { throw 'Observation exceeded process deadline' }
        if (!$output.Wait(5000) -or !$errors.Wait(5000)) { throw 'Observation output drain exceeded deadline' }
        $clock.Stop()
        $exitCode = $process.ExitCode
        if ($null -eq $exitCode -or $exitCode -notin @(0,1)) {
            $detail = $errors.Result
            if ($detail.Length -gt 1024) { $detail = $detail.Substring(0,1024) }
            throw "Observation failed: mode=$Mode exit=$exitCode stderr=$detail"
        }
        $jsonLines = $output.Result
    } finally {
        try {
            if ($started -and !$process.HasExited) {
                # Only the retained process created by this fixture.
                $process.Kill()
                [void]$process.WaitForExit(5000)
            }
        } finally { $process.Dispose() }
    }
    $reader = [IO.StringReader]::new($jsonLines)
    try {
        $rows = @(while ($null -ne ($line = $reader.ReadLine())) {
            ConvertFrom-Json -InputObject $line
        })
    } finally { $reader.Dispose() }
    if ($Mode -eq 'folder') {
        if ($rows.Count -ne ($Paths.Count + 1) -or $rows[0].kind -ne 'folder' -or
            $rows[0].path -cne $Directory -or $rows[0].files_selected -ne $Paths.Count -or
            $rows[0].enumeration_incomplete -ne $false -or $rows[0].recursive -ne $false -or
            $rows[0].directory_handles_inspected -ne $false -or $rows[0].lock_release_guaranteed -ne $false) {
            throw 'Unexpected direct-folder scope'
        }
        $rows = @($rows | Select-Object -Skip 1)
    }
    if ($rows.Count -ne $Paths.Count) { throw 'Unexpected file observation count' }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i=0; $i -lt $rows.Count; $i++) {
        $row = $rows[$i]
        if ($row.schema -ne 1 -or $row.index -ne $i -or $row.path -cnotin $Paths -or
            !$seen.Add([string]$row.path) -or !$row.target_identity_known -or !$row.file_id -or
            $row.status -notin @('complete','incomplete') -or $row.lock_release_guaranteed -ne $false -or
            !(@($row.holders | Where-Object { $_.pid -eq $PID -and $_.match -eq 'file_id' -and $_.creation }).Count)) {
            throw "Missing or inconsistent owned-file evidence at row $i"
        }
        if ($Mode -ne 'folder' -and $row.path -cne $Paths[$i]) { throw 'Explicit input order changed' }
        if (($row.status -eq 'incomplete') -ne [bool]$row.incomplete) { throw 'Inconsistent uncertainty' }
    }
    if (($exitCode -eq 1) -ne (@($rows | Where-Object { $_.incomplete }).Count -gt 0)) {
        throw 'Exit status does not match per-file uncertainty'
    }
    if ($seen.Count -ne $Paths.Count) { throw 'Missing expected path' }
    $snapshots = 0
    $groupedRows = 0
    if ($Mode -ne 'single') {
        for ($i=0; $i -lt $rows.Count; $i+=3) {
            $count = [Math]::Min(3, $rows.Count - $i)
            for ($j=$i; $j -lt ($i+$count); $j++) {
                if ($count -gt 1) {
                    if ($rows[$j].shared_snapshot -ne $true -or $rows[$j].group_target_count -ne $count -or
                        $rows[$j].group_snapshot_count -ne 2) { throw 'Missing expected shared inspection/confirmation' }
                    $groupedRows++
                } elseif ($rows[$j].shared_snapshot -ne $false -or $rows[$j].group_target_count -ne 0) {
                    throw 'Single-file remainder falsely claims shared work'
                }
            }
            if ($count -gt 1) { $snapshots += $rows[$i].group_snapshot_count }
        }
    } elseif ($rows[0].shared_snapshot -ne $false -or $rows[0].group_target_count -ne 0) {
        throw 'Individual baseline falsely claims grouped work'
    }
    [pscustomobject]@{
        wall_ms = $clock.Elapsed.TotalMilliseconds
        incomplete_files = @($rows | Where-Object { $_.incomplete }).Count
        grouped_files = $groupedRows
        reported_shared_snapshots = $snapshots
        evidence = @($rows | Select-Object index,path,status,incomplete,volume,file_id,elapsed_ms,shared_snapshot,group_target_count,group_snapshot_count,inaccessible_processes,uninspectable,skipped_path_queries)
    }
}

function Measure-Workload([string]$Mode,[string[]]$Paths,[string]$Directory) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $observations = @()
    if ($Mode -eq 'single') {
        foreach ($path in $Paths) { $observations += Invoke-Observation 'single' @($path) '' }
    } else { $observations += Invoke-Observation $Mode $Paths $Directory }
    $clock.Stop()
    [pscustomobject]@{
        mode = $Mode
        wall_ms = ($observations | Measure-Object -Property wall_ms -Sum).Sum
        fixture_wall_ms = $clock.Elapsed.TotalMilliseconds
        incomplete_files = ($observations | Measure-Object -Property incomplete_files -Sum).Sum
        grouped_files = ($observations | Measure-Object -Property grouped_files -Sum).Sum
        reported_shared_snapshots = ($observations | Measure-Object -Property reported_shared_snapshots -Sum).Sum
        observations = $observations
    }
}
function Median([double[]]$Values) {
    $sorted = @($Values | Sort-Object)
    $middle = [int][Math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2) { return $sorted[$middle] }
    return ($sorted[$middle-1] + $sorted[$middle]) / 2
}

try {
    PlainAncestors $root
    foreach ($count in $FileCounts) {
        $directory = Join-Path $root ("files-$count")
        New-Item -ItemType Directory -Path $directory | Out-Null
        $ownedDirectories.Add($directory)
        PlainAncestors $directory
        $paths = @()
        $hashes = @{}
        for ($i=1; $i -le $count; $i++) {
            $path = Join-Path $directory ('file-{0:00}.txt' -f $i)
            $stream = [System.IO.File]::Open($path,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write,([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
            $ownedFiles.Add($path)
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes("LockPeek owned fixture $count/$i")
                $stream.Write($bytes,0,$bytes.Length)
            } finally { $stream.Dispose() }
            $streams.Add([System.IO.File]::Open($path,[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)))
            $paths += $path
            $hashes[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
        $mode = if ($count -eq 14) { 'folder' } else { 'batch' }
        # Warm both paths once; exclude warmup from measurements.
        [void](Measure-Workload 'single' $paths $directory)
        [void](Measure-Workload $mode $paths $directory)
        for ($round=1; $round -le $Rounds; $round++) {
            $order = if ($round % 2) { @('single',$mode) } else { @($mode,'single') }
            foreach ($kind in $order) {
                $result = Measure-Workload $kind $paths $directory
                $result | Add-Member -NotePropertyName file_count -NotePropertyValue $count
                $result | Add-Member -NotePropertyName round -NotePropertyValue $round
                $records.Add($result)
            }
        }
        foreach ($path in $paths) {
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $hashes[$path]) { throw 'Owned fixture file changed' }
        }
        foreach ($stream in $streams) { $stream.Dispose() }
        $streams.Clear()
    }
    $summary = @(foreach ($count in $FileCounts) {
        $single = @($records | Where-Object { $_.file_count -eq $count -and $_.mode -eq 'single' })
        $group = @($records | Where-Object { $_.file_count -eq $count -and $_.mode -ne 'single' })
        $baseline = Median @($single | ForEach-Object { [double]$_.wall_ms })
        $batch = Median @($group | ForEach-Object { [double]$_.wall_ms })
        [pscustomobject]@{
            file_count = $count
            grouped_mode = $group[0].mode
            individual_median_ms = $baseline
            grouped_median_ms = $batch
            ratio_individual_over_grouped = if ($batch -gt 0) { $baseline / $batch } else { $null }
            comparison_scope = 'End-to-end workflows; single-file mapping coverage may differ from handle-only grouped/folder coverage'
            reported_shared_snapshots = $group[0].reported_shared_snapshots
        }
    })
    if ((Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash -ine $hash) { throw 'Executable changed during benchmark' }
    $report = [ordered]@{
        schema = 1
        measured_utc = [DateTime]::UtcNow.ToString('o')
        exe_sha256 = $hash
        exe_version = [Diagnostics.FileVersionInfo]::GetVersionInfo($exePath).FileVersion
        os = $os.Caption
        os_build = $os.BuildNumber
        cpu = $cpu.Name
        logical_processors = [Environment]::ProcessorCount
        host_kind = if ($os.ProductType -eq 1) { 'client' } else { 'server' }
        rounds = $Rounds
        file_counts = $FileCounts
        caveat = 'Owned fully shared files; observations, not proof of release. Wall time includes startup and I/O. Shared snapshot counts exclude individual remainder. Since v0.5.13, individual single-file diagnosis also requests mapped-path observations; grouped/folder diagnosis is handle-only. Ratios compare end-to-end workflows with different coverage, not isolated scanner speedup.'
        summary = $summary
        samples = @($records.ToArray())
    }
    $json = $report | ConvertTo-Json -Depth 12
    $file = [System.IO.File]::Open($reportFull,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write,[System.IO.FileShare]::None)
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
        $file.Write($bytes,0,$bytes.Length)
    } finally { $file.Dispose() }
    Write-Host 'End-to-end workflow comparison; single-file and grouped/folder coverage can differ. Ratio is not isolated scanner speedup.'
    $summary | Format-Table -AutoSize
    Write-Host "Report: $reportFull"
} finally {
    foreach ($stream in $streams) { $stream.Dispose() }
    # Remove only recorded fixture files and empty directories; refuse
    # unexpected reparse paths or contents rather than recursive cleanup.
    PlainAncestors $root
    foreach ($directory in $ownedDirectories) { PlainAncestors $directory }
    foreach ($path in $ownedFiles) {
        if (!(Test-Path -LiteralPath $path)) { continue }
        $item = Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected fixture file type; cleanup refused'
        }
        Remove-Item -LiteralPath $path
    }
    foreach ($directory in $ownedDirectories) {
        if (@(Get-ChildItem -LiteralPath $directory -Force).Count) { throw 'Unexpected fixture contents; cleanup refused' }
        [System.IO.Directory]::Delete($directory, $false)
    }
    if (@(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'Unexpected fixture root contents; cleanup refused' }
    [System.IO.Directory]::Delete($root, $false)
}
