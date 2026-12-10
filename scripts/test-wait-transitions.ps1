#requires -Version 5.1
param(
    [Parameter(Mandatory=$true)][string]$Exe,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exePath = (Resolve-Path -LiteralPath $Exe).ProviderPath
if ((Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash -ine $ExpectedSha256) {
    throw 'Unexpected executable SHA-256'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Ordinary account required'
    }
} finally { $identity.Dispose() }

$root = Join-Path ([IO.Path]::GetTempPath()) ('LockPeek-wait-' + [guid]::NewGuid().ToString('N'))
if ($root -notmatch '^[A-Za-z]:\\' -or $root.Length -gt 190) { throw 'Unsupported fixture path' }
$dir = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($root))
while ($null -ne $dir) {
    if (!$dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected fixture ancestor'
    }
    $dir = $dir.Parent
}
if (Test-Path -LiteralPath $root) { throw 'Fixture directory collision' }
New-Item -ItemType Directory -Path $root | Out-Null
$owned = [Collections.Generic.List[string]]::new()
function New-OwnedFile([string]$Name, [string]$Contents) {
    $path = Join-Path $root $Name
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $owned.Add($path)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Contents)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    return $path
}
function Invoke-WaitTransition([bool]$Replace) {
    $kind = if ($Replace) { 'replace' } else { 'release' }
    $path = New-OwnedFile "$kind.txt" "original disposable $kind"
    $original = (Get-FileHash -LiteralPath $path).Hash
    $replacement = $null
    $backup = $null
    if ($Replace) {
        $replacement = New-OwnedFile 'new.txt' 'distinct disposable replacement'
        $newHash = (Get-FileHash -LiteralPath $replacement).Hash
        $backup = Join-Path $root 'old.txt'
        if (Test-Path -LiteralPath $backup) { throw 'Fixture backup collision' }
    }
    $held = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $process = [Diagnostics.Process]::new()
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $exePath
    $start.Arguments = '--wait-file 30 "' + $path + '"'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process.StartInfo = $start
    $started = $false
    try {
        $started = $process.Start()
        if (!$started) { throw 'Wait CLI did not start' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        # The production command publishes only a terminal record. The
        # result itself must prove a preceding positive pinned observation;
        # elapsed time alone is not evidence that the first scan completed.
        if ($process.WaitForExit(6000)) {
            if (!$stdout.Wait(5000) -or !$stderr.Wait(5000)) { throw 'Early wait output drain exceeded deadline' }
            throw "Wait CLI ended before owned transition: $($stdout.Result)"
        }
        if ($Replace) {
            # Same-volume replacement of two files created by this fixture.
            # Retain the old object and its backup; no foreign paths.
            [IO.File]::Replace($replacement, $path, $backup)
            $owned.Add($backup)
        } else {
            $held.Dispose()
            $held = $null
        }
        if (!$process.WaitForExit(35000)) { throw 'Wait CLI exceeded fixture deadline' }
        if (!$stdout.Wait(5000) -or !$stderr.Wait(5000)) { throw 'Wait CLI output drain exceeded deadline' }
        $lines = @($stdout.Result -split "\r?\n" | Where-Object { $_.Length -gt 0 })
        if ($lines.Count -ne 1) { throw "Expected one terminal record: $($stderr.Result)" }
        $row = ConvertFrom-Json -InputObject $lines[0]
        if ($row.schema -ne 1 -or $row.kind -ne 'wait' -or $row.path -cne $path -or
            !$row.previous_matches_observed -or $row.scan_attempts -lt 2 -or
            !$row.pinned_file_id -or $null -eq $row.pinned_volume -or
            @($row.holders).Count -ne 0 -or $row.lock_release_guaranteed -ne $false -or
            $row.timed_out -or $row.wait_limit_ms -ne 30000) {
            throw "Inconsistent owned transition evidence: $($lines[0])"
        }
        if ($Replace) {
            if ($process.ExitCode -ne 1 -or $row.wait_status -ne 'target_changed' -or !$row.incomplete -or
                !$row.target_identity_known -or !$row.file_id -or $row.file_id -eq $row.pinned_file_id -or
                (Get-FileHash -LiteralPath $path).Hash -ne $newHash -or
                (Get-FileHash -LiteralPath $backup).Hash -ne $original) {
                throw "Replacement not refused with distinct identity: $($lines[0])"
            }
        } else {
            if ($row.wait_status -ne 'previous_matches_no_longer_observed' -or
                !$row.target_identity_known -or $row.file_id -ne $row.pinned_file_id -or
                $row.volume -ne $row.pinned_volume -or
                $process.ExitCode -ne $(if ($row.incomplete) { 1 } else { 0 }) -or
                (Get-FileHash -LiteralPath $path).Hash -ne $original) {
                throw "Release observation or uncertainty mismatch: $($lines[0])"
            }
        }
        Write-Output $lines[0]
        Write-Output "PASS: actual ordinary wait CLI $kind transition"
    } finally {
        if ($null -ne $held) { $held.Dispose() }
        try {
            if ($started -and !$process.HasExited) {
                $process.Kill()
                [void]$process.WaitForExit(5000)
            }
        } finally { $process.Dispose() }
    }
}
try {
    Invoke-WaitTransition $false
    Invoke-WaitTransition $true
    Write-Output 'WAIT TRANSITION FAILURES: 0'
} finally {
    $item = Get-Item -LiteralPath $root -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refuse changed fixture directory' }
    foreach ($path in $owned) {
        if (Test-Path -LiteralPath $path) {
            $item = Get-Item -LiteralPath $path -Force
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Refuse changed fixture file'
            }
            Remove-Item -LiteralPath $path
        }
    }
    [IO.Directory]::Delete($root, $false)
}
