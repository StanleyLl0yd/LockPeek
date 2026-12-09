# Run the real owned-target D3/C1 tests in a standard local user logon on
# the disposable hosted Windows machine. This is not a Win10/11 client matrix.
param([Parameter(Mandatory=$true)][string]$Runner,
      [Parameter(Mandatory=$true)][string]$Report)
$ErrorActionPreference = 'Stop'
$Runner = (Resolve-Path -LiteralPath $Runner).Path
$Report = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
$unique = [guid]::NewGuid().ToString('N').Substring(0,12)
$name = "lpqa$unique"
$root = Join-Path $env:SystemDrive "LockPeekQA-$unique"
$account = $null
$process = $null
$profile = $null
$madeRoot = $false
try {
    New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
    $madeRoot = $true
    # The password is never printed, persisted to files, or passed as a CLI argument.
    $password = ConvertTo-SecureString ("Lp!" + [guid]::NewGuid().ToString('N') + "a9") -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable LockPeek native CI test account' -AccountNeverExpires
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (!(Get-LocalGroupMember -Group $users | Where-Object SID -eq $account.SID)) {
        Add-LocalGroupMember -Group $users -Member $account
    }
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins | Where-Object SID -eq $account.SID) {
        throw 'Test account must not be a local administrator'
    }
    # Grant this SID read/execute on the private runner directory, not access
    # to the checkout or CI credentials. The account writes only to its own profile.
    $sid = $account.SID.Value
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot restrict fixture directory ACL' }
    $exe = Join-Path $root 'LockPeekTests.exe'
    Copy-Item -LiteralPath $Runner -Destination $exe
    # Start-Process with alternate credentials can inherit the elevated
    # runner's inaccessible TEMP/TMP, even when LoadUserProfile is used.
    # The disposable user gets Modify only on its own fixture subdirectory.
    $temp = Join-Path $root 'temp'
    New-Item -ItemType Directory -Path $temp | Out-Null
    & icacls.exe $temp /grant:r "*${sid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant owned fixture temp access' }
    $credential = [pscredential]::new("$env:COMPUTERNAME\$name", $password)
    # Start-Process uses a separate interactive logon, no elevated or debug
    # fallback. The native tests themselves must observe the required token.
    $stdout = Join-Path $root 'stdout.txt'
    $stderr = Join-Path $root 'stderr.txt'
    $process = Start-Process -FilePath $exe -ArgumentList '--m4c-ci' -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    if (!$process.WaitForExit(360000)) {
        $process.Kill()
        [void]$process.WaitForExit(5000)
        throw 'Ordinary native tests exceeded the deadline'
    }
    $exitCode = $process.ExitCode
    $output = Get-Content -LiteralPath $stdout
    $errors = Get-Content -LiteralPath $stderr
    @($output; $errors) | Set-Content -LiteralPath $Report -Encoding utf8
    $output | Write-Host
    $errors | Write-Host
    if ($exitCode -ne 0) { throw "Ordinary native tests failed: $exitCode" }
    if ($output -match 'C1 NOT RUN|D3 EXECUTION NOT RUN|D3 HOSTED UI NOT RUN|^FAIL:') { throw 'Required ordinary execution was skipped or failed' }
    foreach ($marker in @(
        'M4-C C1 context=ordinary-observed; no privilege adjustment',
        'PASS: D3 final file check refuses replaced pathname after successful holder/rights review',
        'PASS: D3 single owned process termination observed on retained reference',
        'PASS: D3 rescan of exact owned file no longer observes terminated instance',
        'PASS: M4-C C1 owned scoped fixture: actual D3 executor refuses denied termination right with holder alive',
        'PASS: D3 native No leaves exact owned holder alive',
        'PASS: D3 native Yes and acknowledgment automatically rescan exact owned file',
        'D3 HOSTED FAILURES: 0'
    )) {
        if ($output -notcontains $marker) { throw "Missing required ordinary result: $marker" }
    }
    Write-Host 'Ordinary owned-target D3 backend and native UI PASS (hosted Windows Server; clean Win10/11 client matrix not tested)'
} finally {
    if ($process) {
        if (!$process.HasExited) { $process.Kill(); [void]$process.WaitForExit(5000) }
        $process.Dispose()
    }
    if ($account) {
        $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.SID.Value)'" -ErrorAction SilentlyContinue
        Remove-LocalUser -SID $account.SID
        if ($profile -and !$profile.Loaded) { $profile | Remove-CimInstance -ErrorAction SilentlyContinue }
    }
    if ($madeRoot) { Remove-Item -LiteralPath $root -Recurse -Force }
}
