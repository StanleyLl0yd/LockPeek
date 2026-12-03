param([Parameter(Mandatory=$true)][string]$Exe)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'owned-process.ps1')

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class LockPeekOwnedProcessFixture
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetDlgItem(IntPtr window, int id);
    [DllImport("user32.dll", EntryPoint = "PostMessageW", ExactSpelling = true, SetLastError = true)]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll")]
    public static extern bool IsWindowEnabled(IntPtr window);

    public static bool OpenSettings(IntPtr window)
    {
        IntPtr button = GetDlgItem(window, 111);
        return button != IntPtr.Zero && PostMessage(window, 0x0111, new IntPtr(111), button);
    }
    public static bool Close(IntPtr window)
    {
        return PostMessage(window, 0x0010, IntPtr.Zero, IntPtr.Zero);
    }
}
'@

function Wait-OwnedWindow($Owned) {
    for ($i = 0; $i -lt 100; ++$i) {
        $window = $Owned.GetVerifiedWindow()
        if ($window -ne [IntPtr]::Zero) { return $window }
        if ($Owned.Process.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    throw 'Owned GUI window did not appear'
}

$first = $null
$second = $null
try {
    $first = [LockPeekOwnedProcess]::Start($Exe)
    $second = [LockPeekOwnedProcess]::Start($Exe)
    $a = Wait-OwnedWindow $first
    $b = Wait-OwnedWindow $second
    if ($a -eq $b -or !$first.IsVerifiedWindow($a) -or !$second.IsVerifiedWindow($b) -or
        $first.IsVerifiedWindow($b) -or $second.IsVerifiedWindow($a) -or
        $first.IsVerifiedWindow([IntPtr]::Zero)) {
        throw 'Owned window identity regression'
    }
    Write-Host 'PASS: exact owned window; foreign fixture and null HWND rejected'

    if (!$first.IsVerifiedWindow($a) -or ![LockPeekOwnedProcessFixture]::OpenSettings($a)) {
        throw 'Unable to open settings on first owned fixture'
    }
    $modal = $false
    for ($i = 0; $i -lt 100; ++$i) {
        if (!$first.IsVerifiedWindow($a)) { break }
        if (![LockPeekOwnedProcessFixture]::IsWindowEnabled($a)) { $modal = $true; break }
        Start-Sleep -Milliseconds 50
    }
    if (!$modal) { throw 'Owned modal did not disable main window' }
    $closing = $first
    $first = $null
    $closing.Dispose()
    if (!$closing.UsedForcedCleanup) { throw 'Expected bounded cleanup of modal-owned fixture' }
    if (!$second.IsVerifiedWindow($b) -or $second.Process.HasExited) {
        throw 'Cleanup affected unrelated owned fixture'
    }
    Write-Host 'PASS: bounded retained-handle cleanup of modal fixture; second fixture unaffected'

    if (!$second.IsVerifiedWindow($b) -or ![LockPeekOwnedProcessFixture]::Close($b) -or
        !$second.Process.WaitForExit(5000)) {
        throw 'Second owned fixture did not close normally'
    }
    if ($second.IsVerifiedWindow($b) -or $second.GetVerifiedWindow() -ne [IntPtr]::Zero) {
        throw 'Exited process window accepted'
    }
    $closing = $second
    $second = $null
    $closing.Dispose()
    if ($closing.UsedForcedCleanup) { throw 'Already exited fixture was forcibly cleaned up' }
    Write-Host 'PASS: normal close and exited-process rejection'
} finally {
    try { if ($first) { $first.Dispose() } }
    finally { if ($second) { $second.Dispose() } }
}
