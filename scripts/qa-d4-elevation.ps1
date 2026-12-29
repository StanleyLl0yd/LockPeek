# Disposable real-client UAC fixture. Run from an ordinary split-token session.
# The only process whose DACL is changed is the newly created owned test holder.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][string]$Runner,
    [switch]$ValidateOnly
)
$ErrorActionPreference = 'Stop'
$appPath = (Resolve-Path -LiteralPath $App).Path
$runnerPath = (Resolve-Path -LiteralPath $Runner).Path
if ([IO.Path]::GetFileName($appPath) -ine 'LockPeek.exe' -or
    [IO.Path]::GetFileName($runnerPath) -ine 'LockPeekTests.exe') {
    throw 'Select the exact verified QA application and separate test runner.'
}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class LockPeekUacFixture {
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError=true)] private static extern bool OpenProcessToken(
        IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] private static extern bool GetTokenInformation(
        IntPtr token, int infoClass, out int value, uint length, out uint used);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string sddl, uint revision, out IntPtr descriptor, out uint size);
    [DllImport("advapi32.dll", SetLastError=true)] private static extern bool SetKernelObjectSecurity(
        SafeProcessHandle process, uint info, IntPtr descriptor);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern uint WaitForSingleObject(
        SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern bool TerminateProcess(
        SafeProcessHandle process, uint code);

    public static void CleanupOwnedHolder(SafeProcessHandle child) {
        uint state = WaitForSingleObject(child, 5000);
        if (state == 0) return;
        if (state != 258 || !TerminateProcess(child, 1) || WaitForSingleObject(child, 5000) != 0)
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public static bool IsLimited() {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 8, out token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            int value; uint used;
            if (!GetTokenInformation(token, 18, out value, 4, out used) || used != 4)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return value == 3;
        } finally { CloseHandle(token); }
    }

    // Only called with the owned child handle, retained before the DACL change.
    // No deny ACE: the ordinary SID retains query/synchronize/cleanup, enabled
    // Administrators retain full access. A limited token cannot use the BA allow ACE.
    public static void RestrictOwnedHolder(SafeProcessHandle child, string userSid) {
        IntPtr descriptor; uint size;
        string sddl = "D:P(A;;0x161001;;;" + userSid + ")(A;;GA;;;BA)(A;;GA;;;SY)";
        // 0x161001 = SYNCHRONIZE | READ_CONTROL | WRITE_DAC |
        // PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE. No DUP_HANDLE.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1, out descriptor, out size))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            if (!SetKernelObjectSecurity(child, 4, descriptor))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        } finally { LocalFree(descriptor); }
    }
}
'@
if ($ValidateOnly) { Write-Host 'D4 client fixture parsed and interop compiled (no action)'; return }
if (-not [LockPeekUacFixture]::IsLimited()) {
    throw 'Run this fixture as an ordinary split-token administrator, not an elevated shell.'
}
$token = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $userSid = $token.User.Value } finally { $token.Dispose() }
$appHash = (Get-FileHash -LiteralPath $appPath -Algorithm SHA256).Hash
$runnerHash = (Get-FileHash -LiteralPath $runnerPath -Algorithm SHA256).Hash
$id = [Guid]::NewGuid().ToString('N')
$root = Join-Path ([IO.Path]::GetTempPath()) "LockPeek-UAC-$id"
$file = Join-Path $root 'owned.txt'
$renamed = Join-Path $root 'renamed.txt'
[IO.Directory]::CreateDirectory($root) | Out-Null
[IO.File]::WriteAllText($file, 'Disposable LockPeek test data.')
$readyName = "Local\LockPeek-UAC-ready-$id"
$stopName = "Local\LockPeek-UAC-stop-$id"
$ready = $null; $stop = $null; $holder = $null; $ordinary = $null; $ownedHandle = $null
try {
    $ready = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$readyName)
    $stop = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$stopName)
    $info = [Diagnostics.ProcessStartInfo]::new($runnerPath, "--hold `"$file`" `"$readyName`" `"$stopName`"")
    $info.UseShellExecute = $false
    $holder = [Diagnostics.Process]::Start($info)
    if (-not $holder) { throw 'Owned holder failed to start.' }
    $ownedHandle = $holder.SafeHandle
    if (-not $ready.WaitOne(10000) -or $holder.HasExited) { throw 'Owned holder failed to signal ready.' }
    $blocked = $false
    try { [IO.File]::Move($file,$renamed) } catch [IO.IOException] { $blocked = $true }
    if (-not $blocked) { throw 'Fixture did not hold the file against rename.' }
    $appInfo = [Diagnostics.ProcessStartInfo]::new($appPath, "--file `"$file`"")
    $appInfo.UseShellExecute = $false
    $ordinary = [Diagnostics.Process]::Start($appInfo)
    Write-Host "Owned holder PID: $($holder.Id)"
    Write-Host "Select this disposable file: $file"
    Write-Host 'In ordinary LockPeek: wait for a File ID hit, enable Expert Mode in Settings, and select the owned holder.'
    Read-Host 'Press Enter here only after the positive scan, before requesting D4' | Out-Null
    if ($holder.HasExited -or $ordinary.HasExited) { throw 'Owned holder or original application exited.' }
    [LockPeekUacFixture]::RestrictOwnedHolder($ownedHandle,$userSid)
    Write-Host 'Request D4 on the existing selected row (do not rescan first). Expect an access denial and explicit UAC offer.'
    Write-Host 'Decline once and verify no action. Reopen review, accept UAC, then enable the new session explicitly.'
    Write-Host 'In the elevated window choose the same disposable file anew; verify SeDebugPrivilege OFF, select only the owned PID.'
    Write-Host 'Decline individual confirmation once, then repeat and accept. Keep the ordinary instance open.'
    Read-Host 'Press Enter after the final action and rescan (within the 5-minute fixture lifetime)' | Out-Null
    if ($holder.HasExited) { throw 'Owned holder exited; cannot claim D4 handle-only outcome.' }
    [IO.File]::Move($file,$renamed)
    if ($holder.HasExited -or -not [IO.File]::Exists($renamed)) {
        throw 'Rename or live holder verification failed.'
    }
    if ((Get-FileHash -LiteralPath $appPath -Algorithm SHA256).Hash -ne $appHash -or
        (Get-FileHash -LiteralPath $runnerPath -Algorithm SHA256).Hash -ne $runnerHash) {
        throw 'Candidate or runner bytes changed during the fixture.'
    }
    $os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [pscustomobject]@{
        AppSHA256 = $appHash
        RunnerSHA256 = $runnerHash
        OSBuild = "$($os.CurrentBuild).$($os.UBR)"
        SplitToken = $true
        RenameInitiallyBlocked = $true
        RenameAfterReview = $true
        HolderStillRunning = $true
        UacAndUi = 'Manual observations still required; report exact D4 result and post-action scan.'
    } | ConvertTo-Json
}
finally {
    if ($stop) { [void]$stop.Set() }
    if ($holder) {
        # The retained owned process handle is used for cleanup only.
        if ($ownedHandle -and -not $ownedHandle.IsInvalid) { [LockPeekUacFixture]::CleanupOwnedHolder($ownedHandle) }
        $holder.Dispose()
    }
    if ($stop) { $stop.Dispose() }
    if ($ready) { $ready.Dispose() }
    if ($ordinary) { $ordinary.Dispose() }
    foreach ($ownedFile in @($file, $renamed)) {
        if ([IO.File]::Exists($ownedFile)) { [IO.File]::Delete($ownedFile) }
    }
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $false) }
}
