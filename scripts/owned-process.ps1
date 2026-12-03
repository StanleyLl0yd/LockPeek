Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public sealed class LockPeekOwnedProcess : IDisposable
{
    private readonly Process process;
    private readonly SafeProcessHandle handle;
    private const uint WaitExited = 0;
    private const uint WaitRunning = 258;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetProcessId(SafeProcessHandle process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle process, uint code);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);
    [DllImport("user32.dll", EntryPoint = "PostMessageW", ExactSpelling = true, SetLastError = true)]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);

    private LockPeekOwnedProcess(Process started)
    {
        process = started;
        handle = started.SafeHandle;
        if (handle.IsInvalid || GetProcessId(handle) != (uint)started.Id)
            throw new InvalidOperationException("Missing owned process handle");
    }

    public static LockPeekOwnedProcess Start(string exe)
    {
        var info = new ProcessStartInfo(exe, "--show") { UseShellExecute = false };
        var started = System.Diagnostics.Process.Start(info);
        if (started == null) throw new InvalidOperationException("No owned process started");
        try { return new LockPeekOwnedProcess(started); }
        catch { started.Dispose(); throw; }
    }

    public Process Process { get { return process; } }
    public bool UsedForcedCleanup { get; private set; }

    private bool Running()
    {
        uint state = WaitForSingleObject(handle, 0);
        if (state == WaitRunning) return true;
        if (state == WaitExited) return false;
        throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public bool IsVerifiedWindow(IntPtr window)
    {
        if (window == IntPtr.Zero || !Running()) return false;
        uint owner;
        uint pid = GetProcessId(handle);
        if (pid == 0 || GetWindowThreadProcessId(window, out owner) == 0 || owner != pid)
            return false;
        var name = new StringBuilder(64);
        return GetClassName(window, name, name.Capacity) != 0 &&
            name.ToString() == "LockPeekMainWindow" && Running();
    }

    public IntPtr GetVerifiedWindow()
    {
        if (!Running()) return IntPtr.Zero;
        process.Refresh();
        var window = process.MainWindowHandle;
        return IsVerifiedWindow(window) ? window : IntPtr.Zero;
    }

    public void Dispose()
    {
        try
        {
            if (!Running()) return;
            IntPtr window = GetVerifiedWindow();
            if (IsVerifiedWindow(window) &&
                PostMessage(window, 0x0010, IntPtr.Zero, IntPtr.Zero) &&
                WaitForSingleObject(handle, 5000) == WaitExited)
                return;
            if (!Running()) return;
            if (!TerminateProcess(handle, 1))
            {
                int error = Marshal.GetLastWin32Error();
                if (Running()) throw new Win32Exception(error);
                return;
            }
            UsedForcedCleanup = true;
            if (WaitForSingleObject(handle, 5000) != WaitExited)
                throw new InvalidOperationException("Owned test process did not exit");
        }
        finally { process.Dispose(); }
    }
}
'@
