# LockPeek

**A lightweight, portable Windows utility to identify processes with open handles to a selected file.**

LockPeek is a diagnostic tool. An open file handle **does not prove** that a process is preventing deletion, moving or renaming. Inaccessible processes, driver handles, share flags, remote filesystems and permissions may make the result incomplete.

## Features

- Native C++23 and Win32 GUI, x64 Windows 10/11, Russian and English (OS UI language).
- Start `LockPeek.exe` normally with no arguments to run in the notification area without opening a window. An explicitly elevated launch stays visible to preserve UIPI isolation. Click its tray icon to open the UI; right-click for file selection, Explorer integration or Exit.
- Select a single file, drop one from Explorer, or use `LockPeek.exe --file "C:\path\report.xlsx"` (the original bare-file argument also works). `--show` opens a standalone empty window.
- On normal tray startup, register a per-user Explorer file verb. On Windows 11 it appears under **Show more options**; it is a static command, not an in-process Explorer extension. Selecting it opens a separate scan window immediately. Tray menu or `--unregister-menu` removes the verb and remembers opt-out; `--register-menu` re-enables it. Run those commands non-elevated. Launch again after moving the EXE to refresh its registered path. There is no automatic Windows sign-in launch.
- Enumerate open file handles using `NtQuerySystemInformation(SystemExtendedHandleInformation)`, duplicate accessible file handles and compare by file identity or, when necessary, a clearly labelled heuristic path match. **No Restart Manager fallback.**
- Show all detected processes (up to 128 distinct matching PIDs), PID, matching method, obtainable executable path and Windows service display name where available.
- Manually recheck, poll every 2 seconds on explicit request, cancel waiting, and copy a versioned diagnostic report.
- Native light/dark styling follows Windows app preferences; high contrast takes priority. Compact DPI-aware layout, keyboard navigation and a read-only file field.
- Relaunch with UAC elevation on demand. The elevated scanner verifies and enables SeDebugPrivilege when assigned, uses up to four workers, and reports access failures; normal scans remain single-threaded. Protected processes may remain inaccessible.
- A separate, disposable invocation of **the same EXE** performs low-level scanning. A parent watchdog limits long-running/hung native requests; it may terminate **only its own worker process**, never another program holding a file.
- No installer, service, driver, telemetry, network request, process kill or force-close-handle feature. Only the owned per-user Explorer verb and its opt-out setting persist; no autostart registry entry.

## Build

The final release requires **Visual Studio 2026 / MSVC v14.52 or newer, confirmed stable**, the Windows SDK, and `/std:c++23`. Stable MSVC 19.52.37029 (toolset 14.52) has successfully qualified published releases. **Provisional development/testing** on stable MSVC 14.51 is explicitly supported with `/std:c++23preview`; this is *not* a release-qualified build. No silent `/std:c++latest` or C++20 fallback is permitted. The project requests `/MT` for the release configuration, uses standard Windows DLLs and enables CFG/ASLR/DEP. Run from a VS 2026 x64 Developer Command Prompt:

```cmd
msbuild LockPeek.sln /m /t:Build /p:Configuration=Release /p:Platform=x64
x64\Release\LockPeekTests.exe
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -Exe x64\Release\LockPeek.exe -ReportDirectory .artifacts
```

For a **provisional MSVC 14.51 development run only**, append `/p:UsePreviewCxx23=true` to the MSBuild command and `-AllowProvisionalToolchain` to the verifier invocation. GitHub Actions selects the mode explicitly and labels C++23 preview artifacts as not release-qualified. The verifier inspects the PE imports, hardening flags, architecture and size. The binary is **unsigned**. Ordinary CI builds and tests artifacts; a separately authorized release workflow publishes the verified stable artifact.

## Download and current status

[Latest full release](https://github.com/StanleyLl0yd/LockPeek/releases/latest) — Windows 10/11 x64, portable and unsigned. Extract the ZIP or run the standalone EXE. Check the SHA-256 against the release's `SHA256SUMS.txt`.

The latest verified release at this documentation update is [0.1.10](https://github.com/StanleyLl0yd/LockPeek/releases/tag/v0.1.10). Its [Windows CI](https://github.com/StanleyLl0yd/LockPeek/actions/runs/46862371796), [Stable C++23 qualification](https://github.com/StanleyLl0yd/LockPeek/actions/runs/46862371813) and [publisher](https://github.com/StanleyLl0yd/LockPeek/actions/runs/46862671795) succeeded. The qualified PR tree matches the signed squash-merge commit tagged for the release. The released EXE SHA-256 is `f40d458d03e5b95a79a3c36415dd950eedf61967cf8c1633a44c008547a227b5`. This is a release-binary hash, not a promise of bit-for-bit reproducible local builds.

Owner-provided Windows results confirmed matching File IDs and verified SeDebugPrivilege in earlier versions. In the tested workload, elevated scan time decreased from 15,188 ms (0.1.6) to 187 ms (0.1.7); this is not a universal performance guarantee. Versions 0.1.8–0.1.10 refine the native GUI without changing the scanner.

**Still open:** visual acceptance of the compact 0.1.10 interface, clean Windows 10/11 client matrix, mixed DPI, theme switching and remaining manual functional tests. See [issue #2](https://github.com/StanleyLl0yd/LockPeek/issues/2) and [test plan](docs/TESTING.md). Hosted CI and a published release do not establish full client compatibility.

## Source layout

`src/scanner.cpp`: contained native handle enumeration and subprocess scanner protocol. `src/app.cpp`: native themed Win32 UI and 2-second waiting. `tests/test_main.cpp`: unit tests plus deterministic file-holder integration tests. `.github/workflows/windows.yml`: build, test and PE checks.

See [architecture](docs/ARCHITECTURE.md), [testing](docs/TESTING.md) and [known limitations](docs/LIMITATIONS.md).

No license has been selected; do not assume permission to redistribute or relicense the sources.
