<p align="right"><b>English</b> · <a href="README.ru.md">Русский</a></p>
<p align="center"><img src="docs/assets/lockpeek-banner.svg" width="100%" alt="LockPeek — Find. Understand. Unlock."></p>

<p align="center">
  <a href="https://github.com/StanleyLl0yd/LockPeek/releases/latest"><img src="https://img.shields.io/github/v/release/StanleyLl0yd/LockPeek?label=release&color=1e5b96" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0078D4?logo=windows" alt="Windows 10 and 11 x64">
  <img src="https://img.shields.io/badge/C%2B%2B-23-00599C?logo=cplusplus" alt="C++23">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-2a8a4a" alt="GPL-3.0-or-later"></a>
  <a href="https://github.com/StanleyLl0yd/LockPeek/actions/workflows/windows.yml"><img src="https://github.com/StanleyLl0yd/LockPeek/actions/workflows/windows.yml/badge.svg?branch=main" alt="Windows CI"></a>
</p>

# Who's got my file?

Windows says the file is in use. By whom? Naturally, it declines to elaborate. Somewhere on your computer, a spreadsheet, an editor or an entirely unsuspecting program is holding on to that file like it's the last slice of pizza.

<img src="docs/assets/lockpeek-icon.png" width="48" align="left" alt="LockPeek icon"> **LockPeek** is a little portable Windows detective that helps you find out what's going on. Start with a file, see which processes have matching open handles, understand the evidence, and decide what to do next. No installer, no driver, no service secretly running in the background.

<p align="center"><b><a href="https://github.com/StanleyLl0yd/LockPeek/releases/latest">↓ Download LockPeek</a></b> · <a href="https://stanleyll0yd.github.io/en/apps/lockpeek/">Website</a> · <a href="docs/USER_GUIDE.md">User guide</a></p>

## Make the introduction

1. Grab the Windows x64 ZIP from **Releases**, extract it and check the SHA-256 against the published checksums. The EXE is unsigned.
2. Run `LockPeek.exe` normally and click its tray icon, or launch with `--show`.
3. Choose a file or drop it into the window. You can also open a file or folder through the Explorer context menu.
4. Read the results. Save your work, close the application normally and check again. You can let LockPeek wait for a change instead of repeatedly clicking Refresh like it's a vending machine.

## A small toolkit, not a bulldozer

| What you need | What LockPeek does |
| --- | --- |
| Find a file holder | Reports verified File ID matches and explicitly labels heuristic matches and uncertain observations. |
| Investigate several files | Separate, read-only reports for up to eight selected files or a bounded, non-recursive folder scan. |
| See what's happening | Process details, service information where available, mapped-file path observations, clipboard reports and an explicit, non-mutating DELETE-access probe. |
| Keep an eye on a file | Wait for changes, cancel a scan, rescan and receive notifications. |
| Get a machine-readable report | Read-only JSON Lines CLI for scripts; no destructive command-line actions. |
| Take a more forceful step | Optional, separately confirmed termination of one eligible ordinary app, or **Expert Mode** to close one verified file handle. |

LockPeek speaks English and Russian, follows light and dark Windows themes, and is built with native C++23 and Win32. No framework runtime to install, telemetry or dedicated network client.

## A word about the big red button

Ordinary diagnosis is read-only. Always try saving your work and closing an application normally first.

The optional process-termination and handle-close modes are different tools, disabled by default. Each requires a fresh check of the selected target and explicit confirmation. If access is insufficient, Expert Mode may ask for a separate elevated session, with a new selection and confirmation. System, security, service, protected, other-user/session and elevated target processes remain excluded. It does not silently elevate, use debug privilege for actions, or act in bulk.

**Closing a remote file handle is not atomic.** Windows can reuse a handle slot between verification and closure; the wrong object can be closed, causing data loss or a crash. A successful API call, an empty result or an open handle alone never proves that deletion is safe. LockPeek reports what it actually knows, including partial results, and scans again after an action. Read the [limitations](docs/LIMITATIONS.md) before using Expert Mode.

## Requirements and trust

- Windows 10/11 **x64** target; no installation or separately distributed VC++ runtime required. Check the release notes for the actual tested platforms and remaining acceptance limitations.
- Free software under **GPL-3.0-or-later**. Release assets include the corresponding source, licence and SHA-256 checksums. The application is unsigned; download only from the official release.
- Need more detail? The [user guide](docs/USER_GUIDE.md) explains installation-free operation, CLI, Explorer options and removal. The [test plan](docs/TESTING.md), [architecture](docs/ARCHITECTURE.md), [roadmap](ROADMAP.md) and [copyright notices](COPYRIGHT.md) live here too.

Found a bug? [Open an issue](https://github.com/StanleyLl0yd/LockPeek/issues). Tell us the Windows version and what happened; please redact personal paths and process details. Your file deserves to be free, and your unsaved work deserves to survive.

Made for the awkward moment when Windows refuses to explain itself.
