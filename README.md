# LockPeek

**Find. Understand. Unlock.**

A free, portable native Windows utility for finding open handles and mapped-file path observations and understanding what may prevent deletion, renaming or moving a file.

[Download the latest release](https://github.com/StanleyLl0yd/LockPeek/releases/latest) · [Project page](https://stanleyll0yd.github.io/en/apps/lockpeek/) · [User guide](docs/USER_GUIDE.md)

## Quick start

1. Download the ZIP, extract it, and verify its SHA-256 using the release's `SHA256SUMS.txt`. Windows 10/11 x64; no installer. The executable is unsigned.
2. Run `LockPeek.exe` normally, then click its tray icon (or run `LockPeek.exe --show`).
3. Select or drop a file. Review the matching handle processes, mapped-file observations in the copied report and coverage warnings. For a folder or multiple files, use the separate read-only report.
4. Save your work and close the recognized application normally, then rescan or explicitly start waiting. A separate DELETE-access observation, optional confirmed D3 and expert D4 are described in the guide.

## Features

- Native C++23/Win32, portable, Russian and English, light/dark appearance and Explorer integration.
- File ID matches or explicitly heuristic path matches, process metadata and service information where obtainable. Ordinary single-file scans also report exact native-path mapped EXE/DLL/data observations separately from handles, with optional identity-checked process basenames.
- Bounded single-file, multi-file and direct-folder diagnostics, copied reports and read-only JSON Lines CLI. Single-file and grouped scans retain bounded unconfirmed initial observations when interrupted; grouped observations remain associated with the initially pinned file identity.
- Optional waiting and notifications, explicit non-mutating DELETE-access check, default-off confirmed termination of one eligible ordinary application.
- Since v0.6.0, optional expert foreign file-handle closure (D4) is separate, default-off and session-only, limited to one eligible ordinary process and a verified selected file handle. It carries an explicit non-atomic slot-reuse/wrong-object risk.
- No installer, background service, driver, application telemetry or dedicated network client.

## Important limitations

An open handle does **not** prove a deletion lock. Ordinary single-file scans separately inspect mapped executable images, loaded DLLs and file-backed memory regions under the remaining scan budget. These are heuristic exact-path observations, not File ID matches or action targets; aliases, hardlinks, replacements and inaccessible processes can hide or misattribute evidence. Waiting and batch/folder scans remain handle-only. Inaccessible processes and uninspectable handles can hide evidence. Interrupted scans can retain up to 128 historical initial observations per file, separately from confirmed holders. Unsent observations can still be lost; grouped historical identities are not current-path proof. Failed scans omit holder rows, and incomplete empty observations do not establish absence. An empty or interrupted result is not proof of release. Forced termination can lose data and does not guarantee deletion. D4 may close the wrong object if a remote handle slot is reused. It does not support elevated action, bulk operation, CLI action or automatic retry; see the user guide and release notes for scope and client acceptance.

See [known limitations](docs/LIMITATIONS.md) and [roadmap](ROADMAP.md). See release notes for qualified coverage and remaining limitations.

## Documentation

- [User guide, CLI reference, build and removal instructions](docs/USER_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md) · [Test plan](docs/TESTING.md) · [Development instructions](AGENTS.md)

## License

Copyright (C) 2026 LockPeek contributors. Project-owned work is free software under the GNU General Public License, version 3 or (at your option) any later version: **GPL-3.0-or-later**. See [LICENSE](LICENSE) and [copyright and distribution notices](COPYRIGHT.md). No warranty. Newly licensed binary releases provide their exact corresponding source and license notices; existing historical releases are not modified.
