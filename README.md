# LockPeek

**Find. Understand. Unlock.**

A free, portable native Windows utility for finding processes with open handles to a file and understanding what may prevent deletion, renaming or moving it.

[Download the latest release](https://github.com/StanleyLl0yd/LockPeek/releases/latest) · [Project page](https://stanleyll0yd.github.io/en/apps/lockpeek/) · [User guide](docs/USER_GUIDE.md)

## Quick start

1. Download the ZIP, extract it, and verify its SHA-256 using the release's `SHA256SUMS.txt`. Windows 10/11 x64; no installer. The executable is unsigned.
2. Run `LockPeek.exe` normally, then click its tray icon (or run `LockPeek.exe --show`).
3. Select or drop a file. Review the matching processes and coverage warnings. For a folder or multiple files, use the separate read-only report.
4. Save your work and close the recognized application normally, then rescan or explicitly start waiting. A separate DELETE-access observation and optional confirmed D3 are described in the guide.

## Features

- Native C++23/Win32, portable, Russian and English, light/dark appearance and Explorer integration.
- File ID matches or explicitly heuristic path matches, process metadata and service information where obtainable.
- Bounded single-file, multi-file and direct-folder diagnostics, copied reports and read-only JSON Lines CLI. Single-file scans retain bounded unconfirmed initial observations when interrupted.
- Optional waiting and notifications, explicit non-mutating DELETE-access check, default-off confirmed termination of one eligible ordinary application.
- No installer, background service, driver, application telemetry or dedicated network client.

## Important limitations

An open handle does **not** prove a deletion lock. The current scanner does not separately enumerate executable images, loaded DLLs or file-backed memory mappings whose original file handles have closed. Inaccessible processes and uninspectable handles can hide evidence. An interrupted single-file scan can retain up to 128 historical initial observations, separately from confirmed holders; unsent observations and in-flight grouped results can still be lost. An empty or interrupted result is not proof of release. Forced termination can lose data and does not guarantee deletion. D4 foreign-handle closure is not shipped.

See [known limitations](docs/LIMITATIONS.md) and [roadmap](ROADMAP.md). Comprehensive mapping detection follows qualified progressive diagnostic retention.

## Documentation

- [User guide, CLI reference, build and removal instructions](docs/USER_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md) · [Test plan](docs/TESTING.md) · [Development instructions](AGENTS.md)

## License

Copyright (C) 2026 LockPeek contributors. Project-owned work is free software under the GNU General Public License, version 3 or (at your option) any later version: **GPL-3.0-or-later**. See [LICENSE](LICENSE) and [copyright and distribution notices](COPYRIGHT.md). No warranty. Newly licensed binary releases provide their exact corresponding source and license notices; existing historical releases are not modified.
