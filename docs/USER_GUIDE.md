# LockPeek user and technical guide

**A lightweight, portable Windows utility to identify processes with open handles to a selected file.**

[Official project page](https://stanleyll0yd.github.io/en/apps/lockpeek/)

LockPeek is a diagnostic tool. An open file handle **does not prove** that a process is preventing deletion, moving or renaming. Ordinary single-file scans separately report mapped EXE/DLL/data regions by exact native path; use Copy report for PID/creation and coverage details. Mapped paths are heuristic (not File ID), not action targets and may miss aliases, hardlinks or replacements. Waiting, multiple-file and folder diagnostics remain handle-only. Single-file and grouped worker interruption can retain bounded historical initial observations when complete valid frames were received; they are not current holders. Grouped observations are bound to the initial pinned file identity; folder rows retain them only when that identity matches enumeration. Unsent or invalid observations can still be lost; see [known limitations](LIMITATIONS.md). Inaccessible processes, driver handles, share flags, remote filesystems and permissions may make the result incomplete.

## Features

- Native C++23 and Win32 GUI, x64 Windows 10/11, Russian and English (OS UI language).
- Start `LockPeek.exe` normally with no arguments to run in the notification area without opening a window. An explicitly elevated launch stays visible to preserve UIPI isolation. Click its tray icon to open the UI; right-click for file selection, Explorer integration or Exit.
- Select a single file, drop one from Explorer, or use `LockPeek.exe --file "C:\path\report.xlsx"` (the original bare-file argument also works). `--show` opens a standalone empty window.
- On normal tray startup, register per-user Explorer static commands for files and folders (since v0.5.6). On Windows 11 they appear under **Show more options**; neither is an in-process Explorer extension. The file command opens a separate scan; the folder command opens the existing ordinary read-only direct-file report. Both are single-selection commands. Tray menu or `--unregister-menu` removes owned entries and remembers opt-out; `--register-menu` re-enables them. Known conflicting entries are refused, not overwritten. Run those commands non-elevated. Launch again after moving the EXE to refresh its registered path. Windows sign-in launch is optional and disabled by default; enable it explicitly in Settings.
- Enumerate open file handles using `NtQuerySystemInformation(SystemExtendedHandleInformation)`, duplicate accessible file handles and compare by file identity or, when necessary, a clearly labelled heuristic path match. **No Restart Manager fallback.**
- Show all detected processes (up to 128 distinct matching PIDs), PID, matching method, obtainable executable path and Windows service display name where available.
- Manually recheck, poll every 2 seconds on explicit request, cancel waiting, and copy a versioned diagnostic report. Optional wait notification (off by default) reports only that previously observed matching handles are no longer visible; it never promises release. The resident requests a native notification, separate windows flash the taskbar.
- Native settings from the main window or tray: language Auto/RU/EN, theme Auto/Light/Dark (high contrast takes priority), per-user Explorer registration and optional Windows startup. Language and theme preview immediately in the current window and Settings. Save persists the selections; Cancel restores them. Independent windows reload committed preferences on activation. Elevated settings are read-only. Compact DPI-aware layout, saved normal window geometry with monitor recovery, keyboard navigation and a read-only file field.
- Relaunch with UAC elevation on demand. The elevated scanner verifies and enables SeDebugPrivilege when assigned, uses up to four workers, and reports access failures; normal scans remain single-threaded. Protected processes may remain inaccessible.
- A separate, disposable invocation of **the same EXE** performs low-level scanning. A parent watchdog limits long-running/hung native requests; the scan watchdog may terminate **only its own worker process**, never another program holding a file. Optional user-confirmed D3 is a separate operation with ordinary-context and selected-target checks.
- No installer, service, driver, application telemetry or dedicated network client. Optional forced application termination is off by default and requires explicit per-target confirmation and fresh verification. D4 foreign file-handle closure is available since v0.6.0, separately default-off and session-only. Windows filesystem providers may perform remote I/O or authentication for selected UNC or redirected paths. Only the owned per-user Explorer entries, opt-out setting, language/theme preferences, one normal-window placement record and explicitly enabled current-user startup command persist. Disable startup and remove the Explorer entries before relocating/deleting the EXE. An existing conflicting startup command is not overwritten or removed.

### Process diagnostics

After a completed scan (not while scanning or waiting), right-click a matching row for **Process details**, **Copy executable path** or **Open recorded location in Explorer**; select a row and press Enter for details. These are recorded observations, not live process queries. Process details also give conditional advice to save work, close a recognized ordinary application normally and rescan; never stop services or system/security processes based on the report. Missing service information is not proof of eligibility. Unverified or unavailable executable paths cannot be copied. Explorer selection is only available to ordinary users for supported local paths on fixed drives; observed reparse points, non-files and unavailable locations are refused. It selects the recorded file, not a running process, and never invokes its executable verb. Reports explicitly state target identity availability, incompleteness indicators, visited snapshot records, process-access skips and separate inspection failure causes; absence of recorded indicators is not proof of release. Since v0.5.10, the report also retains the terminal waiting observation and its uncertainty in the copied report, and labels active waiting as the latest recorded scan only.

### Explicit DELETE-access check

After a completed scan with verified target identity, select **DELETE access** to request a separate, bounded diagnostic. It does not delete, rename, modify or unlock anything. It uses the current token without enabling privileges and opens only a supported local regular file with DELETE and read-attributes access, sharing read/write/delete. A successful verified open proves only that this particular open succeeded at that instant; it never guarantees deletion or rename. A sharing violation is a path-level observation, not evidence against a listed PID. Access denied, missing/changed targets, unsupported paths and uncertain failures are distinct. The open may briefly affect concurrent sharing. This action is disabled while scanning or waiting; it is never performed automatically. The report retains the observation separately from the previous handle list until another scan or file selection. See [limitations](LIMITATIONS.md).

### Optional confirmed application termination (D3)

First save work and try closing the recognized ordinary application normally. In standard mode, the row menu provides **Review application close…** for read-only identity/holder observations. Since v0.5.10, this review includes bounded counts of inspected candidate records, matching File IDs and uncertain records for the selected process. These are point-in-time observations, not proof of complete coverage or safe handle closure. To request **Force close…**, explicitly enable it in Settings (off by default). Only one selected eligible current-user/session application can be terminated; the default response to the warning is No. System, protected, critical, reported service, own-image and incompatible-token targets are refused; unavailable identity, role, access or holder evidence refuses. The user must recognize the exact ordinary application and rule out security/service roles. Windows cannot classify every role automatically. The executor rechecks process, actual ordinary access, current token, selected-file identity and recent positive holder evidence immediately before action. These observations cannot atomically freeze the file namespace or process state. Forced termination can lose data and corrupt files; it is not guaranteed to release a lock. The result is reported and the same file rescanned. D3 does not elevate, automate, act in bulk or close foreign handles. See [limitations](LIMITATIONS.md).

### Expert foreign-handle close (D4, introduced in v0.6.0)

If the handle closure check refuses an operation, keep the dialog open and copy the Win32 code and D4 stage text. D4.1 checks the initial selection, D4.2 the process and session, D4.3 duplication for attribute access, D4.4 the file identity on the local copy, D4.5 the repeat check while retaining the object, and D4.6 storage for confirmation. Include any candidate counts from that same dialog. Redact personal paths. The main Copy report button describes the general scan and cannot reconstruct this check. If a confirmation appears during diagnosis, choose **No**.

D4 is a distinct, optional expert operation, disabled by default and enabled only for the current process session. Enable it explicitly in Settings, then select an eligible matching row after a fresh scan and choose the expert handle-close command from its context menu. It targets one positively verified regular-file handle in one selected eligible ordinary process. The default confirmation is **No**. It rechecks the selected process, file, slot, token, rights and exclusions before one source-close call; it never retries, acts in bulk or runs from the CLI. An explicit access denial during the D4 review or before the source-close call can offer a separate UAC Expert Mode window. Only the original LockPeek process identity is carried; file, target process, slot and confirmation are not transferred. Keep that ordinary instance open. The new window verifies the full administrator token against its linked ordinary token and the original user/logon/session, asks for a new session opt-in, scans without SeDebugPrivilege, and requires a fresh selection and a fresh default-No confirmation. Alternate credentials, non-linked tokens, changed logon/session, enabled debug privilege, excluded targets or unavailable evidence are refused. General administrator diagnostics are not an action mode. Elevated Expert Mode does not enable D3, Explorer integration, persistent settings changes or broaden the eligible ordinary target class.

Important: Windows provides no atomic compare-and-close for a remote handle slot. The slot may be reused between the last check and the operation, so the call can close an unrelated object and crash or corrupt an application. Even a verified returned object or an absent slot afterward does not prove that the correct object was closed or that the file is free. The UI reports the observed API/result separately and rescans the same file. Hosted technical qualification does not replace Windows 10/11 client acceptance. For testing, use only disposable owned fixtures, never system/security/service processes or applications with valuable unsaved work. See [known limitations](LIMITATIONS.md).

### Read-only multi-file diagnostic CLI (introduced in v0.5.0)

Use the same portable EXE with redirected stdout and explicit, absolute drive-letter file paths (1–8, no wildcards, directories, device aliases, UNC or alternate data streams). The standard-user CLI never invokes GUI, elevation, DELETE-access, D3 or D4. Each input receives a separate JSON Lines schema-1 observation, including verified file identity when obtainable, PID/creation identity and match method, optional process metadata, incomplete/error/canceled/timeout state and no lock-release guarantee. Repeated verified file identities (including hard links) reference the earlier zero-based input index via duplicate_of; observations remain separate and time-dependent. Numeric 64-bit identities are strings. Long metadata is explicitly marked truncated. Starting with v0.5.5, up to three verified local file identities share one isolated inspection snapshot and, when holders are found, one fresh confirmation snapshot. Other paths retain individual scans. Schema 1 adds shared_snapshot, group_target_count and group_snapshot_count; elapsed time and coverage counters for grouped rows describe the same shared work and must not be summed.

PowerShell example (wait for the GUI-subsystem executable, redirect output to a file):

~~~powershell
$p = Start-Process -FilePath .\LockPeek.exe -ArgumentList '--diagnose "C:\Data\a.txt" "C:\Data\b.txt"' -RedirectStandardOutput .\result.jsonl -Wait -PassThru
Get-Content .\result.jsonl -Encoding utf8 | ForEach-Object { ConvertFrom-Json $_ }
$p.ExitCode
~~~

Exit codes: 0 = all observations complete (not proof of release); 1 = at least one incomplete/error/canceled/timeout observation; 2 = invalid input; 3 = nonordinary or unverified token; 4 = unavailable or failed stdout; 5 = internal failure. Scan work has a shared 120-second cancellation budget plus bounded worker teardown; an output consumer must drain stdout. Remaining inputs are reported canceled after cancellation. Starting with v0.5.8, file observations (including wait) add the schema-1 boolean `holders_omitted_due_to_interruption`: true for cancellation or timeout, with an empty holders array that does not represent an absence observation. The progressive single-file scan adds the optional-consumer schema-1 array `provisional_observations`: PID, creation string, initial match and `confirmed:false`. It never populates `holders` with initial observations and may be empty even after interruption. Grouped rows add optional schema-1 `provisional_target_identity` (volume string and file ID hex string, or null), distinct from the current `target_identity_known`, `volume` and `file_id` fields. Pinned wait/folder observations suppress initial records when file identity cannot be reconciled. A matching historical folder identity does not confirm the current path. Previously emitted records are unchanged. Ctrl+C/Break is supported when a console is attached; otherwise use the fixed budget. These are point-in-time observations, not live monitoring or action authority.

### Explicit bounded waiting (introduced in v0.5.4)

```powershell
$p = Start-Process -FilePath .\LockPeek.exe -ArgumentList '--wait-file 30 "C:\Data\a.txt"' -RedirectStandardOutput .\wait.jsonl -Wait -PassThru
$p.ExitCode
```

Specify one supported file and an integer duration of 1–120 seconds. Ordinary-token only; poll after each scan with a two-second pause, pin verified file identity on the first usable observation and stop on changed/unavailable identity, deadline, cancellation, scan error or absence of observed matches. The final schema-1 observation adds `kind: "wait"`, `wait_status`, `wait_limit_ms`, `wait_elapsed_ms`, `scan_attempts`, `previous_matches_observed`, `pinned_volume` and `pinned_file_id` (null until the initial identity is verified). Statuses distinguish initial absence, previously observed matches no longer seen, target change, unavailable evidence, deadline, scan timeout and cancellation. Exit 0 requires a complete same-identity absence observation; exit 1 covers incomplete absence and every other stop. Codes 2–5 retain their CLI meanings. No cached holders are presented as live if the deadline expires between scans. The budget covers scan work and pauses, plus bounded worker teardown; stdout must be drained. This is not a deletion-access check or release guarantee. No persistent monitoring or process/file action.

### Direct folder diagnostic CLI (introduced in v0.5.1)

~~~powershell
$p = Start-Process -FilePath .\LockPeek.exe -ArgumentList '--diagnose-folder "C:\Data"' -RedirectStandardOutput .\folder.jsonl -Wait -PassThru
Get-Content .\folder.jsonl -Encoding utf8 | ForEach-Object { ConvertFrom-Json $_ }
~~~

A separate isolated worker enumerates the immediate children of an explicitly selected local fixed-drive directory (absolute supported path, no trailing slash, no drive root, no known reparse ancestors). Up to 14 regular files and 2048 directory entries, with the same shared scan budget. A schema-1 folder summary precedes individual file observations; it states enumeration errors, omitted subdirectories, skipped unsupported entries and limits. Subdirectories are outside this nonrecursive scope; handles to the directory itself are not inspected. Each selected file is scanned through the existing scanner and must match its enumerated volume and 128-bit File ID before holder evidence is attributed. Changed/unverifiable identity is an incomplete error. Enumeration and file observations are not atomic; file IDs may be reused, paths may change and directory entries can appear/disappear. Files beyond bounds or with unsupported identities are not silently reported as clear. No directory mutations or destructive actions. Exit 0 requires complete enumeration within the stated scope and complete per-file observations; exit 1 indicates incompleteness, error or cancellation. The explicit-file CLI remains unchanged.

### Multi-file GUI (introduced in v0.5.2)

Choose two to eight files in the native file chooser or drop multiple supported files onto the main window. An independent nonresident read-only diagnostics window shows per-file progress, holder observations and uncertainty, with cancellation and a shared 120-second scan budget. Existing single-file selection and D3 remain separate; no action controls or elevation in the batch window. Use Ctrl+A/Ctrl+C inside the report to copy text. The same window can be opened explicitly with the command:

~~~powershell
Start-Process -FilePath .\LockPeek.exe -ArgumentList '--files "C:\Data\a.txt" "C:\Data\b.txt"'
~~~

Since v0.5.5, LockPeek groups up to three verified local files per isolated inspection; unsupported or unverifiable paths retain individual scans. A grouped observation is not an atomic filesystem snapshot.

### Folder GUI (introduced in v0.5.3)

In ordinary mode use **Choose folder** in the main window or tray menu. The native Windows folder picker opens a separate read-only report using the same isolated direct-child enumeration and identity reconciliation as the folder CLI. Up to 14 files and 2048 entries; no recursion or inspection of directory handles. Progress, cancellation, limits and incomplete observations are shown. The single-file selection and actions remain separate. Since v0.5.6, the ordinary Explorer folder context-menu command opens the same report. The same dialog is available with:

~~~powershell
Start-Process -FilePath .\LockPeek.exe -ArgumentList '--folder "C:\Data"'
~~~

## About, relocation and removal

Open **Settings → About / help** (including in an elevated read-only window), or use **About / help** in the resident tray menu. The native help shows the version, supported platform, system-only dependencies and diagnostic limitations; it does not open a website or write preferences.

To relocate or remove the portable EXE:

1. While it is still at its original path, open ordinary Settings. Disable Windows startup if enabled, and remove the Explorer menu. Integration changes take effect immediately; verify both states.
2. Close separate scan windows and choose **Exit** from the tray. Close any elevated instance.
3. Move or delete the EXE. For relocation, launch from the new path and explicitly re-enable the desired integrations. Explorer opt-out is retained until re-enabled; Windows startup remains opt-in.
4. Per-user preferences and saved geometry may remain after removal; there is no installer or automatic registry cleanup. A conflicting or stale startup command is not adopted or deleted. If the file was moved before disabling startup, restore the original EXE path first, then disable its owned command. Do not remove unrelated registry entries.

## Build

The final release requires **Visual Studio 2026 / MSVC v14.52 or newer, confirmed stable**, the Windows SDK, and `/std:c++23`. Stable MSVC 19.52.37029 (toolset 14.52) has successfully qualified published releases. **Provisional development/testing** on stable MSVC 14.51 is explicitly supported with `/std:c++23preview`; this is *not* a release-qualified build. No silent `/std:c++latest` or C++20 fallback is permitted. The project requests `/MT` for the release configuration, uses standard Windows DLLs and enables CFG/ASLR/DEP. Run from a VS 2026 x64 Developer PowerShell with script execution permitted for the current session:

```powershell
$ErrorActionPreference = 'Stop'
$vcvars = Join-Path $env:VSINSTALLDIR 'VC\Auxiliary\Build\vcvars64.bat'
$msbuild = Join-Path $env:VSINSTALLDIR 'MSBuild\Current\Bin\MSBuild.exe'
. .\scripts\msvc-toolchain.ps1
$selected = Get-MsvcToolchain -VcVars $vcvars
New-Item -ItemType Directory -Force .artifacts | Out-Null
& $msbuild LockPeek.sln /m /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:PreferredToolArchitecture=x64 "/p:VCToolsVersion=$($selected.ToolsetVersion)" /v:normal | Tee-Object -FilePath .artifacts\msbuild.txt
if ($LASTEXITCODE -ne 0) { throw 'MSBuild failed' }
& .\x64\Release\LockPeekTests.exe
if ($LASTEXITCODE -ne 0) { throw 'Native tests failed' }
.\scripts\verify-release.ps1 -Exe .\x64\Release\LockPeek.exe -ReportDirectory .artifacts -VcVars $vcvars -BuildLog .artifacts\msbuild.txt
```

For a **provisional MSVC 14.51 development run only**, append `/p:UsePreviewCxx23=true` to the MSBuild command and `-AllowProvisionalToolchain` to the verifier invocation. GitHub Actions selects the mode explicitly and labels C++23 preview artifacts as not release-qualified. The verifier checks the selected x64-hosted compiler and actual application/test compilation records, the exact language mode, PE imports, hardening flags, architecture and size. The binary is **unsigned**. Ordinary CI builds and tests artifacts; a separately authorized release workflow publishes the verified stable artifact.

## Download and current status

[Latest full release](https://github.com/StanleyLl0yd/LockPeek/releases/latest) — Windows 10/11 x64, portable and unsigned. Extract the ZIP or run the standalone EXE. Check the SHA-256 against the release's `SHA256SUMS.txt`.

Release history and verified hashes are available from the release pages. [0.1.11](https://github.com/StanleyLl0yd/LockPeek/releases/tag/v0.1.11) passed owner tray/Explorer acceptance (8/8) and the original Excel workload in 156/157 ms ordinary/elevated. These measurements are not a universal performance guarantee. M3 changes are tracked in the roadmap; client acceptance remains open in [issue #2](https://github.com/StanleyLl0yd/LockPeek/issues/2).

## Source layout

`src/scanner.cpp`: contained native handle enumeration and subprocess scanner protocol. `src/app.cpp`: native themed Win32 UI and 2-second waiting. `tests/test_main.cpp`: unit tests plus deterministic file-holder integration tests. `.github/workflows/windows.yml`: build, test and PE checks.

See [roadmap](../ROADMAP.md), [architecture](ARCHITECTURE.md), [testing](TESTING.md) and [known limitations](LIMITATIONS.md).

Project-owned LockPeek work is licensed under [GPL-3.0-or-later](../LICENSE). See [copyright and distribution notices](../COPYRIGHT.md). Historical releases are unchanged.

## Product direction

**Find. Understand. Unlock.**

LockPeek aims to combine the practical lock-resolution workflow of dedicated Windows unlockers with transparent diagnostics, a small portable native executable and conservative action boundaries. The intended audience is Windows users and IT administrators who want to identify file holders, understand uncertainty and resolve a lock without installing a larger utility suite.

The capabilities of the checked-out source are described above; see the linked release notes for the actual published version. Planned improvements beyond the checked-out source include further measured performance improvements, improved resolution workflows and client compatibility. Any operation that changes a file or another process requires a separate, explicit, appropriately verified user action; no automatic or bulk destructive actions. Foreign-handle closure is not a promised feature.

The [roadmap](../ROADMAP.md#product-first-delivery-priorities) defines delivery priorities and known product gaps. [Development instructions](../AGENTS.md) define the engineering strategy. LockHunter, PowerToys File Locksmith and other tools are reference points, not a feature-parity mandate or evidence of comparative performance.

Since v0.5.4, in batch and folder reports, select a verified observed file after the report completes and choose **Inspect file** to open a new ordinary single-file scan of its current path. Prior observations, process selection and consent are not transferred. **Copy report** copies the displayed completed report. No action is performed by either button on a file or another process.

### Mapped-file observations (single-file diagnostic)

In ordinary context, a single explicit GUI scan and single-file `--diagnose` use the remaining original scan budget (up to six seconds for mapping) after the progressive handle scan. The copied report and schema-1 `mapping_observation` object distinguish exact native-path heuristic evidence, image and data **region** counts, and coverage counters. `action_authority:false`; these observations never enter `holders` or action selection. A null mapping object means not checked (wait/batch/folder); an incomplete/error object means unavailable or limited coverage, not absence. Elevation does not enable mapping; the ordinary-token mapping worker has query-only rights and no memory-content reads. If mapping cannot finish in the remaining budget, prior handle evidence remains. The Wait for handles button and CLI wait observe handle matches only, not mapped-file release. No deletion guarantee.

Optional mapped-process executable basenames may be reported when PID and creation identity can be rechecked within the remaining scan budget. The schema-1 observation field `process_basename` is a basename or null, never a full executable path or an action target. A missing name does not invalidate the earlier mapped-path observation; the process may have exited or metadata may be unavailable.

Since v0.5.14, `mapping_observation.elapsed_ms` is the separately measured mapping phase in milliseconds (including optional name enrichment and worker cleanup), or null when the phase was not started. The existing top-level `elapsed_ms` retains its handle-scan meaning. The copied report and GUI explain mapping coverage limitations separately. An interrupted handle scan suppresses mapped rows consistently. No timing is a hard end-to-end guarantee.

Batch/folder and CLI diagnostics distinguish a failed or interrupted scan from an empty successful observation. Failed scans omit holder rows; the additive schema-1 `holders_omitted_due_to_scan_error` flag distinguishes Win32/NTSTATUS errors from interruption, and may coexist with the interruption flag. Nonfatal incomplete scans retain positive holder observations. A copied grouped historical report includes the initial volume and hexadecimal File ID; that identity is not proof of the current path or action authority.
