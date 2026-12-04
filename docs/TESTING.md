# Test plan and verification status

## Automated tests included

`LockPeekTests.exe` performs deterministic unit checks for IPC validation, native-handle buffer bounds, path and command-line escaping, and Unicode acceptance. It then creates **its own** temporary file and launches two child file holders without delete sharing. Where the filesystem supports hard links, the test also checks volume/file-ID matching through an alternative path. A third file holder allows delete sharing to confirm that the scanner reports an open handle without assuming that it blocks deletion. `RunIsolatedScan` must discover both child PIDs; after cooperative release it must stop listing them. A missing file must report a Win32 error. All temporary files and handles are owned and cleaned up by the test program. Holders have an independent five-minute deadline; the parent signals and checks cooperative exit, and any abnormal cleanup is restricted to retained handles of its own child processes.

GitHub Actions is configured to build Win32 x64 with `/MT`, run these tests, validate imports, PE hardening and file size, and upload the unsigned binary and diagnostic report as CI artifacts. When the runner has stable MSVC 14.51 rather than 14.52+, CI uses an explicitly marked **provisional** `/std:c++23preview` development run. That run can validate behavior but cannot qualify a published release. The build/test workflows have only `contents: read` permissions; publication is separately authorized.

## M5 automated regressions

The native tests additionally exercise cooperating integration mutex owners across processes, exact IPC framing, cancellation, stale completion discard, A-to-B selection while waiting, recovery without a posted wakeup, failed wait/recovery timer creation, worker allocation exception delivery and completion while a real settings modal is open. Deterministic UI fault fixtures compile only into the test executable; the released application has no fault-injection command or environment switch. The mutex tests do not mutate the registry and do not establish atomicity against older or external writers.

Both Windows workflows require actual application and test compiler-command evidence, selected x64-hosted MSVC, exact C++ language mode and numeric PE CFG evidence. The hosted Windows PowerShell 5.1 step parses the QA scripts, runs compiler/CFG evidence fixtures and verifies owned-window identity, bounded cleanup of a deliberately modal owned test process, isolation from a second owned fixture, normal close and already-exited rejection. Forced cleanup is confined to the retained process object of a disposable test fixture, not a LockPeek product feature. Hosted PowerShell 5.1 execution is not ordinary-user Windows 10/11 client acceptance.

## Historical provisional Windows verification (11 November 2026)

- [Exact-head Windows CI #20](https://github.com/StanleyLl0yd/LockPeek/actions/runs/42992621400) passed **47/47** native unit/integration checks on PR head `18b3273598ccb51391fea5d5ee3e72e33e99ea60`, including the bounded IPC scanner, waiting uncertainty gates, Unicode, two holders, hard links, delete sharing, missing files and cancellation.
- Windows Server 2025 hosted runner; Visual Studio 2026/MSVC 19.51.36260, **provisional** `/std:c++23preview`.
- Executable: 230,400 bytes; only seven Windows system DLL imports. No dynamic VC++ CRT imports; manifest/CFG/ASLR/DEP checks passed. GUI idle startup and forged-message smoke passed on the server runner. The binary's SHA-256 must be read from the corresponding run's `build-info.txt`.
- **None** of these checks qualifies a clean Windows 10/11 client deployment or a stable 14.52+ C++23 build.

## Historical release qualification (0.1.10, 2 December 2026)

For current release assets and digests, use the [release history](https://github.com/StanleyLl0yd/LockPeek/releases). M4-B qualification is tracked in [#28](https://github.com/StanleyLl0yd/LockPeek/issues/28).

- [Windows CI](https://github.com/StanleyLl0yd/LockPeek/actions/runs/46862371796) and [Stable MSVC C++23](https://github.com/StanleyLl0yd/LockPeek/actions/runs/46862371813) passed on exact PR #14 head `750a39b4848fd56af23e8d6a066ac25248a0dc04`. Stable compiler: 19.52.37029, `/std:c++23`, native failures 0, GUI layout smoke failures 0.
- [Publisher](https://github.com/StanleyLl0yd/LockPeek/actions/runs/46862671795) succeeded: protected squash merge, matching source tree, verified release assets and tag `v0.1.10` pointing to `a2b47489719eb30909a3656b93648117ecf84db2`.
- Released EXE SHA-256: `f40d458d03e5b95a79a3c36415dd950eedf61967cf8c1633a44c008547a227b5`. Qualification refers to the tested tree; do not describe it as a separate post-merge CI run.
- Client evidence already confirms the 0.1.7 performance fix for the owner's workload: 172 ms ordinary / 187 ms elevated, same Excel PID/File ID, 177 versus 13 inaccessible PIDs, 17 versus 37 deliberately skipped pathname queries. SeDebugPrivilege was enabled and verified. Both results were explicitly incomplete. Later versions preserve the scanner.
- Owner screenshot review accepted the 0.1.9 design as a basis and requested smaller text/controls. Visual acceptance of 0.1.10 remains open.

## Slow final-path regression acceptance (v0.1.7)

- Reproduce the original Windows 11 case where elevated v0.1.6 took 15,188 ms and logged a single 15,047-ms `FinalPath` for PID 10324, while non-elevated took 141 ms. In the new version, a foreign handle lacking File ID must **not** trigger `FinalPath` when target File ID is known; the report must count a skipped path and declare the scan partial.
- If selected target File ID is not available, preserve the existing explicitly heuristic path fallback and isolated worker deadline. Never claim a complete scan in either case when candidate identity was unavailable.
- Compare same-file matching, elapsed time, skipped-path count, inaccessible PIDs and SeDebugPrivilege on actual client Windows. Hosted CI alone does not prove performance improvement.

## Elevated performance and debug privilege acceptance (v0.1.6)

- Compare copied reports for the **same locally open file** after a normal and an admin scan. Confirm both identify the same holder by File ID, list the elapsed time and the number of worker threads, and include the slowest stage/PID when measured.
- In normal mode SeDebugPrivilege must say *not elevated*, with one worker. In elevated mode the isolated worker must report whether SeDebugPrivilege was **enabled and verified**, missing from its token, or failed (with Win32 error); no automatic elevation and no permanent token change in the main GUI.
- Verify the exact client timing; hosted Windows Server CI cannot establish a speed-up on the original Windows machine. Enabling debug privilege may increase inspection work; a new timeout must remain explicit, not hidden.
- Verify no PPL bypass is attempted, no PROCESS_ALL_ACCESS requests, and no forced handle closes or external process termination. Run with limited account and deliberate Win32 denial conditions. Confirm a shared FILE_OBJECT never crosses shard boundaries, and number of workers never exceeds four.

## Additional access diagnostics acceptance (v0.1.5)

- Copy report after ordinary and elevated scans. Check `PROCESS_DUP_HANDLE` access failure total, per-error counts, and individual PID/error records; preserve the existing one-line GUI summary.
- Check that a PID whose creation time cannot be verified appears as `[name unavailable]`, not a potentially reused image name; name attribution must not request extra privileges or misidentify the process.
- Reject malformed IPC (currently LPK7) (duplicate/zero PIDs, missing Win32 errors, inconsistent counts, excessive detail count). A record count over 256 must be reported as capped, not silently complete. Reject mismatched or overflowing failure-counter sums, impossible overlap with cached negatives or inaccessible candidates, missing partial flag and contradictory File ID/path states. Confirm the report distinguishes visited snapshot records from verified handles, and the sum of attempted inspection failures excludes candidates skipped before process duplication access.
- Compare two scans on the same client. Access failure counts are observations and do not establish PPL protection, file ownership or a deletion lock. Nothing is logged persistently or sent over the network.

## Native UI refresh acceptance (v0.1.8)

- Verify the embedded multi-size application icon, initial empty-state instructions, selected file and process list, standard/elevated mode label, and count/elapsed time.
- Check keyboard navigation (Tab/Shift+Tab, Space), Ctrl+O, F5 and Ctrl+Shift+C; verify that copying reports success only after successful clipboard transfer.
- Resize the window and move between displays at 100%, 150% and 200% DPI. Verify that long localized status text wraps, controls do not overlap, and list columns remain usable. Check English and Russian; test Windows high contrast and switching back.
- Exercise file picking, drag/drop, initial command-line file, recheck, waiting/cancellation, UAC acceptance/cancellation, no matches, partial results and error states. The empty-state text must not imply a file is safe to delete. During a recheck, any visible prior results are labelled as previous results.
- The GUI remains native Win32/Common Controls and GDI. No scanner/IPC/privilege changes or new runtime dependencies.

## Native theme polish acceptance (v0.1.9)

- Verify Windows Explorer EXE Details, window caption and copied report identify the same version. Confirm the application icon remains embedded.
- Verify unified buttons (enabled/disabled/hover/pressed/keyboard focus), the UAC shield, rounded file field with visible placeholder, mode pill, status icon, softened table header and larger native report rows.
- Switch Windows app color mode from light to dark and back while the application is open. High contrast takes precedence over both. Windows 11 supports the documented DWM caption attribute; on older builds, the native title bar and system dialogs/scrollbars may retain their system style. No private DWM or UxTheme ordinals, no theme setting writes.
- Check empty, scanning, canceled/error and confirmed-match states, and the explicit partial-result warning. The edit remains read-only and selectable; the list remains a native accessible report control. Test keyboard navigation and copy, EN/RU labels, mixed 100%/150%/200% DPI, default/minimum size and long status details.
- Automated GUI smoke checks native control types, read-only path field, versioned caption and basic geometry. They do not prove theme rendering, screen-reader behavior or visual acceptance. Use actual client Windows for those checks.

## Compact native layout acceptance (v0.1.10)

- At 96 DPI, the base Segoe UI font is 9 pt (12 px logical height), title 18 pt, action buttons 32 px and report row image height 22 px. Default outer window is 900 × 560 logical pixels; minimum track size 740 × 480.
- Verify Russian and English button labels, header text, placeholder, status warnings, empty-state icon and multiline status remain readable and do not clip at default and minimum sizes. Test system light/dark, high contrast and 100%/150%/200% DPI; do not confuse smaller logical dimensions with disabling DPI scaling.
- Existing GUI smoke exercises default and compact minimum dimensions. Actual rendering and localized text fit still require client Windows visual acceptance.
- Scanner behavior, privilege activation and safety warnings are unchanged.

## Tray and Explorer integration acceptance (0.1.11)

- Launch without arguments using an ordinary token: icon in notification area (including overflow), no taskbar/main window, no unsolicited scan. A second default launch must not add another resident. If the notification area is unavailable, the window stays visible. Direct elevated startup must also stay visible, without registering a tray icon.
- Click tray icon to open; close the resident window to hide; right-click to choose a file or exit. Closing stops periodic waiting; a requested scan may finish. Exit removes icon and stops the worker. Restart Explorer and verify icon restoration.
- In ordinary user mode the static file verb appears after startup; on Windows 11 use Show more options. Choose one ordinary file with spaces/Cyrillic and verify a standalone visible window immediately selects and scans it. Multiple-file selections must not be supported. The separate window exits on close; the tray resident remains independent.
- Remove the file verb in tray menu, restart and verify opt-out persists; re-enable it, relocate EXE and verify refresh. Check explicit `--register-menu` / `--unregister-menu` in a non-elevated process. No changes to HKLM, Run keys or Explorer process. Reject an unowned verb collision, report registry failures and do not register in an elevated process.
- Explicit UAC launches a visible independent window with selected file preserved (or empty `--show` window). No cross-integrity forwarding or message filter relaxation. Test cancellation.
- Hosted tests use `--show` for the existing GUI geometry smoke and a dedicated disposable-runner tray lifecycle/file invocation smoke. **Run GUI/tray smoke only in a disposable Windows user profile or VM:** ordinary resident startup can write the owned HKCU Explorer integration, and resizing/closing windows can persist placement. Cancelling Settings does not undo these unrelated intentional writes. The test-only `--gui-message-smoke` entry point must be given only the HWND of the LockPeek instance launched for that test; never target an unrelated window. If the hosted token is elevated, visible elevated startup is exercised instead; if no notification icon can be created with an ordinary token, visible fallback is exercised; actual Explorer menu appearance and registration lifecycle require normal-user Windows client QA. The QA client script's automated preflight uses `--show`.

## M3-A settings acceptance (0.2.0 candidate)

- Open Settings from the main window and tray; check native keyboard navigation, RU/EN text and the read-only elevated view. Select Auto/RU/EN and Auto/Light/Dark; verify immediate preview in both the current main window and settings, including an existing scan result. Cancel restores prior language/theme without persisting. Save retains the changes without restart; activate a separate window to reload committed preferences. Verify high contrast overrides either theme.
- In an ordinary disposable user account, inspect registration status; add/refresh and remove the Explorer verb, then check the selected language on refresh. Integration actions are immediate; canceling appearance changes does not undo them.
- Windows startup is OFF in a clean account. Explicit Enable creates only the named current-user Run value with an absolute quoted EXE command and --startup; Disable removes only the exact command. Verify sign-in launches a hidden resident, Windows' own Startup Apps override, and collision/malformed-value refusal. Disable before relocation; no automatic adoption of stale or unrelated startup commands. Elevated settings must never write.
- No selected file history, telemetry, additional dependencies, or scanner changes. Hosted tests cover pure settings encoding/theme precedence, settings-button geometry, actual language/theme selection notifications in a test-only writable dialog with no Save/integration command, immediate owner and dialog localization, dark background brush, Cancel rollback, dropdown contents, and disabled mutation controls for elevated production dialogs. They do not write user preferences or startup entries. Actual dialog rendering, persistence and normal-user integration require client evidence.

## M3-B placement acceptance (0.2.1 candidate)

- On an ordinary account resize/move a visible window, close and reopen via tray and Explorer; repeat after restarting the resident. Confirm the normal bounds restore and hidden-only startup/exit does not overwrite existing placement.
- Move between monitors at different DPI, including negative screen coordinates; close, unplug the saved display, reopen and confirm the window is wholly within an available work area. Reconnect and verify normal restore. Work areas smaller than the minimum may require a reduced window; no promise of readable layout below the supported minimum.
- Minimized/maximized windows are not saved as normal geometry. No selected file paths or monitor history; only one versioned bounds record. Elevated instances may read geometry, never persist it.
- Hosted unit tests exercise scaling, negative coordinates, clamping, missing monitors, tiny work areas and invalid records. Real multi-monitor behavior and ordinary-user persistence require client acceptance.

## M3-C wait notification acceptance (0.2.2 candidate)

- Notification preference is off by default. Enable in ordinary Settings; verify Save persists it, Cancel does not and previous language/theme settings are retained on update. Elevated Settings remains read-only.
- Select a file held by a disposable test process. Explicitly start waiting, minimize the window, then release the holder. When previously observed matching handles are no longer visible, the ordinary resident requests one system notification; standalone and elevated windows request three taskbar flashes. Windows may suppress notifications. The result status remains authoritative.
- Verify no notification on ordinary scans, initial absence, canceled waiting, replacement, errors, timeout, truncation or missing current file identity. Hiding to the tray stops repeated waiting as before. No implicit monitoring.
- Verify partial and initially unpinned observations retain explicit uncertainty. Both still require a verified current target identity, prior observed matches and all other observation gates. Notifications do not reveal file paths or assert successful unlock or deletion safety. Hosted unit tests exercise classification and gating; actual notifications, persistence and Windows suppression behavior require client QA.

## Client Windows 10/11 evidence procedure

Use two fresh **x64 client** virtual machines, Windows 10 22H2 and Windows 11. Install neither a standalone VC++ Redistributable nor an additional .NET SDK/Desktop Runtime before the first LockPeek test. Use the **same** unsigned EXE from a single, exact-head, stable-MSVC qualification artifact. Keep its `build-info.txt` and SHA-256. A registry software listing alone cannot establish that an image is clean.

Copy `scripts/qa-client.ps1` and `scripts/owned-process.ps1` together into the same `scripts` directory on each disposable VM. Run from an ordinary, **non-elevated** PowerShell console (substitute the artifact's SHA-256):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\qa-client.ps1 -Exe .\LockPeek.exe -ExpectedSha256 YOUR_64_CHARACTER_SHA256 -ReportDirectory .\qa-evidence
```

The script rejects a hash mismatch, Windows Server and non-x64 machines, then starts the GUI, verifies a main window, samples idle CPU/memory and writes `Windows-10-preflight.json` or `Windows-11-preflight.json`. **An automated preflight PASS is never manual QA acceptance.** Record OS build numbers, screenshot/video evidence and the two JSON reports. Test the following manually on **both** machines:

1. Cold startup and ordinary user operation without separately installed runtimes; no installation or external DLL required.
2. File picker, Explorer drag/drop, a quoted CLI path, keyboard focus/navigation, clipboard report, manual recheck.
3. RU/EN UI, Cyrillic/non-ASCII names, spaces, very long paths, and 100%/150%/200% DPI.
4. Two file-holder processes, delete-sharing case, inaccessible/protected holders, missing/deleted/replaced file, path identity, and explicit partial/incomplete notices.
5. Wait and cancel, holder release, timed-out or partial scans, slow paths/filters, and error handling; never report that deletion is guaranteed safe.
6. Explicit UAC acceptance and user-cancelled UAC. Elevated drag/drop from unelevated Explorer may be blocked by UIPI; it must not be represented as supported.
7. Idle and scanning CPU/memory, GUI responsiveness, and absence of orphaned scanner workers after normal completion/cancellation.

For every test, record PASS/FAIL/NOT-TESTED with screenshots or a reproducible note. Attach both VM reports and the manual test matrix to [issue #2](https://github.com/StanleyLl0yd/LockPeek/issues/2). Full client acceptance is **not** complete when any mandatory case is missing.

## M3-D About/help acceptance (0.2.3 candidate)

- From ordinary and elevated Settings, open About / help with mouse and keyboard. Verify modal ownership, closing with OK/Escape, numeric version, selected language, diagnostic uncertainty and portable removal/relocation guidance. No preference write or integration mutation on opening or closing help.
- From the resident tray menu, open the same help; dismiss it without opening the main window or changing the selected file. Verify language, tray lifecycle and readability at supported DPI and themes. Verify Settings, About/help and recorded process details use the active dark/light appearance and start with no text selection. Windows-managed title bars, scrollbars and other system dialogs may retain system styling.
- On a disposable ordinary-user profile, disable startup and remove the Explorer verb before relocation, exit all instances, move the EXE and explicitly enable the intended integrations. Confirm no stale startup command, opt-out retained until explicitly re-enabled, and no unrelated registration removed. Remove integrations and delete the test EXE afterward. Preferences may remain.
- Hosted GUI smoke opens and closes About/help from Settings without modifying the registry, including the elevated path on an elevated runner. Real tray, DPI, locale and relocation acceptance remains client QA in #2.

## M4-A recorded diagnostics acceptance (0.3.0 candidate)

- With a disposable holder, right-click a matching row and use Enter on the selected row to open read-only process details. Check PID, File ID vs heuristic, recorded path and optional service, snapshot warning and deletion-lock caveat.
- Copy recorded executable path and verify exact clipboard text; unavailable paths are disabled. Right-clicking an empty row, scan in progress or explicit waiting must not expose stale row actions. No process access or executable launch from these actions. In an ordinary window, select an existing local recorded EXE in Explorer; elevated, unavailable, malformed, UNC/device, overlong and observed reparse-point paths must be disabled or refused. Missing/moved file and Shell errors must not execute a program.
- Compare reports from complete, partial, truncated, canceled and errored scans; target identity availability, reasons and unverified-handle counts must be explicit, with no safety guarantee.
- Unit tests cover every reason flag, unavailable metadata, both match types and conservative Explorer path eligibility (including aliases and embedded NUL). Hosted tray/file-invocation smoke additionally holds its own temporary file, selects real result rows with the keyboard until it finds the exact PID of its own holder, opens and closes the process details dialog, and verifies read-only snapshot text. Actual clipboard, context menu, full keyboard UX and Shell selection remain client checks.

## M5 bounded GUI resource regression

The existing owned-file GUI fixture performs two warmup scans followed by eight measured rechecks. Each completed scan must retain nonempty results; kernel handle, GDI and USER object counts are sampled through the retained child-process handle. Every sample must stay within two objects of its warmed baseline for each counter. The tolerance permits small transient or lazy allocations, not sustained per-scan growth. This short hosted regression is not proof of leak freedom, worker-process absence, long-duration memory stability or Windows 10/11 client acceptance. No production behavior or test target scope is changed.

## M5 sustained resource and client acceptance protocol

The owner-authorized ordinary v0.3.2/v0.3.3 builds are intended for iterative client testing; v0.3.3 is now the latest ordinary release (run 47132496975, exact-main source `9addd9e23b1558e826398477da1f1a5a48d5e6e4`, public byte verification passed). The initial sustained hosted run 47071984042 failed its kernel-handle growth screen (186 to 189, allowed maximum 188, after 170 scans / 375688 ms). The cause is not established; neither release publication nor the short smoke closes the sustained or client acceptance gates. Record new observations in #31 and client evidence in #2.

This protocol defines proposed engineering acceptance limits for the outstanding runtime gate in #31; no result is implied. Use a disposable local desktop VM and account on each clean Windows 10 x64 and Windows 11 x64 image. Record the OS build, CPU architecture, token mode, clean-image provenance and source commit/tree, workflow run, artifact identity and EXE SHA-256. Test the final M5 candidate separately from the published v0.3.3 and earlier release binaries; do not combine evidence from different executable hashes. CI artifacts expire; retain a verified copy or obtain a newly qualified build, and document its actual hash. Do not treat a rebuilt binary as byte-identical without checking it.

1. Run `scripts/qa-client.ps1` from the exact candidate source under ordinary Windows PowerShell 5.1 with the expected EXE SHA-256 and a unique report directory. Preserve the preflight JSON. This establishes only startup, basic idle footprint and client/token evidence, not a clean-image proof. Complete the manual compatibility cases below separately.
2. Start the qualified EXE with a dedicated local temporary file held open by a cooperating test process in the disposable account. Keep the fixture open; do not target real applications or files. Verify a matching row for the known fixture PID. Record the LockPeek GUI PID and creation time, and ensure the same live process is sampled throughout each phase. Record completion, elapsed time, private bytes, working set, kernel handles, GDI objects, USER objects, thread count and CPU time; collect counts using Windows process diagnostics, with PID/creation-time verification. Missing samples are NOT RUN, not zero. Allow ten completed warmup scans before measuring.
3. Run at least 100 completed rechecks of the same held file, including at least 30 minutes of explicit waiting with the holder still open (count completed cycles, not attempted clicks or timer ticks). Sample after completed scans or quiescent intervals at least every ten completed cycles and every five minutes during waiting. Separate scan peaks from idle measurements. Stop waiting, observe the final completed scan, then allow ten seconds for cleanup before the final idle sample. Each cycle must retain the known fixture or explicitly record why the scan was incomplete; unexplained stale results, hangs, unexpected errors or crashes fail the scenario.
4. Exercise repeated waiting cancellation/restart, file reselection and cooperative fixture release; use at least ten iterations of each transition and include an explicit DELETE-access check on the owned file. Do not delete, rename or forcibly close an unrelated process/handle. After each scenario, allow ten seconds for quiescence. Observe worker processes belonging to the recorded GUI instance (correlate parent identity, start time and executable); verify no such worker remains after quiescence or normal GUI/tray exit. If worker identity or exit cannot be observed reliably, record NOT RUN rather than claiming absence. Never terminate unrelated processes for cleanup.
5. Proposed screening limits at comparable quiescent samples: kernel/GDI/USER counts each no more than two above the warmed baseline; threads no more than two above baseline; private bytes no more than 8 MiB above baseline, and no sustained positive trend across the last five samples; working set recorded for diagnosis, not a leak oracle. Investigate any threshold exceedance, monotonic growth, unexplained idle CPU use or residual worker. Do not silently relax limits to pass. Document genuine cache/lazy-allocation effects with reproducible evidence and separately review any adjustment. Repeat under explicitly elevated launch for the same disposable workload, recording a separate baseline and confirming no automatic elevation or unintended persistence. These proposed limits are screening criteria, not proof of leak freedom.
6. Record PASS/FAIL/NOT RUN for each OS, token mode and scenario, along with warmup and measured counts, elapsed duration, sample series, failure evidence, preflight JSON and artifact hash. Redact personal paths and unrelated process information before attaching evidence to #31; use #2/#17/#28 for client functional cases. Run the exact final qualified tree again if executable-affecting changes invalidate the evidence. Report elevated-only hosted data as hosted, not ordinary client acceptance.

### Optional native soak runner (disposable VM only)

The separate CI artifact `LockPeek-M5-QA-test-runner` contains the test EXE and its source/application/test-runner hash metadata. Use it with the matching application artifact from the same successful Windows native CI run. Verify both executable hashes against `qa-runner.txt` and the run's build evidence before execution; never ship the test runner as a release asset. Use a disposable account because ordinary window placement can be persisted. Do not pass an unrelated executable.

```powershell
$exe = (Resolve-Path -LiteralPath '.\LockPeek.exe').Path
$runner = (Resolve-Path -LiteralPath '.\LockPeekTests.exe').Path
& $runner --resource-soak "$exe" 2>&1 | Tee-Object -FilePath '.\resource-soak.txt'
if ($LASTEXITCODE -ne 0) { throw "Resource soak failed: $LASTEXITCODE" }
```

The optional test owns a temporary held file and launches the real application, verifies the fixture PID before and after the measurement phase, performs ten warmups and at least 100 explicit rechecks over at least 30 minutes, with a two-second interval between rechecks. It logs monotonic duration, token, completed counts, handle/GDI/USER/thread counts, private bytes, working set and cumulative CPU ticks. Samples are taken after completion, every ten scans or five minutes, and after ten seconds of final idle. Direct child-entry snapshots are conservative observations keyed to the retained GUI process identity; wait up to ten seconds for no matching parent-PID entries and check again after GUI exit. Snapshot evidence cannot prove absence of transient or detached descendants. The proposed resource limits above and a strictly increasing last-five-private-bytes screen fail closed; a short smoke may lack five samples and must not be interpreted as sustained acceptance. No test forcibly operates on a foreign application or file. Abnormal test cleanup is confined to the retained handle of the application launched by the fixture.

The native runner also records supported kernel object-type counts using Windows Process Snapshotting on the retained handle of its own GUI process. It does not collect object names, log handle values, read memory contents, or modify target handles. Unsupported types are grouped as unknown; the snapshot is sequential to the resource count, not atomic with it. If the full screening fails, two additional idle samples (after 10 and a further 50 seconds) are diagnostic only: the original failure remains a failure regardless of recovery. Missing type diagnostics fail the test; no resource thresholds or duration requirements are relaxed.

On a resource-bound failure, both smoke and sustained modes retain the original failed check, stop scanning and attempt idle observations after approximately 10 and 60 seconds. The failure-only diagnostic additionally queries the documented PSS thread count on the same retained owned GUI process, without capturing thread context or logging IDs, addresses, or stack contents. Unavailable observations are reported explicitly and do not reverse FAIL. Toolhelp and PSS observations are sequential and may differ because threads exit or start between samples; equality does not prove a specific thread source or absence of leaks. The successful screening path, thresholds, warmups, intervals and minimum duration remain unchanged.

The Windows native CI executes only `--resource-soak-smoke` (at least 30 seconds and ten measured rechecks). The full mode automates the repeated-scan measurement component; explicit timer-driven waiting for 30 minutes, waiting transitions, manual GUI, OS provenance and integration acceptance still require the separate client protocol. Repeat with separately recorded ordinary/elevated tokens and preserve the reports. Do not substitute hosted Server smoke for client evidence.

### Controlled resource attribution (diagnostic only)

The owned test runner supports `--resource-attribution thread|scm|scan|scm-reused`. Four fresh hosted processes exercise 10 warmups and 320 measured operations, a two-second interval, matched aggregate PSS and handle-count sampling every ten operations, and 10/60-second idle follow-up. The thread cohort creates/joins a new C++ thread per operation without scanner or SCM work. SCM uses the same read-only service enumeration pattern and explicitly closes its own service handle; SCM-reused executes that operation on one retained worker thread. Scan exercises the actual isolated scanner with the test runner's own temporary file and requires its own PID/File ID hit. No service state is changed; no object names, handle values or process paths are logged. Self-snapshots may perturb resource observations; different processes and hosts are not perfectly matched. Results distinguish reproducible patterns but are not proof of a specific leaking allocation. A count crossing is recorded, not waived or interpreted as GUI acceptance. Operational failures fail the attribution run; the original GUI soak thresholds, minimum duration, and all prior failures remain unchanged.

Recorded controlled evidence (2026-12-03, exact source `d128cf796bf85852518f5f36bcf2c1ac95d58c4e`, run 47126123570): thread 126/126/126; SCM 131/135/133; SCM-reused 134/138/136; scan 135/139/137 (baseline/peak/idle60). SCM-containing cohorts reproduced paired Thread/Event growth without monotonic accumulation over the sampled interval; the plain thread control was flat. Retaining a worker thread was insufficient. This supports SCM-associated retention, not proof of a particular RPC allocator or leak freedom. The corresponding historical GUI sustained screening failed; those failures remain recorded. Later SCM-isolated candidate evidence is recorded below. No limits changed.

The candidate SCM isolation uses a separate exact-size LPS1 frame; tests cover identity codec and malformed input, reply bounds and exact request identity, Unicode/multiple names, control characters and malformed UTF-16, a real owned non-service PID, short/oversized/wrong-identity replies, metadata timeout and cancellation. A positive read-only live service fixture compares a stable service's display name, with an explicit skip if no verified accessible fixture is available; a skip is not positive metadata acceptance. The scan-only attribution cohort requires both the owned PID/File ID hit and available SCM metadata, ensuring a flat resource profile cannot be obtained by silently skipping enrichment. SCM control cohorts still call SCM directly and retain their original semantics. For remediation branches named `fix/m5-*`, the attribution workflow additionally runs the unchanged full GUI resource soak using the same exact-head artifact and manifest verification, in a separate hosted job with sufficient time for the full 30-minute screen. Require actual full GUI PASS and positive live service metadata before any integration decision. Neither a short CI smoke nor an attribution run establishes the final client gate.

### Hosted sustained verification (not client acceptance)

The separate `M5 sustained hosted resource soak` workflow executes the full native repeated-scan mode on a disposable GitHub Windows Server runner without rebuilding or publishing. For PR changes to that workflow, it selects a successful exact-base main-push Windows native CI run; for manual dispatch specify a successful main-push run ID and its exact source SHA. It verifies repository/workflow/event/branch/commit provenance, main ancestry, artifact availability, stable compiler metadata, matching QA manifests and both extracted executable SHA-256 values before execution. The download step receives a read-only Actions credential; the execution step does not receive that credential. API archive digests are provenance metadata, not independently rehashed archive bytes.

Historical failures remain failures. The isolated SCM candidate at `093aecfed885feb8b7524c3368796e1b73f3dff4` passed the unchanged full GUI screen (run 47282304828, job 144870586271; 813 scans / 1810172 ms; 184 baseline to 183 final kernel handles; zero resource-soak failures) and positive live-service tests in both required builds. The scan cohort was flat at 130/130/130; direct SCM controls still exhibited retention. The restacked exact candidate `ca8f46514f352c047aa5afdd1eb9d96fedcc79ec` passed both required builds (Windows 47290191441 and stable 47290191616), including positive live-service results, and reproduced all four control counts. Its full GUI screen (47290191480 / job 144896460864) passed 813 scans / 1810719 ms, 185→184 handles, zero failures. #45 is integrated at signed main `a7361c992e3aa726e793d23f638463d8714a305e` with identical tree; independent exact-main binary screening is still required. The separate main-push workflow is retained to qualify the integrated exact binaries independently and for future explicit repeat runs.

A hosted sustained PASS covers only the exact tested binaries and observed host/token. It does not establish explicit timer-driven waiting coverage, absence of transient or detached descendants, clean Windows 10/11 compatibility, ordinary-token client acceptance or release authorization. No automatic full soak is added to ordinary Windows CI.

### Independent published asset verification

The read-only release re-download workflow pins the published v0.3.1 tag commit and three previously recorded asset SHA-256 values. It downloads the public HTTPS assets without credentials, hashes the downloaded bytes, compares the checksum manifest to the pinned values and checks the ZIP contains the identical executable and its README. It does not execute the binary, modify the release, publish assets, or qualify a newer M5 build. Record the workflow run result in #31; a digest reported by the API alone is not independent byte verification. A future release requires its own pinned evidence and authorization.

### Permanent release process

The release controller is intended for an ordinary numeric release after an authorized version change and version-specific notes enter protected main, or a manual dispatch from current main. It resolves the version from `src/version.h`, verifies the signed exact main commit, its merged PR and matching tree, exact PR-head Windows/stable qualification and successful exact-main Windows native CI. It uses only that CI artifact, independently hashes the extracted EXE against both manifests, requires stable MSVC 14.52+ C++23 x64, packages exactly the EXE, ZIP and checksum manifest, and isolates publication permission to a separate job. Existing releases/tags are never overwritten. The release tag must identify the qualified source commit; all three public assets are re-downloaded and compared byte-for-byte. The canonical release is not a pre-release. Release publication is independent of final M5 acceptance; notes must disclose known open gates. Never change repository-wide token permissions or branch rules for publication.

## Remaining manual QA and future release gates

- For future releases, retain the confirmed stable MSVC 14.52+ `/std:c++23` qualification, exact-head required checks, protected squash merge, source-tree and artifact verification. A 14.51 preview-language build is not release-qualified.
- Boot clean **Windows 10 x64** and **Windows 11 x64** systems without VC++ Redistributable or .NET installations; verify standalone startup and that only system DLLs are needed.
- Exercise GUI selection, Explorer drag/drop, keyboard access, copy-to-clipboard, recheck, scaling at 100%/150%/200%, Russian/English UI, Unicode and extended paths, and user-canceled UAC.
- Exercise waiting with an exclusive file holder, explicit cancellation, holder exit, and path replacement between scans; confirm messages never promise deletion is safe.
- Check actual memory/CPU at idle and during a scan, and failure behavior against inaccessible processes and a deliberately slow filter/network path.
- Keep outstanding clean-machine evidence explicitly open. Do not mark manual QA passed based solely on hosted CI or the existence of a release. Publication requires authorization and successful automated release gates.


### M4-B (0.3.1 published; client acceptance pending)

Hosted tests exercise LDP1 wire magic, size, status/error combinations and exact identity on success, refusal of identity on failure, independent current-token probes against deterministic non-sharing and delete-sharing disposable holders, wrong identity and actual replacement, missing path, ADS/directory rejection, reparse fixture where authorized, private ACL denial, pre-cancellation and active cancellation, hung test-only worker timeout, oversized reply, unchanged contents/attributes/write time, owner/group/DACL on ACL-capable fixtures (not SACL), immediate closure, RU/EN diagnostic uncertainty, five-button geometry, stale-generation/identity rejection and a real disposable-file GUI probe (default disabled, wait disabled, explicit success and rescan clearing it). Client matrix still required: actual Windows RU/EN result/report and clipboard, explicit-only action, waiting/scan disabled state, selecting another file while probing, denied/error paths, reparse targets, timeout and no file mutation. Do not equate hosted build or a successful DELETE-access open with deletion success.
