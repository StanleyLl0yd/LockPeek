# LockPeek roadmap

Status: 2026-12-09. Scope: a lightweight, portable native Windows diagnostic utility, without additional libraries/frameworks, drivers, services or telemetry. v0.3.5 remains the published baseline; v0.4.0 is the candidate for default-off confirmed D3. D4 foreign-handle closure remains NO-GO. File ownership evidence is not proof of a deletion lock.

| Milestone | Target | Status |
| --- | --- | --- |
| M1 | 0.1.0–0.1.7 | Core scanner, privilege handling and performance: accepted on owner workload |
| M2 | 0.1.8–0.1.11 | Native UI, tray, Explorer integration: core client acceptance passed; remaining client matrix in #2 |
| M3 | 0.2.x | Development published through 0.2.3; client acceptance pending in #2 |
| M4 | 0.3.x | A/B published through 0.3.1; 0.3.3 integrates M5 remediation and client UI/report fixes; v0.3.3 ordinary release published and publicly byte-verified; v0.3.4 published with SCM isolation; v0.3.5 published with manual-close guidance (#51); v0.4.0 confirmed D3 candidate in #46 with actual ordinary-account tests; D4 remains NO-GO (#22, #28, #32) |
| M5 | 0.9.x | Static code/security passes and initial remediation integrated; SCM isolation integrated after two successful hosted sustained screens; exact predecessor binaries passed hosted sustained qualification; v0.3.4 exact published binary sustained hosted qualification PASS; historical thread-screen FAIL, client qualification and final acceptance remain open (#31) |
| M6 | 1.0.0 | Blocked on mandatory M4/M5 disposition and acceptance; license and signing decision pending |

## M3 — Everyday usability

- [x] M3-A (0.2.0, published; client acceptance pending in #2): native settings dialog; language Auto/RU/EN; theme Auto/Light/Dark; optional current-user startup; Explorer integration controls. Preferences stored in a versioned per-user registry value, no elevated writes. Since 0.3.3, language and theme preview immediately; Save persists and Cancel restores committed settings. No implicit startup registration.
- [x] M3-B (0.2.1, published; client acceptance pending in #2, #19): persist normal window size and placement using DPI-aware bounds, recover safely if display configuration changes; no persistent selected-file history.
- [x] M3-C (0.2.2, published; client acceptance pending in #2, #20): optional notification when explicitly requested waiting observes previous matching handles disappear. Preserve uncertainty and target identity; no notification suggesting guaranteed deletion safety; no implicit background monitoring.
- [x] M3-D (0.2.3 published; client acceptance pending in #2, #21): concise About/help, integration and startup removal guidance, final client acceptance for M3. Keep the existing portable EXE and system-only dependencies.

## M4 — Extended diagnostics and explicit lock management (0.3.x)

- [x] Read-only manual-close guidance (#51, integrated; v0.3.5 candidate): suggest saving work and normal closure of a recognized ordinary application before rescanning; warn against stopping services or system/security processes. This is diagnostic assistance only and independent of the gated D3/D4 implementation. It does not classify an application as eligible or send any process action.

Tracked in [#22](https://github.com/StanleyLl0yd/LockPeek/issues/22).

- [x] M4-A (0.3.0 published; client acceptance pending in #2): diagnostic reason reporting, process details, copy path, ordinary-user Explorer location selection and report usability.
- [ ] M4-B (0.3.1 published, #28): separate explicit non-mutating DELETE-access diagnostic; isolated worker, pinned identity and separate path-level failure observations. Engineering qualification and publication complete; actual client acceptance remains pending.
- [ ] M4-C (#32): implement and qualify optional confirmed process termination (D3) for the next ordinary release; D4 foreign-handle closure remains a distinct unresolved safety gate. Mandatory safety requirements:
  - Off by default; separate explicit opt-in in Settings and confirmation for every action with data-loss and instability warnings.
  - Revalidate process and selected file/handle identity immediately before acting; refuse stale or ambiguous targets. Document residual races; do not ship handle closure if the safety gate cannot be met.
  - Refuse critical, protected, system and security-service targets. Respect Windows access restrictions; no bypass of protection or privilege boundaries.
  - No automatic destructive actions or bulk closure/termination. Re-scan and report actual outcome, retaining uncertainty.
  - Dedicated negative tests, real isolated disposable-process tests in ordinary context, actual native confirmation-to-rescan regression and protected release qualification. Keep client-platform evidence distinct; do not claim clean client acceptance from hosted runs.

The [owner-ratified D3 policy](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7541999302) admits eligible ordinary same-user/session applications without a name/version allowlist. It requires informed human role recognition plus machine exclusions and fail-closed technical checks, never user consent alone. #46 implements real selected-holder review, final-file revalidation, explicit default-off single-target operation, outcome and rescan. The [simplified release direction](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7545968149) replaces separate reviewer rounds and special encrypted delivery with normal implementation, testing and numbered releases. Actual ordinary backend and native UI tests are required in normal CI. Clean Windows 10/11 client results and final M5 acceptance remain separate; D4 is not included. Historical reviews and evidence remain in #32/#46 and M4C_IMPLEMENTATION.md.

## M5 — Repository assurance and runtime verification (0.9.x)

Tracked in [#31](https://github.com/StanleyLl0yd/LockPeek/issues/31). Separate static code/quality and security passes covered all 32 baseline paths. All 21 remediation candidates or documented dispositions are integrated through #33/#34; #35 adds bounded GUI resource regression. The integrated #35 tree was statically checked across all 39 tracked paths and passed exact-head/exact-main CI. Subsequent changes require identity-based final-tree re-verification of every tracked path, with review of all changed/new content.

- [x] Full static passes, findings ledger and protected remediation integration.
- [x] Short hosted native/GUI regression, including measured kernel/GDI/USER counts.
- [x] Independent published-asset byte re-download and verification for v0.3.1 (#36, run 47069057241) and ordinary Latest v0.3.3 (run 47132496975); distinct from later SCM-isolation candidate binaries.
- [x] Controlled attribution and SCM isolation integrated (#43/#45). Both original and restacked candidate full hosted screens passed (47282304828 and 47290191480; 813 scans each, 184→183 and 185→184 handles; zero failures; positive live-service tests in both required builds). Historical failures remain FAIL; no thresholds relaxed.
- [x] Independent sustained hosted screening of integrated remediation source `a7361c992e3aa726e793d23f638463d8714a305e` (source CI 47297361268, sustained run 47297449404): 813 scans, 185→184 handles, 4→1 threads, zero failures. This is the third successful sustained screen, not a result for a different executable hash.
- [x] Final static content verification of all 44 paths at `d063182b5c25f8db4624d6ceae026162d71dd4ba`; exact-main Windows native CI 47302888098 passed. Independent acceptance remains 0/2.
- [x] Exact predecessor binary hosted qualification: protected main `a3d6ba577dad203bb50411ce0d369028cbc4dee4`, source CI 47338754529, automatic sustained run 47339506526: 814 scans / 1810282 ms, handles 184→183, threads 4→1, zero failures. Both executable hashes independently verified. Final static identity reconciliation 44/44 at this predecessor. See #31 for hashes and evidence.
- [x] v0.3.4 exact published binary sustained qualification: [47352314570](https://github.com/StanleyLl0yd/LockPeek/actions/runs/47352314570) PASS, 814 scans / 1811734 ms, handles 184→183, threads 4→1, zero failures; publisher/public byte verification [47349910489](https://github.com/StanleyLl0yd/LockPeek/actions/runs/47349910489) PASS. See #31 for hashes. Do not repeat this unchanged qualification.
- [ ] v0.3.5 candidate exact-binary sustained qualification: use `[m5-soak] ` on the protected squash subject and qualify its actual CI artifacts separately. Ordinary release publication remains independent of final M5 acceptance under the established release process. Do not transfer a prior sustained PASS to different bytes.
- [ ] Investigate historical thread-screen FAIL 47299914128 (4→7, limit 6; handles flat 184). Later #46/#47 smoke passed, 4→4→2 threads, but cause is unresolved. Integrated #47 adds failure-preserving idle measurements and optional PSS thread counts; the separate injected expected-failure fixture verified the diagnostic branch, but did not reproduce or explain the original failure. Exact-main #51 smoke 48035925331 PASS (4→4→1 threads, handles 184 throughout); its synthetic failure-only control also passed, with actual Toolhelp/PSS counts 4/4→2/2→1/1. Original log has no per-thread attribution or idle follow-up, so retrospective cause cannot be established. Keep thresholds and all historical failures; on a new natural failure collect thread lifecycle/attribution evidence on the owned fixture, without equating a synthetic failure with recurrence.
- [ ] Sustained resource, worker lifecycle and ordinary-token clean Windows 10/11 compatibility evidence on the qualified final candidate; see [test plan](docs/TESTING.md).
- [ ] Final code and security acceptance (0/2 at this checkpoint), actual client QA and final milestone disposition. Owner authorized ordinary numeric releases for iterative client testing despite prior hosted sustained resource screening failures; publication does not close acceptance gates. Static coverage and hosted Windows Server results do not establish client compatibility or long-duration leak freedom. No external certification implied.

## Gates

Protected squash merge only after exact-head Windows and stable MSVC C++23 checks. Qualify release artifacts and source tree before publishing a full numeric release. Record actual client evidence in #2; never infer PASS from a hosted runner or release alone. Preserve scanner/IPC behavior unless a separately scoped diagnostic change requires it.


### v0.4.0 release qualification update

The owner superseded separate independent-review rounds, encrypted packages and repeated routine approvals (#32 comment 7545968149). Normal protected CI and numbered GitHub Releases apply. The actual ordinary-context D3 backend on 3b6f087 (Windows native 48268298800/job 148179254028) demonstrated owned exit, final-boundary file replacement refusal, canceled/expired/stale/no-holder refusals and exact-file rescan. The overall run failed three retired PSS experimental discovery checks (ERROR_ACCESS_DENIED); PSS is not used by D3. Replace those assertions with the actual production selected-holder observation and retain the independent known-slot and denied-right checks. The current candidate enables D3 only for a normal release that passes actual ordinary-account C1/backend and native confirmation-to-rescan regression, plus existing protected CI and publisher gates. The automated test drives only the same-thread native dialogs for a disposable retained owned child; no product bypass or fake scan/action. A clean Windows 10/11 physical client matrix remains distinct and must not be reported as passed by hosted Windows Server. D4 and unsupported/elevated/ambiguous targets remain excluded. No new classifier research or special delivery.
