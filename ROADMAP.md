# LockPeek roadmap

Status: 2026-12-08. Scope: a lightweight, portable native Windows diagnostic utility, without additional libraries/frameworks, drivers, services or telemetry. No forced termination/handle closure in existing releases; M4-C is the explicitly authorized, opt-in research and staged implementation exception subject to separate production safety gates. File ownership evidence is not proof of a deletion lock.

| Milestone | Target | Status |
| --- | --- | --- |
| M1 | 0.1.0–0.1.7 | Core scanner, privilege handling and performance: accepted on owner workload |
| M2 | 0.1.8–0.1.11 | Native UI, tray, Explorer integration: core client acceptance passed; remaining client matrix in #2 |
| M3 | 0.2.x | Development published through 0.2.3; client acceptance pending in #2 |
| M4 | 0.3.x | A/B published through 0.3.1; 0.3.3 integrates M5 remediation and client UI/report fixes; v0.3.3 ordinary release published and publicly byte-verified; v0.3.4 published with SCM isolation; v0.3.5 candidate adds manual-close guidance (#51); client acceptance pending; M4-C staged implementation authorized, test-only C0/C1 research in draft #46, production NO-GO (#22, #28, #32) |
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
- [ ] M4-C (#32): evaluate optional manual process termination and individual file-handle closure. Owner authorized staged implementation on 2026-12-04; C0/C1 remain open after separate-session technical reviews. D3 process termination and D4 handle closure are separately NO-GO for production until their applicable review, target-class, implementation and release gates pass. Mandatory safety requirements:
  - Off by default; separate explicit opt-in in Settings and confirmation for every action with data-loss and instability warnings.
  - Revalidate process and selected file/handle identity immediately before acting; refuse stale or ambiguous targets. Document residual races; do not ship handle closure if the safety gate cannot be met.
  - Refuse critical, protected, system and security-service targets. Respect Windows access restrictions; no bypass of protection or privilege boundaries.
  - No automatic destructive actions or bulk closure/termination. Re-scan and report actual outcome, retaining uncertainty.
  - Dedicated negative tests, isolated disposable-process tests, security review and explicit client acceptance before publication.

M4-C is not an implemented production feature. [Owner-ratified D3 policy](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7482041338) supports eligible same-user/session applications without name/version allowlists, with explicit exclusions, no new privileges, normal close first and separate global/selected-target evidence. Draft #46 integrates the test specification and owned read-only fixtures with a real read-only selected-target identity and holder review; no action authority. Separate-session technical reviews found synthetic E05 fidelity PASS but real E05 OPEN. Historical exact runner at `1047cacc5b7b717cacfaa93f587e92fd2588bc0f`: Windows 11 ordinary-context owner-supplied 32/32 PASS with matching manifest/runner hash; Windows 10 owner-reported PASS without documentary verification. C0/C1 technical acceptance OPEN; C2 gated operational executor and owner-approved human-assisted role policy implemented in draft. Independent review 6255590307 on a58a918 found missing final pathname-to-File-ID validation and missing actual ordinary-client qualification. Final attribute-only revalidation and deterministic owned replacement refusal test added; focused verification and one consolidated Windows 10/11 backend/UI acceptance remain required before D3 activation/publication. D4 requires a distinct lifetime/risk decision. Target one coherent D3 product release; consolidate manual client checks at release-candidate acceptance. Continue safe implementation independently of final authorization. Current exact HEAD/checks are tracked in #46 and the #32 checkpoint.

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
