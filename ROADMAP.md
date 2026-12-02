# LockPeek roadmap

Status: 2026-12-02. Scope: a lightweight, portable native Windows diagnostic utility, without additional libraries/frameworks, drivers, services or telemetry. No forced termination/handle closure in existing releases; M4-C is the explicitly authorized, opt-in design exception subject to safety gates. File ownership evidence is not proof of a deletion lock.

| Milestone | Target | Status |
| --- | --- | --- |
| M1 | 0.1.0–0.1.7 | Core scanner, privilege handling and performance: accepted on owner workload |
| M2 | 0.1.8–0.1.11 | Native UI, tray, Explorer integration: core client acceptance passed; remaining client matrix in #2 |
| M3 | 0.2.x | Development published through 0.2.3; client acceptance pending in #2 |
| M4 | 0.3.x | In progress: extended diagnostics, process information, report usability and explicit lock management (#22) |
| M5 | 0.9.x | Planned: full repository audit, security audit, leak/compatibility checks, final optimization |
| M6 | 1.0.0 | Planned: final acceptance, documentation, license and signing decision |

## M3 — Everyday usability

- [x] M3-A (0.2.0, published; client acceptance pending in #2): native settings dialog; language Auto/RU/EN; theme Auto/Light/Dark; optional current-user startup; Explorer integration controls. Preferences stored in a versioned per-user registry value, no elevated writes. Language takes effect on new processes; theme on the current window after saving. No implicit startup registration.
- [x] M3-B (0.2.1, published; client acceptance pending in #2, #19): persist normal window size and placement using DPI-aware bounds, recover safely if display configuration changes; no persistent selected-file history.
- [x] M3-C (0.2.2, published; client acceptance pending in #2, #20): optional notification when explicitly requested waiting observes previous matching handles disappear. Preserve uncertainty and target identity; no notification suggesting guaranteed deletion safety; no implicit background monitoring.
- [x] M3-D (0.2.3 published; client acceptance pending in #2, #21): concise About/help, integration and startup removal guidance, final client acceptance for M3. Keep the existing portable EXE and system-only dependencies.

## M4 — Extended diagnostics and explicit lock management (0.3.x)

Tracked in [#22](https://github.com/StanleyLl0yd/LockPeek/issues/22).

- [x] M4-A (0.3.0 published; client acceptance pending in #2): diagnostic reason reporting, process details, copy path, ordinary-user Explorer location selection and report usability.
- [ ] M4-B (0.3.1 candidate, #28): separate explicit non-mutating DELETE-access diagnostic; isolated worker, pinned identity and separate path-level failure observations. Publication and client acceptance pending.
- [ ] M4-C: evaluate and implement optional manual process termination and individual file-handle closure, subject to the following mandatory safety gates:
  - Off by default; separate explicit opt-in in Settings and confirmation for every action with data-loss and instability warnings.
  - Revalidate process and selected file/handle identity immediately before acting; refuse stale or ambiguous targets. Document residual races; do not ship handle closure if the safety gate cannot be met.
  - Refuse critical, protected, system and security-service targets. Respect Windows access restrictions; no bypass of protection or privilege boundaries.
  - No automatic destructive actions or bulk closure/termination. Re-scan and report actual outcome, retaining uncertainty.
  - Dedicated negative tests, isolated disposable-process tests, security review and explicit client acceptance before publication.

M3 remains unchanged. M4-C is a planned capability, not an implemented feature. M5 full repository audit and security audit remain mandatory.

## Gates

Protected squash merge only after exact-head Windows and stable MSVC C++23 checks. Qualify release artifacts and source tree before publishing a full numeric release. Record actual client evidence in #2; never infer PASS from a hosted runner or release alone. Preserve scanner/IPC behavior unless a separately scoped diagnostic change requires it.
