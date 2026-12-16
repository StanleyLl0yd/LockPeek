# LockPeek development instructions

## Strategy and scope

Follow **Product-First, Comprehensive Lock Detection, Fault-Tolerant Diagnostics, Safety-Driven, Minimalist, Release-Oriented Development**.

- Deliver a small, fast, portable native Windows utility for understanding and resolving file locks. Prioritize a complete user workflow over research depth, speculative architecture, competitor feature count or engineering activity without product value.
- Preserve C++23, native Win32, Russian/English localization, visual identity, the existing x64 support, system-only dependencies and low resource use. No new framework, driver, service, telemetry or network client. ARM64 is a later separately qualified product target.
- Use [ROADMAP.md](ROADMAP.md), [known limitations](docs/LIMITATIONS.md), [architecture](docs/ARCHITECTURE.md), [test plan](docs/TESTING.md) and live GitHub state. Resume the active milestone and existing work. #2 tracks client acceptance, #22/#32 action scope, #31 audit/runtime assurance. Reconcile stale records with current owner decisions and exact release/CI evidence; never erase historical failures.

## Execution

- Finish verified blocker remediation and the active qualified release first. Follow the [2026-12-14 final-product direction](https://github.com/StanleyLl0yd/LockPeek/issues/31#issuecomment-7697627264): after v0.5.14, bundle remaining practical diagnostics (grouped interrupted historical evidence, truthful mapped-path coverage/UX and demonstrated correctness defects) into as few coherent releases as practical, then qualify the authorized D4 Expert Mode, complete the full repository-wide final audit/remediation, real client acceptance and 1.0.0. No new engineering or feature milestones beyond the approved product scope. Maintain static analysis, sanitizer and parser robustness checks; extract code only as required by correctness, maintainability of changed areas or audit findings. Keep release binaries native, lightweight and free of instrumentation. Complete coherent batches through implementation, relevant tests, remediation, protected PR integration, post-merge verification and authorized ordinary GitHub Releases. If D4 safeguards fail, preserve the block and continue independent final audit/remediation.
- Reuse evidence for unchanged content and binaries where applicable. Start with the narrow relevant checks, expand when needed. Avoid redundant CI cycles, repeated polling, micro-PRs, excessive documentation and speculative refactors. Keep necessary code comments minimal and in English.
- Use the actual available GitHub tools and Actions; do not assume a local checkout, native Windows runtime or browser/terminal access. If blocked, continue independent useful work. Report unverified or unavailable evidence honestly.
- Keep the persistent checkpoint current, including exact commit/PR, checks, release and next task. Generate a compact context handoff only before essential context is at risk of loss. Stop expanding scope after the intended product is mature; transition to maintenance.

## Non-negotiable safety and assurance

- Preserve all repository rules, security boundaries, current owner-approved action scope, mandatory audit requirements and release gates. An explicitly requested full audit, security audit, review or refactor covers the entire repository unless explicitly scoped otherwise; track complete coverage and verify the final tree. No shortcut through a diff-only review.
- Keep diagnostic scanning, wait and DELETE-access observations non-destructive; open handles, missing observations and successful DELETE access do not guarantee lock release. Report partial, stale, unavailable and heuristic evidence accurately.
- D3 is optional, default-off, explicitly confirmed for one eligible ordinary same-user/session target only, with normal closure first, informed warnings, default No, fresh process/file/holder/rights checks, fail-closed role/protection exclusions, observed outcome and same-file rescan. No new privileges, automatic elevation, security-control bypass, system/security/service targets, bulk or unattended destructive actions. User consent does not override technical exclusions. Exercise destructive test scenarios only on disposable owned fixtures.
- D4 is a separately qualified optional expert mode under the [2026-12-09 owner decision](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7551032644) and [2026-12-11 production authorization](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7628632612). Production implementation and ordinary release are authorized after technical qualification; no separate owner GO or zero-race proof is required. The non-atomic remote-slot reuse risk is explicitly accepted, not a promise of zero risk or proof of completed qualification. Preserve default-off separate session opt-in, ordinary eligible single target, all technical exclusions, explicit single-use confirmation including wrong-object risk, fresh identity checks, no automatic/bulk/CLI actions or new privilege, truthful uncertain outcome and rescan. Do not ship if required technical safeguards or actual owned-fixture qualification fail. No special independent-review or encrypted-delivery process.
- D4 selected-object scope clarification (2026-12-16): global incompleteness alone must not deny fresh read-only review of a verified row; positively established unrelated-process gaps are not an independent D4 action-review veto. Preserve uncertainty and refuse failed/interrupted/truncated/provisional or ambiguous selection evidence. Do not infer that unattributed gaps are unrelated. Independent current selected-object checks and all other D4 safeguards and qualification remain mandatory.
- Keep normal protected squash-merge checks and release provenance/byte verification. Stable MSVC C++23 is mandatory for qualified release builds; do not silently downgrade. Publish ordinary numbered EXE/ZIP releases with checksums when authorized and qualified, not encrypted packages or artificial release formats. Preserve actual Windows client and final M5 acceptance as distinct evidence; do not mislabel hosted tests as client results.
- License project-owned work under GPL-3.0-or-later; preserve third-party notices and verify redistribution rights, including assets and runtime components. Publish full corresponding source and license notices alongside every newly licensed binary, tied to the exact qualified source. Do not silently relicense third-party work or mutate historical release assets. Authenticode is deferred by the owner; unsigned status remains explicit and is not a 1.0 blocker.
- Respect the latest explicit owner decisions on review and release process. No additional routine owner approvals or independent review cycles beyond applicable mandatory requirements. Do not authorize paid services, signing keys, licensing changes or unsafe scope expansion on the owner's behalf.

## Success criteria

Working functionality, clear UX, correctly reported limitations, reliable operation and qualified usable releases. Measure product improvements with appropriate reproducible tests, not speculative scores or activity counts.

### CI/CD Continuity Policy

- Pending, queued, or running GitHub Actions workflows are temporary execution states, not terminal development blockers.
- Never terminate an otherwise productive development session solely because CI is running.
- Continue independent high-value implementation, testing, review, or remediation while awaiting CI results.
- Enable protected auto-merge for eligible, reviewed, and authorized pull requests.
- Use event-driven workflows for deterministic downstream integration and release steps where appropriate.
- When no independent work remains, use bounded, resource-efficient waiting where supported by the execution environment.
- Resume from existing workflow results without restarting completed work.
- Do not repeatedly poll unchanged workflow states or unnecessarily restart workflows.
- Preserve all required checks, independent approvals, repository protections, security boundaries, full repository-wide audits, and release acceptance criteria.
- If execution limits prevent further waiting, persist exact workflow IDs, commit SHAs, PR numbers, pending checks, and the next executable action in the canonical checkpoint.
- Distinguish temporary CI dependencies from genuine external blockers requiring owner intervention.
