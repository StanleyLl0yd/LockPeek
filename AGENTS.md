# LockPeek development instructions

## Strategy and scope

Follow **Product-First, Practical Lock-Resolution, Safety-Driven, Minimalist, Release-Oriented Development**.

- Deliver a small, fast, portable native Windows utility for understanding and resolving file locks. Prioritize a complete user workflow over research depth, speculative architecture, competitor feature count or engineering activity without product value.
- Preserve C++23, native Win32, Russian/English localization, visual identity, the existing x64 support, system-only dependencies and low resource use. No new framework, driver, service, telemetry or network client. ARM64 is a later separately qualified product target.
- Use [ROADMAP.md](ROADMAP.md), [known limitations](docs/LIMITATIONS.md), [architecture](docs/ARCHITECTURE.md), [test plan](docs/TESTING.md) and live GitHub state. Resume the active milestone and existing work. #2 tracks client acceptance, #22/#32 action scope, #31 audit/runtime assurance. Reconcile stale records with current owner decisions and exact release/CI evidence; never erase historical failures.

## Execution

- Prioritize verified blocker resolution, active release completion, practical diagnostics and usability. Complete coherent batches through implementation, relevant tests, remediation, protected PR integration, post-merge verification and authorized ordinary GitHub Releases. Do not stop at routine intermediate steps.
- Reuse evidence for unchanged content and binaries where applicable. Start with the narrow relevant checks, expand when needed. Avoid redundant CI cycles, repeated polling, micro-PRs, excessive documentation and speculative refactors. Keep necessary code comments minimal and in English.
- Use the actual available GitHub tools and Actions; do not assume a local checkout, native Windows runtime or browser/terminal access. If blocked, continue independent useful work. Report unverified or unavailable evidence honestly.
- Keep the persistent checkpoint current, including exact commit/PR, checks, release and next task. Generate a compact context handoff only before essential context is at risk of loss. Stop expanding scope after the intended product is mature; transition to maintenance.

## Non-negotiable safety and assurance

- Preserve all repository rules, security boundaries, current owner-approved action scope, mandatory audit requirements and release gates. An explicitly requested full audit, security audit, review or refactor covers the entire repository unless explicitly scoped otherwise; track complete coverage and verify the final tree. No shortcut through a diff-only review.
- Keep diagnostic scanning, wait and DELETE-access observations non-destructive; open handles, missing observations and successful DELETE access do not guarantee lock release. Report partial, stale, unavailable and heuristic evidence accurately.
- D3 is optional, default-off, explicitly confirmed for one eligible ordinary same-user/session target only, with normal closure first, informed warnings, default No, fresh process/file/holder/rights checks, fail-closed role/protection exclusions, observed outcome and same-file rescan. No new privileges, automatic elevation, security-control bypass, system/security/service targets, bulk or unattended destructive actions. User consent does not override technical exclusions. Exercise destructive test scenarios only on disposable owned fixtures.
- D4 is a separately qualified optional expert mode under the [2026-12-09 owner decision](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7551032644) and [2026-12-11 production authorization](https://github.com/StanleyLl0yd/LockPeek/issues/32#issuecomment-7628632612). Production implementation and ordinary release are authorized after technical qualification; no separate owner GO or zero-race proof is required. The non-atomic remote-slot reuse risk is explicitly accepted, not a promise of zero risk or proof of completed qualification. Preserve default-off separate session opt-in, ordinary eligible single target, all technical exclusions, explicit single-use confirmation including wrong-object risk, fresh identity checks, no automatic/bulk/CLI actions or new privilege, truthful uncertain outcome and rescan. Do not ship if required technical safeguards or actual owned-fixture qualification fail. No special independent-review or encrypted-delivery process.
- Keep normal protected squash-merge checks and release provenance/byte verification. Stable MSVC C++23 is mandatory for qualified release builds; do not silently downgrade. Publish ordinary numbered EXE/ZIP releases with checksums when authorized and qualified, not encrypted packages or artificial release formats. Preserve actual Windows client and final M5 acceptance as distinct evidence; do not mislabel hosted tests as client results.
- Respect the latest explicit owner decisions on review and release process. No additional routine owner approvals or independent review cycles beyond applicable mandatory requirements. Do not authorize paid services, signing keys, licensing changes or unsafe scope expansion on the owner's behalf.

## Success criteria

Working functionality, clear UX, correctly reported limitations, reliable operation and qualified usable releases. Measure product improvements with appropriate reproducible tests, not speculative scores or activity counts.
