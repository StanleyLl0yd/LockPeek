# M4-C implementation preparation — C0/C1 review evidence

Status: 2026-12-04. Owner authorized staged implementation in #32. Production D3 and D4 remain separately NO-GO. This change is a test-only executable-specification prototype, not completion of C0, C1, or C2. No production action, privilege change, Settings switch, IPC extension, or approved profile is introduced. Existing M5 qualification is independent.

## Documented API boundaries

| Evidence | Documented result | Remaining limitation |
| --- | --- | --- |
| Retained process object identity | [CompareObjectHandles](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles) compares underlying kernel objects; documented for Windows 10 and Server 2016 onward. | Requires valid references; failure or mismatch refuses. A match does not establish role, user, liveness or file ownership. |
| Critical status | [IsProcessCritical](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-isprocesscritical) reports critical status separately from query success. | A failed query is unknown, not noncritical. No evidence that this status remains immutable. |
| Protected status | [GetProcessInformation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessinformation) documents ProcessProtectionLevelInfo with the corresponding structure. | Verify actual supported client behavior; unknown or unsupported protection state refuses. |
| Remote handle lifetime | [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle) documents that source-close semantics may affect the source despite a reported error. | No documented atomic compare-and-close contract is established. An object reference retained locally does not freeze a remote handle slot. No generic foreign-handle backend is approved. |

The current LPK7 scan record carries PID, creation time, match kind and selected target identity, not a retained process reference, independently reviewed runtime provenance or a stable remote-handle lifetime. LPS1 is optional read-only service metadata. Neither record grants authority for an action. A missing service match cannot establish non-service status. No positive profile is currently established. Complete scan evidence is a proposed prerequisite, not a sufficient authorization.

## Test-only refusal specification

The separate tests/m4c_policy_model.cpp translation unit is compiled only in LockPeekTests. It models independent opt-ins, 18 common abstract evidence gates and two additional handle-operation gates. Every gate starts unknown. Explicit unknown, rejected and invalid enum values refuse. Even an entirely synthetic satisfied evidence vector returns ReviewOnly, never execution permission. The abstract model has no native action, callback, executor, target identifiers or real evidence collector. The separate read-only fixture below uses only the test process and owned local event objects. It cannot authorize a production action. Compile-time tests cover the full single-gate invalidation matrix for both proposed actions, malformed action values and independent opt-ins. ReviewOnly means only that the synthetic input passed this abstract refusal model.

Gate labels intentionally collapse some platform-specific prerequisites: principal, logon/session and token provenance, process and file identity, non-service/critical/protection status, supported target, fresh complete holder observation, explicit current local selection and confirmation, cancellation and single-use semantics. A future real preflight must derive facts from independently verified retained objects; it must not accept caller-asserted booleans or scanner IPC as proof. A synthetic dialog model separately checks default denial, generation changes, a 30-second monotonic-clock expiry, clock reversal, cancellation, busy/disabled state, duplicate confirmation, replay and single completion. Its output means only completed review of synthetic inputs, not an authorization or executable ticket. Actual UI and real API fault injection are not implemented here.

## Owned read-only Windows fixture

The test executable queries only its own process and primary token, and creates two unnamed local events for object comparison. The documented CompareObjectHandles export is resolved from Kernelbase.dll using a System32-restricted LoadLibraryExW call and GetProcAddress, with the module retained for the calls. The documented import library is unavailable in the hosted SDK (LNK1104 after initial LNK2019); absence of the module/export fails the fixture, with no alternative comparison or skipped PASS. It checks comparison of identical and distinct live references, critical and protection-level query results, token elevation shape, primary-token statistics and agreement of the process/token session IDs. It never acquires action rights or inspects unrelated processes; no token identifiers or paths are logged. A query failure fails the fixture, not merely a negative comparison. Successful self-query evidence is not proof of target provenance, non-service status, ordinary-user support, remote handle lifetime, or action eligibility. Hosted elevated success must not be used as ordinary-client acceptance.

## Review checklist before C2

- Independent reviewer must ratify C0 policy and D3/D4 scope, including the empty positive profile set.
- C1 needs actual read-only Windows evidence for object comparisons, token/session/protection queries, unsupported cases, fresh file identity and holder evidence. API documentation alone does not establish compatibility or reliable runtime provenance.
- Establish a defensible positive profile boundary before allowing real targets. No generic arbitrary process action, automatic escalation, or security/service target.
- D4 needs a separate acceptable lifetime/race boundary; do not treat successful stress tests or an error return as proof of absence of side effects.
- C2 requires a non-mutating preflight implementation, fresh identity and confirmation lifecycle, refusal matrix and fault injection with no destructive calls. Keep all subsequent stages independently gated.

The initial prototype can be reviewed and compile-qualified while independent review remains outstanding. Do not mark C0/C1/C2 complete from this document or merge it as production authorization.
