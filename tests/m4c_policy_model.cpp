#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/scanner.h"
#include <windows.h>
#include <array>
#include <bit>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {
enum class Action : uint8_t { Process, FileHandle };
enum class Evidence : uint8_t { Unknown, Satisfied, Rejected };
// Synthetic report coverage, never derived from a wire flag alone.
// Only positively attributed unrelated gaps may coexist with D3 review.
enum class ReportCoverage : uint8_t {
    Unknown, Complete, UnrelatedGaps, UnattributedGaps,
    Failed, TimedOut, Canceled, Malformed
};
// Synthetic modes, not a list of supported production configurations.
enum class TokenMode : uint8_t { Unknown, Ordinary, ElevatedCaller, ElevatedBoth };
enum class Gate : size_t {
    VerifiedCallerToken, VerifiedTargetToken, ReviewedTokenMode,
    IndependentNonDebugContext,
    SamePrincipal, SameLogon, SameSession, KnownNonCritical, KnownUnprotected,
    KnownNonService, KnownNonSystem, KnownNonSecurity, NotOwnProcess,
    ReviewedTargetClass, CurrentClassEvidence, ReviewedActionRisk,
    RetainedProcessIdentity, FreshFileIdentity, CompleteSelectedHolderEvidence,
    SupportedTarget, LocalExplicitRequest, IdleSelection, ConfirmedCurrent,
    NoCancellation, SingleUse, Count
};
enum class Decision : uint8_t { Refused, ReviewOnly };
constexpr size_t count = static_cast<size_t>(Gate::Count);
using EvidenceSet = std::array<Evidence, count>;

struct Model {
    bool processOptIn = false;
    bool handleOptIn = false;
    TokenMode tokenMode = TokenMode::Unknown;
    EvidenceSet evidence{};
    ReportCoverage reportCoverage = ReportCoverage::Unknown;
    Evidence exactHandleIdentity = Evidence::Unknown;
    Evidence reviewedSlotRisk = Evidence::Unknown;
};

constexpr Decision Assess(Action action, const Model& model) noexcept {
    switch (model.tokenMode) {
    case TokenMode::Ordinary:
    case TokenMode::ElevatedCaller:
    case TokenMode::ElevatedBoth:
        break; // ReviewedTokenMode and token evidence are still mandatory.
    default:
        return Decision::Refused;
    }
    switch (action) {
    case Action::Process:
        if (!model.processOptIn ||
            (model.reportCoverage != ReportCoverage::Complete &&
             model.reportCoverage != ReportCoverage::UnrelatedGaps))
            return Decision::Refused;
        break;
    case Action::FileHandle:
        if (!model.handleOptIn ||
            model.reportCoverage != ReportCoverage::Complete ||
            model.exactHandleIdentity != Evidence::Satisfied ||
            model.reviewedSlotRisk != Evidence::Satisfied) return Decision::Refused;
        break;
    default:
        return Decision::Refused;
    }
    for (const auto value : model.evidence)
        if (value != Evidence::Satisfied) return Decision::Refused;
    return Decision::ReviewOnly;
}

constexpr Model SyntheticSatisfied() noexcept {
    Model model{};
    model.processOptIn = model.handleOptIn = true;
    model.tokenMode = TokenMode::Ordinary;
    model.evidence.fill(Evidence::Satisfied);
    model.reportCoverage = ReportCoverage::Complete;
    model.exactHandleIdentity = model.reviewedSlotRisk = Evidence::Satisfied;
    return model;
}

constexpr bool RefusalMatrix() noexcept {
    constexpr std::array actions{Action::Process, Action::FileHandle};
    constexpr std::array invalid{Evidence::Unknown, Evidence::Rejected, static_cast<Evidence>(255)};
    constexpr std::array modes{TokenMode::Ordinary, TokenMode::ElevatedCaller, TokenMode::ElevatedBoth};
    for (const auto action : actions) {
        if (Assess(action, {}) != Decision::Refused) return false;
        for (const auto mode : modes) {
            auto positive = SyntheticSatisfied();
            positive.tokenMode = mode;
            if (Assess(action, positive) != Decision::ReviewOnly) return false;
            for (size_t i = 0; i < count; ++i) {
                for (const auto value : invalid) {
                    auto model = positive;
                    model.evidence[i] = value;
                    if (Assess(action, model) != Decision::Refused) return false;
                }
            }
        }
        for (const auto mode : {TokenMode::Unknown, static_cast<TokenMode>(255)}) {
            auto model = SyntheticSatisfied();
            model.tokenMode = mode;
            if (Assess(action, model) != Decision::Refused) return false;
        }
    }
    for (const auto mode : modes) {
        for (const auto value : invalid) {
            auto model = SyntheticSatisfied();
            model.tokenMode = mode;
            model.exactHandleIdentity = value;
            if (Assess(Action::FileHandle, model) != Decision::Refused) return false;
            model = SyntheticSatisfied();
            model.tokenMode = mode;
            model.reviewedSlotRisk = value;
            if (Assess(Action::FileHandle, model) != Decision::Refused) return false;
        }
    }
    auto model = SyntheticSatisfied();
    model.processOptIn = false;
    if (Assess(Action::Process, model) != Decision::Refused ||
        Assess(Action::FileHandle, model) != Decision::ReviewOnly) return false;
    model = SyntheticSatisfied();
    model.handleOptIn = false;
    if (Assess(Action::FileHandle, model) != Decision::Refused ||
        Assess(Action::Process, model) != Decision::ReviewOnly) return false;
    return Assess(static_cast<Action>(255), SyntheticSatisfied()) == Decision::Refused;
}

// The report axis is independent of every target/context predicate.
// A positive synthetic review is not evidence that these predicates can be
// obtained from actual Windows APIs. D4 keeps its previous stricter boundary.
constexpr bool CoverageMatrix() noexcept {
    constexpr std::array actions{Action::Process, Action::FileHandle};
    constexpr std::array modes{TokenMode::Ordinary, TokenMode::ElevatedCaller,
                               TokenMode::ElevatedBoth};
    constexpr std::array reports{
        ReportCoverage::Unknown, ReportCoverage::Complete,
        ReportCoverage::UnrelatedGaps, ReportCoverage::UnattributedGaps,
        ReportCoverage::Failed, ReportCoverage::TimedOut,
        ReportCoverage::Canceled, ReportCoverage::Malformed,
        static_cast<ReportCoverage>(255)
    };
    constexpr std::array invalid{Evidence::Unknown, Evidence::Rejected,
                                 static_cast<Evidence>(255)};
    for (const auto action : actions) {
        for (const auto mode : modes) {
            for (const auto report : reports) {
                auto positive = SyntheticSatisfied();
                positive.tokenMode = mode;
                positive.reportCoverage = report;
                const bool admitted = report == ReportCoverage::Complete ||
                    (action == Action::Process && report == ReportCoverage::UnrelatedGaps);
                if (Assess(action, positive) !=
                    (admitted ? Decision::ReviewOnly : Decision::Refused)) return false;
                for (size_t i = 0; i < count; ++i) {
                    for (const auto value : invalid) {
                        auto model = positive;
                        model.evidence[i] = value;
                        if (Assess(action, model) != Decision::Refused) return false;
                    }
                }
            }
        }
    }
    return true;
}

// Synthetic dialog lifecycle only. No target, authorization object or executor.
enum class DialogState : uint8_t { Idle, Pending, Confirmed, Closed };
struct Dialog {
    DialogState state = DialogState::Idle;
    uint64_t generation = 0;
    uint64_t opened = 0;
    bool valid = false;
    constexpr void Open(uint64_t current, uint64_t now) noexcept {
        if (state != DialogState::Idle || current == 0) { Close(); return; }
        generation = current;
        opened = now;
        valid = true;
        state = DialogState::Pending;
    }
    constexpr void Close() noexcept { state = DialogState::Closed; valid = false; }
    constexpr void Observe(uint64_t current, uint64_t now, bool idle, bool enabled) noexcept {
        if (!valid || !idle || !enabled || current != generation ||
            now < opened || now - opened >= 30000) Close();
    }
    constexpr void Accept(uint64_t current, uint64_t now, bool idle, bool enabled) noexcept {
        Observe(current, now, idle, enabled);
        if (state != DialogState::Pending) { Close(); return; }
        state = DialogState::Confirmed;
    }
    constexpr bool CompleteReview(uint64_t current, uint64_t now, bool idle, bool enabled) noexcept {
        Observe(current, now, idle, enabled);
        const bool reviewed = state == DialogState::Confirmed;
        Close();
        return reviewed;
    }
};

constexpr bool DialogMatrix() noexcept {
    {
        Dialog d;
        d.Open(1, 100);
        d.Accept(1, 101, true, true);
        if (!d.CompleteReview(1, 102, true, true) ||
            d.CompleteReview(1, 103, true, true)) return false;
    }
    for (unsigned stage = 0; stage < 2; ++stage) {
        for (unsigned failure = 0; failure < 6; ++failure) {
            Dialog d;
            d.Open(1, 100);
            if (stage == 1) d.Accept(1, 101, true, true);
            switch (failure) {
            case 0: d.Close(); break;
            case 1: d.Observe(2, 102, true, true); break;
            case 2: d.Observe(1, 30100, true, true); break;
            case 3: d.Observe(1, 99, true, true); break;
            case 4: d.Observe(1, 102, false, true); break;
            case 5: d.Observe(1, 102, true, false); break;
            default: return false;
            }
            d.Accept(1, 103, true, true);
            if (d.CompleteReview(1, 104, true, true) ||
                d.state != DialogState::Closed) return false;
        }
    }
    Dialog d;
    d.Open(1, 100);
    if (d.CompleteReview(1, 101, true, true)) return false;
    d.Open(2, 102);
    if (d.state != DialogState::Closed) return false;
    Dialog replay;
    replay.Open(1, 100);
    replay.Accept(1, 101, true, true);
    replay.Accept(1, 102, true, true);
    if (replay.CompleteReview(1, 103, true, true)) return false;
    Dialog boundary;
    boundary.Open(1, 100);
    boundary.Accept(1, 30099, true, true);
    return !boundary.CompleteReview(1, 30100, true, true);
}

struct OwnedReference {
    HANDLE value = nullptr;
    explicit OwnedReference(HANDLE h = nullptr) noexcept : value(h) {}
    bool good() const noexcept { return value && value != INVALID_HANDLE_VALUE; }
    ~OwnedReference() { if (good()) CloseHandle(value); }
    OwnedReference(const OwnedReference&) = delete;
    OwnedReference& operator=(const OwnedReference&) = delete;
};

struct SystemModule {
    HMODULE value = LoadLibraryExW(L"Kernelbase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    SystemModule() = default;
    ~SystemModule() { if (value) FreeLibrary(value); }
    SystemModule(const SystemModule&) = delete;
    SystemModule& operator=(const SystemModule&) = delete;
};

template<class T>
bool QuerySelfToken(HANDLE token, TOKEN_INFORMATION_CLASS kind, T& data) noexcept {
    DWORD returned = 0;
    return GetTokenInformation(token, kind, &data, static_cast<DWORD>(sizeof(data)), &returned) &&
           returned == sizeof(data);
}

// The buffers own the SID storage for the duration of the comparison. These
// are OS-returned fixture observations, not a production eligibility check.
template<class Header>
struct FixtureTokenSid {
    alignas(Header) std::array<std::byte, 512> bytes{};
    PSID sid = nullptr;
    FixtureTokenSid() = default;
    FixtureTokenSid(const FixtureTokenSid&) = delete;
    FixtureTokenSid& operator=(const FixtureTokenSid&) = delete;
    bool Read(HANDLE token, TOKEN_INFORMATION_CLASS kind,
              SID_AND_ATTRIBUTES Header::* field) noexcept {
        sid = nullptr;
        DWORD returned = 0;
        if (!GetTokenInformation(token, kind, bytes.data(),
                static_cast<DWORD>(bytes.size()), &returned) ||
            returned < sizeof(Header) || returned > bytes.size()) return false;
        Header header{};
        std::memcpy(&header, bytes.data(), sizeof(header));
        const PSID candidate = (header.*field).Sid;
        const auto start = reinterpret_cast<uintptr_t>(bytes.data());
        const auto address = reinterpret_cast<uintptr_t>(candidate);
        // A SID has an eight-byte fixed header before its subauthorities.
        if (address < start || address - start < sizeof(Header) ||
            address - start > returned || returned - (address - start) < 8 ||
            address % alignof(DWORD) != 0) return false;
        const auto offset = static_cast<size_t>(address - start);
        const auto subAuthorities = std::to_integer<unsigned>(bytes[offset + 1]);
        if (subAuthorities > SID_MAX_SUB_AUTHORITIES ||
            8u + 4u * subAuthorities > returned - offset ||
            !IsValidSid(candidate)) return false;
        sid = candidate;
        return true;
    }
};

// Test-only observation of the documented scalar contract. Never interpret
// bytes from an unsuccessful call or an unexpected returned length.
enum class FilteringObservation : uint8_t { Unknown, NotFiltered, Filtered };
constexpr FilteringObservation DecodeFiltering(bool success, DWORD returned, DWORD value) noexcept {
    if (!success || returned != sizeof(DWORD)) return FilteringObservation::Unknown;
    return value ? FilteringObservation::Filtered : FilteringObservation::NotFiltered;
}
static_assert(DecodeFiltering(true, sizeof(DWORD), 0) == FilteringObservation::NotFiltered);
static_assert(DecodeFiltering(true, sizeof(DWORD), 1) == FilteringObservation::Filtered);
static_assert(DecodeFiltering(true, sizeof(DWORD), 0xffffffffu) == FilteringObservation::Filtered);
static_assert(DecodeFiltering(true, 1, 0) == FilteringObservation::Unknown);
static_assert(DecodeFiltering(true, 1, 1) == FilteringObservation::Unknown);
static_assert(DecodeFiltering(true, 0, 0) == FilteringObservation::Unknown);
static_assert(DecodeFiltering(true, 2, 0) == FilteringObservation::Unknown);
static_assert(DecodeFiltering(true, 3, 0) == FilteringObservation::Unknown);
static_assert(DecodeFiltering(true, 5, 0) == FilteringObservation::Unknown);
static_assert(DecodeFiltering(false, sizeof(DWORD), 0) == FilteringObservation::Unknown);

struct FilteringSample {
    bool success = false;
    DWORD length = 0;
    DWORD error = ERROR_SUCCESS;
    FilteringObservation observation = FilteringObservation::Unknown;
};

FilteringSample ObserveFilteringHistory(HANDLE token) noexcept {
    FilteringSample sample;
    DWORD value = 0;
    sample.success = GetTokenInformation(token, TokenHasRestrictions, &value,
        static_cast<DWORD>(sizeof(value)), &sample.length) != FALSE;
    sample.error = sample.success ? ERROR_SUCCESS : GetLastError();
    // Only the DWORD shape in the public API reference is admitted here.
    // The known successful one-byte shape is diagnostic-only.
    sample.observation = DecodeFiltering(sample.success, sample.length, value);
    return sample;
}

static_assert(DialogMatrix());
static_assert(count == 25);
static_assert(RefusalMatrix());
static_assert(CoverageMatrix());
}

int M4CReadOnlyEvidenceTests() {
    int failures = 0;
    const auto check = [&](bool ok, const char* message) {
        std::printf("%s: M4-C owned read-only fixture: %s\n", ok ? "PASS" : "FAIL", message);
        if (!ok) ++failures;
    };
    const SystemModule module;
    const auto compare = module.value
        ? std::bit_cast<decltype(&CompareObjectHandles)>(GetProcAddress(module.value, "CompareObjectHandles"))
        : nullptr;
    check(compare != nullptr, "documented system object comparison export available");
    const OwnedReference self(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId()));
    const OwnedReference eventA(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    const OwnedReference eventB(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    check(self.value && eventA.value && eventB.value, "create local references");
    if (self.value && eventA.value && eventB.value) {
        if (compare) {
            check(compare(GetCurrentProcess(), self.value) != FALSE,
                  "retained process reference matches self");
            check(compare(eventA.value, eventA.value) != FALSE &&
                  compare(eventB.value, eventB.value) != FALSE &&
                  compare(eventA.value, eventB.value) == FALSE &&
                  compare(eventB.value, eventA.value) == FALSE,
                  "same event and distinct live events compare correctly");
        }
        BOOL critical = TRUE;
        check(IsProcessCritical(self.value, &critical) && !critical,
              "self critical-status query succeeds and reports noncritical");
        PROCESS_PROTECTION_LEVEL_INFORMATION protection{};
        check(GetProcessInformation(self.value, ProcessProtectionLevelInfo, &protection,
                                    static_cast<DWORD>(sizeof(protection))) &&
              protection.ProtectionLevel == PROTECTION_LEVEL_NONE,
              "self protection-level query succeeds and reports unprotected");
    }
    HANDLE raw = nullptr;
    const BOOL opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw);
    const OwnedReference token(raw);
    check(opened && token.value, "open own token for query only");
    if (opened && token.value) {
        TOKEN_ELEVATION elevation{};
        TOKEN_STATISTICS statistics{};
        DWORD session = 0, currentSession = 0;
        check(QuerySelfToken(token.value, TokenElevation, elevation) &&
              (elevation.TokenIsElevated == 0 || elevation.TokenIsElevated == 1),
              "self elevation query returns valid shape");
        check(QuerySelfToken(token.value, TokenStatistics, statistics) &&
              statistics.TokenType == TokenPrimary,
              "self token statistics returns primary token");
        check(QuerySelfToken(token.value, TokenSessionId, session) &&
              ProcessIdToSessionId(GetCurrentProcessId(), &currentSession) &&
              session == currentSession,
              "self token session matches current process session");
    }
    HANDLE threadRaw = nullptr;
    const BOOL threadOpened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &threadRaw);
    const DWORD threadError = threadOpened ? ERROR_SUCCESS : GetLastError();
    const OwnedReference threadToken(threadRaw);
    check(!threadOpened && threadError == ERROR_NO_TOKEN,
          "current fixture thread has no impersonation token");
    check(RefusalMatrix() && DialogMatrix(), "synthetic refusal and dialog matrices");
    check(CoverageMatrix(), "synthetic independent report and selected-target coverage matrix");
    return failures;
}

int M4COwnedHolderEvidenceTests(const std::wstring& path, HANDLE process, DWORD pid,
                                const lockpeek::ScanResult& scan) {
    int failures = 0;
    const auto check = [&](bool ok, const char* message) {
        std::printf("%s: M4-C owned holder fixture: %s\n", ok ? "PASS" : "FAIL", message);
        if (!ok) ++failures;
    };
    FILETIME creation{}, exit{}, kernel{}, user{};
    ULARGE_INTEGER created{};
    const bool live = pid && GetProcessId(process) == pid &&
        WaitForSingleObject(process, 0) == WAIT_TIMEOUT &&
        GetProcessTimes(process, &creation, &exit, &kernel, &user);
    created.LowPart = creation.dwLowDateTime;
    created.HighPart = creation.dwHighDateTime;
    check(live && created.QuadPart != 0, "retained owned child has live creation identity");
    const SystemModule module;
    const auto compare = module.value
        ? std::bit_cast<decltype(&CompareObjectHandles)>(GetProcAddress(module.value, "CompareObjectHandles"))
        : nullptr;
    const OwnedReference query(live ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                                  FALSE, pid) : nullptr);
    const bool bound = live && query.good() && compare &&
        compare(process, query.value) != FALSE &&
        WaitForSingleObject(query.value, 0) == WAIT_TIMEOUT;
    check(bound, "independent query-only live process reference matches retained owned child");
    check(bound && compare(GetCurrentProcess(), query.value) == FALSE,
          "retained child reference is distinct from self");
    BOOL childCritical = TRUE;
    PROCESS_PROTECTION_LEVEL_INFORMATION childProtection{};
    check(bound && IsProcessCritical(query.value, &childCritical) && !childCritical,
          "owned child critical-status query succeeds and reports noncritical");
    check(bound && GetProcessInformation(query.value, ProcessProtectionLevelInfo,
              &childProtection, static_cast<DWORD>(sizeof(childProtection))) &&
              childProtection.ProtectionLevel == PROTECTION_LEVEL_NONE,
          "owned child protection-level query succeeds and reports unprotected");

    // Negative access control using only an independent reference to our own child.
    const OwnedReference waitOnly(bound ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr);
    const bool waitBound = bound && waitOnly.good() && compare(process, waitOnly.value);
    check(waitBound, "synchronize-only reference matches retained owned child");
    HANDLE deniedRaw = nullptr;
    const BOOL unexpectedlyOpened = waitBound
        ? OpenProcessToken(waitOnly.value, TOKEN_QUERY, &deniedRaw) : FALSE;
    const DWORD deniedError = unexpectedlyOpened || !waitBound ? ERROR_SUCCESS : GetLastError();
    const OwnedReference deniedToken(deniedRaw);
    check(waitBound && !unexpectedlyOpened && !deniedToken.good() && deniedError == ERROR_ACCESS_DENIED,
          "process reference without query rights cannot open primary token");
    BOOL unknownCritical = TRUE;
    check(waitBound && !IsProcessCritical(waitOnly.value, &unknownCritical),
          "critical-status query without query rights fails");
    PROCESS_PROTECTION_LEVEL_INFORMATION unknownProtection{};
    check(waitBound && !GetProcessInformation(waitOnly.value, ProcessProtectionLevelInfo,
              &unknownProtection, static_cast<DWORD>(sizeof(unknownProtection))),
          "protection-level query without query rights fails");

    HANDLE parentRaw = nullptr, childRaw = nullptr;
    const bool parentOpened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &parentRaw) != FALSE;
    const bool childOpened = bound && OpenProcessToken(query.value, TOKEN_QUERY, &childRaw) != FALSE;
    const OwnedReference parentToken(parentRaw), childToken(childRaw);
    const bool tokens = parentOpened && childOpened && parentToken.good() && childToken.good();
    check(tokens, "query-only primary token references for self and retained owned child");
    if (tokens) {
        FixtureTokenSid<TOKEN_USER> parentUser, childUser;
        check(parentUser.Read(parentToken.value, TokenUser, &TOKEN_USER::User) &&
            childUser.Read(childToken.value, TokenUser, &TOKEN_USER::User) &&
            EqualSid(parentUser.sid, childUser.sid),
            "owned child and self have the same observed user SID");
        TOKEN_STATISTICS parentStats{}, childStats{};
        check(QuerySelfToken(parentToken.value, TokenStatistics, parentStats) &&
            QuerySelfToken(childToken.value, TokenStatistics, childStats) &&
            parentStats.TokenType == TokenPrimary && childStats.TokenType == TokenPrimary &&
            parentStats.AuthenticationId.LowPart == childStats.AuthenticationId.LowPart &&
            parentStats.AuthenticationId.HighPart == childStats.AuthenticationId.HighPart,
            "owned child and self have the same observed primary-token logon identity");
        DWORD parentSession = 0, childSession = 0, processSession = 0;
        check(QuerySelfToken(parentToken.value, TokenSessionId, parentSession) &&
            QuerySelfToken(childToken.value, TokenSessionId, childSession) &&
            ProcessIdToSessionId(pid, &processSession) &&
            parentSession == childSession && childSession == processSession,
            "owned child and self have the same observed session");
        TOKEN_ELEVATION parentElevation{}, childElevation{};
        check(QuerySelfToken(parentToken.value, TokenElevation, parentElevation) &&
            QuerySelfToken(childToken.value, TokenElevation, childElevation) &&
            parentElevation.TokenIsElevated <= 1 &&
            parentElevation.TokenIsElevated == childElevation.TokenIsElevated,
            "owned child and self have matching observed elevation shape");
        TOKEN_ELEVATION_TYPE parentType{}, childType{};
        check(QuerySelfToken(parentToken.value, TokenElevationType, parentType) &&
            QuerySelfToken(childToken.value, TokenElevationType, childType) &&
            (parentType == TokenElevationTypeDefault || parentType == TokenElevationTypeFull ||
             parentType == TokenElevationTypeLimited) && parentType == childType,
            "owned child and self have matching observed elevation type");
        FixtureTokenSid<TOKEN_MANDATORY_LABEL> parentIntegrity, childIntegrity;
        check(parentIntegrity.Read(parentToken.value, TokenIntegrityLevel, &TOKEN_MANDATORY_LABEL::Label) &&
            childIntegrity.Read(childToken.value, TokenIntegrityLevel, &TOKEN_MANDATORY_LABEL::Label) &&
            EqualSid(parentIntegrity.sid, childIntegrity.sid),
            "owned child and self have matching observed integrity labels");
        const auto matchingFlag = [&](TOKEN_INFORMATION_CLASS kind) {
            DWORD parentValue = 0, childValue = 0;
            return QuerySelfToken(parentToken.value, kind, parentValue) &&
                QuerySelfToken(childToken.value, kind, childValue) &&
                ((parentValue != 0) == (childValue != 0));
        };
        // TokenHasRestrictions is documented as DWORD, but a successful
        // one-byte return has been reported in Microsoft win32metadata #2308.
        // Record only metadata and whether the documented shape was admitted.
        // Do not infer a filtering state from any shorter result.
        const auto parentFiltering = ObserveFilteringHistory(parentToken.value);
        const auto childFiltering = ObserveFilteringHistory(childToken.value);
        const auto reportFiltering = [](const char* role, const FilteringSample& sample) {
            std::printf("M4-C filtering-history observation: %s success=%d length=%lu error=%lu documentedShape=%d\n",
                role, sample.success ? 1 : 0, sample.length, sample.error,
                sample.observation != FilteringObservation::Unknown ? 1 : 0);
        };
        reportFiltering("self", parentFiltering);
        reportFiltering("owned-child", childFiltering);
        const auto supportedDiagnosticShape = [](const FilteringSample& sample) {
            return sample.success && (sample.length == sizeof(DWORD) || sample.length == 1);
        };
        check(supportedDiagnosticShape(parentFiltering) && supportedDiagnosticShape(childFiltering),
            "filtering-history query reports documented or known anomalous diagnostic shape");
        const auto consistentAdmission = [](const FilteringSample& sample) {
            return (sample.observation != FilteringObservation::Unknown) ==
                (sample.success && sample.length == sizeof(DWORD));
        };
        check(consistentAdmission(parentFiltering) && consistentAdmission(childFiltering),
            "filtering-history observation refuses unexpected or unsuccessful output");
        if (parentFiltering.observation != FilteringObservation::Unknown &&
            childFiltering.observation != FilteringObservation::Unknown) {
            check(parentFiltering.observation == childFiltering.observation,
                "documented filtering-history observations match in owned fixture");
        } else {
            std::puts("M4-C filtering-history: UNKNOWN; no equality claim, no token-mode qualification");
        }
        check(matchingFlag(TokenIsAppContainer), "owned child and self have matching observed AppContainer flags");
        check(matchingFlag(TokenUIAccess), "owned child and self have matching observed UIAccess flags");
        TOKEN_STATISTICS invalid{};
        DWORD required = 0;
        const BOOL shortQuery = GetTokenInformation(childToken.value, TokenStatistics,
            &invalid, 1, &required);
        const DWORD shortError = shortQuery ? ERROR_SUCCESS : GetLastError();
        check(!shortQuery && shortError == ERROR_INSUFFICIENT_BUFFER &&
            required == sizeof(TOKEN_STATISTICS),
            "undersized token statistics query fails rather than returning evidence");
    }
    bool correlated = false;
    for (const auto& hit : scan.hits) {
        if (hit.pid == pid && hit.creation == created.QuadPart && hit.match == lockpeek::Match::FileId)
            correlated = true;
    }
    check(live && !scan.win32Error && !scan.ntstatus && !scan.timeout && !scan.canceled &&
        correlated, "observed File ID hit correlates with retained owned child");
    const auto open = [&] {
        return CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    };
    const OwnedReference first(open()), second(open());
    FILE_ID_INFO firstId{}, secondId{};
    const auto readIdentity = [](const OwnedReference& file, FILE_ID_INFO& id) {
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        return file.good() && GetFileType(file.value) == FILE_TYPE_DISK &&
            GetFileInformationByHandleEx(file.value, FileAttributeTagInfo, &attributes, sizeof(attributes)) &&
            !(attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
            GetFileInformationByHandleEx(file.value, FileIdInfo, &id, sizeof(id));
    };
    const bool ids = readIdentity(first, firstId) && readIdentity(second, secondId);
    check(ids && firstId.VolumeSerialNumber == secondId.VolumeSerialNumber &&
        std::memcmp(firstId.FileId.Identifier, secondId.FileId.Identifier, 16) == 0,
        "independent attribute-only opens identify the same regular fixture file");
    check(ids && scan.targetIdentityAvailable && scan.targetVolume == firstId.VolumeSerialNumber &&
        std::memcmp(scan.targetFileId.data(), firstId.FileId.Identifier, 16) == 0,
        "fresh independent file identity agrees with the observed scan record");
    HANDLE raw = nullptr;
    const bool duplicated = first.good() && DuplicateHandle(GetCurrentProcess(), first.value,
        GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS);
    const OwnedReference duplicate(raw);
    check(compare && duplicated && duplicate.good() && second.good() &&
        compare(first.value, duplicate.value) != FALSE &&
        compare(first.value, second.value) == FALSE,
        "same file ID is distinct from kernel file-object identity");
    check(live && WaitForSingleObject(process, 0) == WAIT_TIMEOUT,
        "retained owned child remains live after read-only correlation");
    std::printf("M4-C holder observation only: partial=%d truncated=%d; no authorization\n",
        scan.partial ? 1 : 0, scan.truncated ? 1 : 0);
    return failures;
}
