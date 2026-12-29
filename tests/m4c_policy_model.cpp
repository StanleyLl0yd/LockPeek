#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/scanner.h"
#include <windows.h>
#include <sddl.h>
#include <limits>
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
// Verified selected-object evidence remains independent of other candidate gaps.
enum class ReportCoverage : uint8_t {
    Unknown, Complete, UnrelatedGaps, UnattributedGaps,
    Failed, TimedOut, Canceled, Malformed, OtherCandidateGaps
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
        if (model.tokenMode != TokenMode::Ordinary || !model.handleOptIn ||
            (model.reportCoverage != ReportCoverage::Complete &&
             model.reportCoverage != ReportCoverage::UnrelatedGaps &&
             model.reportCoverage != ReportCoverage::OtherCandidateGaps) ||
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
            const auto expected = action == Action::FileHandle && mode != TokenMode::Ordinary ?
                Decision::Refused : Decision::ReviewOnly;
            if (Assess(action, positive) != expected) return false;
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
// obtained from actual Windows APIs. Other candidate gaps admit only the separately verified D4 object.
constexpr bool CoverageMatrix() noexcept {
    constexpr std::array actions{Action::Process, Action::FileHandle};
    constexpr std::array modes{TokenMode::Ordinary, TokenMode::ElevatedCaller,
                               TokenMode::ElevatedBoth};
    constexpr std::array reports{
        ReportCoverage::Unknown, ReportCoverage::Complete,
        ReportCoverage::UnrelatedGaps, ReportCoverage::UnattributedGaps,
        ReportCoverage::Failed, ReportCoverage::TimedOut,
        ReportCoverage::Canceled, ReportCoverage::Malformed, ReportCoverage::OtherCandidateGaps,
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
                const bool admitted = (action != Action::FileHandle || mode == TokenMode::Ordinary) &&
                    (report == ReportCoverage::Complete || report == ReportCoverage::UnrelatedGaps ||
                     (action == Action::FileHandle && report == ReportCoverage::OtherCandidateGaps));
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


// C1 experiments only: a test-created process and owned local fixture files.
// No scanner references, generic PID entry point, foreign-source closure,
// privilege adjustment or invocation of the operation whose right is probed.
namespace {
enum class Context : uint8_t { Unknown, DebugEnabled, Ordinary, Elevated };

Context ReadContext(HANDLE token) noexcept {
    TOKEN_ELEVATION elevation{};
    if (!QuerySelfToken(token, TokenElevation, elevation) ||
        elevation.TokenIsElevated > 1) return Context::Unknown;
    LUID debug{};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &debug)) return Context::Unknown;
    alignas(TOKEN_PRIVILEGES) std::array<std::byte, 4096> bytes{};
    DWORD returned = 0, countPrivileges = 0;
    constexpr size_t offset = offsetof(TOKEN_PRIVILEGES, Privileges);
    if (!GetTokenInformation(token, TokenPrivileges, bytes.data(),
            static_cast<DWORD>(bytes.size()), &returned) ||
        returned < offset || returned > bytes.size()) return Context::Unknown;
    std::memcpy(&countPrivileges, bytes.data(), sizeof(countPrivileges));
    if (countPrivileges > (returned - offset) / sizeof(LUID_AND_ATTRIBUTES))
        return Context::Unknown;
    for (DWORD i = 0; i < countPrivileges; ++i) {
        LUID_AND_ATTRIBUTES entry{};
        std::memcpy(&entry, bytes.data() + offset + i * sizeof(entry), sizeof(entry));
        if (entry.Luid.LowPart == debug.LowPart && entry.Luid.HighPart == debug.HighPart &&
            (entry.Attributes & SE_PRIVILEGE_ENABLED)) return Context::DebugEnabled;
    }
    return elevation.TokenIsElevated ? Context::Elevated : Context::Ordinary;
}

Context CurrentContext(HANDLE token) noexcept {
    HANDLE raw = nullptr;
    const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw);
    const DWORD error = opened ? ERROR_SUCCESS : GetLastError();
    const OwnedReference thread(raw);
    if (opened || error != ERROR_NO_TOKEN) return Context::Unknown;
    return ReadContext(token);
}

bool FixtureIdentity(HANDLE file, lockpeek::TargetIdentity& id) noexcept {
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    FILE_ID_INFO native{};
    if (!file || file == INVALID_HANDLE_VALUE || GetFileType(file) != FILE_TYPE_DISK ||
        !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
        (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !GetFileInformationByHandleEx(file, FileIdInfo, &native, sizeof(native))) return false;
    id.volume = native.VolumeSerialNumber;
    std::memcpy(id.fileId.data(), native.FileId.Identifier, id.fileId.size());
    return true;
}

struct FixturePath {
    std::wstring path;
    ~FixturePath() { if (!path.empty()) DeleteFileW(path.c_str()); }
};

HANDLE ParseFixtureHandle(std::wstring_view digits) noexcept {
    uintptr_t value = 0;
    if (digits.empty()) return nullptr;
    for (const wchar_t digit : digits) {
        if (digit < L'0' || digit > L'9') return nullptr;
        const auto n = static_cast<uintptr_t>(digit - L'0');
        if (value > ((std::numeric_limits<uintptr_t>::max)() - n) / 10) return nullptr;
        value = value * 10 + n;
    }
    const HANDLE handle = reinterpret_cast<HANDLE>(value);
    DWORD flags = 0;
    return handle && handle != INVALID_HANDLE_VALUE &&
        GetHandleInformation(handle, &flags) && (flags & HANDLE_FLAG_INHERIT) ? handle : nullptr;
}

struct LocalAllocation {
    HLOCAL value = nullptr;
    ~LocalAllocation() { if (value) LocalFree(value); }
};

struct AttributeList {
    LPPROC_THREAD_ATTRIBUTE_LIST value = nullptr;
    bool initialized = false;
    AttributeList() {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        if (!size) return;
        value = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(), 0, size));
        if (value) initialized = InitializeProcThreadAttributeList(value, 1, 0, &size) != FALSE;
    }
    ~AttributeList() {
        if (initialized) DeleteProcThreadAttributeList(value);
        if (value) HeapFree(GetProcessHeap(), 0, value);
    }
    AttributeList(const AttributeList&) = delete;
    AttributeList& operator=(const AttributeList&) = delete;
};

struct CooperativeCleanup {
    HANDLE process, release, finish;
    ~CooperativeCleanup() {
        SetEvent(release);
        SetEvent(finish);
        WaitForSingleObject(process, 35000);
    }
};

enum class SlotObservation : uint8_t { Unknown, Matches, InvalidSlot, DifferentFile };
SlotObservation ObserveFixtureSlot(HANDLE process, HANDLE slot,
                                   const lockpeek::TargetIdentity& expected) noexcept {
    HANDLE raw = nullptr;
    const BOOL ok = DuplicateHandle(process, slot, GetCurrentProcess(), &raw, 0, FALSE,
                                    DUPLICATE_SAME_ACCESS);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    const OwnedReference copy(raw);
    if (!ok) return error == ERROR_INVALID_HANDLE ? SlotObservation::InvalidSlot : SlotObservation::Unknown;
    lockpeek::TargetIdentity observed{};
    if (!copy.good() || !FixtureIdentity(copy.value, observed)) return SlotObservation::Unknown;
    return observed == expected ? SlotObservation::Matches : SlotObservation::DifferentFile;
}


}

// Only inherited handles in this test child are used. The child releases its
// own file voluntarily and remains alive; no request to modify another process.
int M4CScopedChild(wchar_t** argv) {
    std::array<HANDLE, 5> handles{};
    for (size_t i = 0; i < handles.size(); ++i) {
        handles[i] = ParseFixtureHandle(argv[i + 2]);
        if (!handles[i]) return 2;
        for (size_t j = 0; j < i; ++j) if (handles[j] == handles[i]) return 2;
    }
    OwnedReference file(handles[0]);
    const OwnedReference ready(handles[1]), release(handles[2]), released(handles[3]), finish(handles[4]);
    if (GetFileType(file.value) != FILE_TYPE_DISK || !SetEvent(ready.value) ||
        WaitForSingleObject(release.value, 30000) != WAIT_OBJECT_0) return 3;
    if (!CloseHandle(file.value)) return 4;
    file.value = nullptr;
    if (!SetEvent(released.value)) return 5;
    return WaitForSingleObject(finish.value, 30000) == WAIT_OBJECT_0 ? 0 : 6;
}

int M4CScopedEvidenceTests(bool requireOrdinary) {
    int failures = 0;
    const auto check = [&](bool ok, const char* message) {
        std::printf("%s: M4-C C1 owned scoped fixture: %s\n", ok ? "PASS" : "FAIL", message);
        if (!ok) ++failures;
    };
    HANDLE raw = nullptr;
    const bool opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw) != FALSE;
    const OwnedReference token(raw);
    const auto context = opened && token.good() ? CurrentContext(token.value) : Context::Unknown;
    std::printf("M4-C C1 context=%s; no privilege adjustment\n",
        context == Context::Ordinary ? "ordinary-observed" :
        context == Context::Elevated ? "elevated-nondebug-observed" :
        context == Context::DebugEnabled ? "debug-enabled" : "unknown");
    if (context == Context::Unknown || context == Context::DebugEnabled ||
        (requireOrdinary && context != Context::Ordinary)) {
        std::puts("M4-C C1 NOT RUN: required independent context unavailable");
        return requireOrdinary ? 1 : 0;
    }
    // Same user only; explicit DACL difference is confined to the new child.
    FixtureTokenSid<TOKEN_USER> user;
    LPWSTR sidString = nullptr;
    if (!user.Read(token.value, TokenUser, &TOKEN_USER::User) ||
        !ConvertSidToStringSidW(user.sid, &sidString)) {
        check(false, "obtain disposable child DACL principal"); return failures;
    }
    const LocalAllocation sidMemory{sidString};
    const std::wstring allow = std::wstring(L"(A;;GA;;;") + sidString + L")";
    const std::wstring deniedDacl = L"D:P(D;;0x0001;;;WD)" + allow;
    const std::wstring allowedDacl = L"D:P" + allow;
    wchar_t directory[MAX_PATH]{}, temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpc", 0, temp)) {
        check(false, "create disposable file"); return failures;
    }
    FixturePath fixture{temp};
    wchar_t alternateName[MAX_PATH]{};
    if (!GetTempFileNameW(directory, L"lpc", 0, alternateName)) {
        check(false, "create distinct owned file for scoped discovery"); return failures;
    }
    FixturePath alternate{alternateName};
    lockpeek::TargetIdentity alternateIdentity{};
    {
        const OwnedReference reference(CreateFileW(alternate.path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!FixtureIdentity(reference.value, alternateIdentity)) {
            check(false, "pin distinct owned file identity"); return failures;
        }
    }
    std::wstring exe(32768, L'\0');
    const DWORD exeLength = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!exeLength || exeLength >= exe.size()) {
        check(false, "locate own test executable"); return failures;
    }
    exe.resize(exeLength);
    const SystemModule module;
    const auto compare = module.value
        ? std::bit_cast<decltype(&CompareObjectHandles)>(GetProcAddress(module.value, "CompareObjectHandles"))
        : nullptr;
    if (!compare) { check(false, "documented object comparison available"); return failures; }
    // A distinct executable copy is necessary for the actual D3 own-image
    // exclusion. It is created and removed only by this disposable fixture.
    FixturePath childImage;
    const auto copy = fixture.path + L"-c1-holder.exe";
    if (!CopyFileW(exe.c_str(), copy.c_str(), TRUE)) {
        check(false, "copy owned C1 child executable"); return failures;
    }
    childImage.path = copy;
    lockpeek::TargetIdentity pinned{};
    const auto run = [&](bool denied) {
        SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        OwnedReference file(CreateFileW(fixture.path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        const OwnedReference ready(CreateEventW(&inherit, TRUE, FALSE, nullptr));
        const OwnedReference release(CreateEventW(&inherit, TRUE, FALSE, nullptr));
        const OwnedReference released(CreateEventW(&inherit, TRUE, FALSE, nullptr));
        const OwnedReference finish(CreateEventW(&inherit, TRUE, FALSE, nullptr));
        lockpeek::TargetIdentity expected{};
        const bool setup = file.good() && ready.good() && release.good() && released.good() && finish.good() &&
            FixtureIdentity(file.value, expected);
        check(setup, "create owned file and unnamed synchronization references");
        if (!setup) return;
        if (!denied) pinned = expected;
        else if (!(pinned == expected)) { check(false, "same fixture identity"); return; }
        std::array<HANDLE, 5> inherited{file.value, ready.value, release.value, released.value, finish.value};
        AttributeList attributes;
        const bool list = attributes.initialized && UpdateProcThreadAttribute(attributes.value, 0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.data(), sizeof(inherited), nullptr, nullptr);
        check(list, "restrict inherited references to explicit fixture list");
        if (!list) return;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        const auto& dacl = denied ? deniedDacl : allowedDacl;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl.c_str(), SDDL_REVISION_1,
                &descriptor, nullptr)) { check(false, "create explicit fixture-only process DACL"); return; }
        const LocalAllocation descriptorMemory{descriptor};
        SECURITY_ATTRIBUTES processSecurity{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        std::wstring command = lockpeek::QuoteArgument(childImage.path) + L" --m4c-owned-c1";
        for (const HANDLE handle : inherited)
            command += L" " + std::to_wstring(reinterpret_cast<uintptr_t>(handle));
        STARTUPINFOEXW si{};
        si.StartupInfo.cb = sizeof(si);
        si.lpAttributeList = attributes.value;
        PROCESS_INFORMATION pi{};
        const BOOL launched = CreateProcessW(childImage.path.c_str(), command.data(), &processSecurity, nullptr,
            TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, nullptr, &si.StartupInfo, &pi);
        const OwnedReference retained(pi.hProcess), thread(pi.hThread);
        check(launched && retained.good() && thread.good(), "launch only owned disposable child");
        if (!launched || !retained.good()) return;
        const CooperativeCleanup cleanup{retained.value, release.value, finish.value};
        const HANDLE slot = file.value;
        const BOOL parentClosed = CloseHandle(file.value);
        if (parentClosed) file.value = nullptr;
        check(parentClosed != FALSE, "discard parent's inherited-file reference before observation");
        if (!parentClosed) return;
        const bool readyNow = WaitForSingleObject(ready.value, 10000) == WAIT_OBJECT_0 &&
            WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT;
        check(readyNow, "owned child holds file and is alive");
        if (!readyNow) return;
        const bool callerStillValid = CurrentContext(token.value) == context;
        check(callerStillValid, "effective caller context rechecked before ordinary-access acquisition");
        if (!callerStillValid) return;
        const OwnedReference independent(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
            PROCESS_DUP_HANDLE, FALSE, pi.dwProcessId));
        const bool bound = independent.good() && compare(retained.value, independent.value) &&
            GetProcessId(independent.value) == pi.dwProcessId &&
            WaitForSingleObject(independent.value, 0) == WAIT_TIMEOUT;
        check(bound, "independent query/duplicate reference binds the retained owned instance");
        if (!bound) return;
        HANDLE childRaw = nullptr;
        const BOOL childOpened = OpenProcessToken(independent.value, TOKEN_QUERY, &childRaw);
        const OwnedReference childToken(childRaw);
        FixtureTokenSid<TOKEN_USER> childUser;
        TOKEN_STATISTICS selfStats{}, childStats{};
        DWORD selfSession = 0, childSession = 0;
        const bool sameContext = childOpened && childToken.good() &&
            ReadContext(childToken.value) == context &&
            childUser.Read(childToken.value, TokenUser, &TOKEN_USER::User) &&
            EqualSid(user.sid, childUser.sid) &&
            QuerySelfToken(token.value, TokenStatistics, selfStats) &&
            QuerySelfToken(childToken.value, TokenStatistics, childStats) &&
            selfStats.TokenType == TokenPrimary && childStats.TokenType == TokenPrimary &&
            selfStats.AuthenticationId.LowPart == childStats.AuthenticationId.LowPart &&
            selfStats.AuthenticationId.HighPart == childStats.AuthenticationId.HighPart &&
            QuerySelfToken(token.value, TokenSessionId, selfSession) &&
            QuerySelfToken(childToken.value, TokenSessionId, childSession) && selfSession == childSession;
        check(sameContext, "owned child observed matching principal/logon/session and nondebug mode");
        if (!sameContext) return;
        {
            // Rights-only test; no action is invoked even when access is granted.
            const bool fresh = CurrentContext(token.value) == context &&
                WaitForSingleObject(independent.value, 0) == WAIT_TIMEOUT;
            const OwnedReference rights(fresh ? OpenProcess(PROCESS_TERMINATE, FALSE, pi.dwProcessId) : nullptr);
            const DWORD error = rights.good() || !fresh ? ERROR_SUCCESS : GetLastError();
            check(fresh && (denied ? !rights.good() && error == ERROR_ACCESS_DENIED :
                rights.good() && compare(retained.value, rights.value)),
                denied ? "owned explicit DACL denies terminate right despite inspection access" :
                         "owned allowed fixture grants right without invoking operation");
        }
        check(ObserveFixtureSlot(independent.value, slot, expected) == SlotObservation::Matches,
              "fresh independent observation of known owned slot matches stable file identity");
        FILETIME created{}, exited{}, kernel{}, userTime{};
        std::wstring image(32768, L'\0');
        DWORD imageLength = static_cast<DWORD>(image.size());
        const bool identity = GetProcessTimes(retained.value, &created, &exited, &kernel, &userTime) &&
            QueryFullProcessImageNameW(retained.value, 0, image.data(), &imageLength) &&
            imageLength && imageLength < image.size();
        check(identity, "capture exact owned process creation and executable");
        if (!identity) return;
        image.resize(imageLength);
        ULARGE_INTEGER stamp{};
        stamp.LowPart = created.dwLowDateTime;
        stamp.HighPart = created.dwHighDateTime;
        const lockpeek::D3Selection selected{{pi.dwProcessId, stamp.QuadPart}, expected, 1};
        const auto discover = [&](const char* phase, const std::wstring& path, const lockpeek::TargetIdentity& target) {
            const auto stillBound = [&] {
                return CurrentContext(token.value) == context &&
                    compare(retained.value, independent.value) &&
                    WaitForSingleObject(independent.value, 0) == WAIT_TIMEOUT;
            };
            auto scoped = selected;
            scoped.file = target;
            auto result = stillBound() ? lockpeek::RunIsolatedD3Review(path, scoped, nullptr) :
                lockpeek::D3ReviewResult{};
            if (!stillBound()) result = {};
            std::printf("M4-C C1 actual selected-holder phase=%s status=%u error=%lu\n",
                phase, static_cast<unsigned>(result.status), result.error);
            return result.status;
        };
        // Exercise the actual shipped observation mechanism, not the retired
        // experimental PSS discovery path (which can deny ordinary capture).
        if (context == Context::Ordinary) {
            check(discover("held", fixture.path, expected) == lockpeek::D3ReviewStatus::HolderObserved,
                  "actual scope discovers held regular file without supplied slot");
            check(!(alternateIdentity == expected) &&
                discover("different-file", alternate.path, alternateIdentity) == lockpeek::D3ReviewStatus::HolderNotObserved,
                  "actual scope does not confuse distinct owned file with held file");
            if (denied) {
                const auto refusal = lockpeek::RunOwnedD3CloseFixture(retained.value, fixture.path, selected, image, nullptr);
                check(refusal.status == lockpeek::D3ReviewStatus::ActionDenied &&
                      refusal.error == ERROR_ACCESS_DENIED &&
                      WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT,
                      "actual D3 executor refuses denied termination right with holder alive");
            }
        } else {
            check(discover("unsupported-elevated", fixture.path, expected) == lockpeek::D3ReviewStatus::ContextUnsupported,
                  "actual D3 review refuses unsupported elevated context");
        }
        const bool releasedNow = SetEvent(release.value) &&
            WaitForSingleObject(released.value, 10000) == WAIT_OBJECT_0 &&
            WaitForSingleObject(independent.value, 0) == WAIT_TIMEOUT;
        check(releasedNow, "owned child voluntarily releases file and remains alive");
        if (!releasedNow) return;
        const bool current = CurrentContext(token.value) == context &&
            compare(retained.value, independent.value) &&
            WaitForSingleObject(independent.value, 0) == WAIT_TIMEOUT;
        const auto after = current ? ObserveFixtureSlot(independent.value, slot, expected) : SlotObservation::Unknown;
        check(after == SlotObservation::InvalidSlot || after == SlotObservation::DifferentFile,
              "fresh known-slot observation no longer matches after voluntary release");
        if (context == Context::Ordinary)
            check(discover("released", fixture.path, expected) == lockpeek::D3ReviewStatus::HolderNotObserved,
                  "actual fresh scope no longer finds fixture after voluntary release");
        {
            const OwnedReference exclusive(CreateFileW(fixture.path.c_str(), GENERIC_READ, 0,
                nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            lockpeek::TargetIdentity verified{};
            check(exclusive.good() && FixtureIdentity(exclusive.value, verified) && verified == expected,
                  "exclusive reopen of own file after release proves fixture copies not retaining read sharing");
        }
        DWORD code = 0;
        check(SetEvent(finish.value) && WaitForSingleObject(retained.value, 10000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(retained.value, &code) && code == 0,
              "owned child finishes cooperatively; no termination call");
    };
    run(false);
    if (!failures) run(true);
    if (!failures) {
        FixturePath alias, moved;
        const auto aliasName = fixture.path + L"-alias";
        const bool linked = CreateHardLinkW(aliasName.c_str(), fixture.path.c_str(), nullptr) != FALSE;
        check(linked, "create hard link to owned file");
        if (linked) {
            alias.path = aliasName;
            const OwnedReference ref(CreateFileW(alias.path.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            lockpeek::TargetIdentity observed{};
            check(FixtureIdentity(ref.value, observed) && observed == pinned, "hard link preserves pinned file identity");
        }
        const auto movedName = fixture.path + L"-old";
        const bool renamed = MoveFileW(fixture.path.c_str(), movedName.c_str()) != FALSE;
        check(renamed, "move only owned fixture to preserve original identity");
        if (renamed) {
            moved.path = movedName;
            const auto replacementPath = fixture.path;
            fixture.path.clear(); // do not delete an unowned replacement if creation fails
            const OwnedReference replacement(CreateFileW(replacementPath.c_str(), GENERIC_READ, 0,
                nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (replacement.good()) fixture.path = replacementPath;
            lockpeek::TargetIdentity observed{};
            check(FixtureIdentity(replacement.value, observed) && !(observed == pinned),
                "same-path replacement has different file identity");
        }
    }
    std::printf("M4-C C1 scoped fixture failures=%d; owned fixture discovery only; not complete selected-process coverage or authorization\n",
                failures);
    return failures;
}


// Test-only lifecycle. Parent creates both disposable file references and
// the child; there is no entry point accepting a foreign PID or source slot.
int M4DOwnedChild(wchar_t** argv) {
    std::array<HANDLE, 6> handles{};
    for (size_t i = 0; i < handles.size(); ++i) {
        handles[i] = ParseFixtureHandle(argv[i + 2]);
        if (!handles[i]) return 2;
        for (size_t j = 0; j < i; ++j) if (handles[j] == handles[i]) return 2;
    }
    const OwnedReference control(handles[1]), ready(handles[2]), inspect(handles[3]), finish(handles[4]);
    const OwnedReference sameFileControl(handles[5]);
    // The target slot is intentionally not an RAII owner: its externally
    // observed closure is the fixture's test truth. Process exit cleans up
    // any reference still present on failure without closing a reused slot.
    HANDLE tokenRaw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tokenRaw)) return 3;
    const OwnedReference token(tokenRaw);
    lockpeek::TargetIdentity targetId{}, controlId{}, sameFileId{};
    if (CurrentContext(token.value) != Context::Ordinary ||
        !FixtureIdentity(handles[0], targetId) || !FixtureIdentity(control.value, controlId) ||
        !FixtureIdentity(sameFileControl.value, sameFileId) || sameFileId != targetId ||
        targetId == controlId || !SetEvent(ready.value) ||
        WaitForSingleObject(inspect.value, 30000) != WAIT_OBJECT_0) return 4;
    DWORD flags = 0;
    const bool targetPresent = GetHandleInformation(handles[0], &flags) != FALSE;
    const DWORD targetError = targetPresent ? ERROR_SUCCESS : GetLastError();
    lockpeek::TargetIdentity after{};
    const bool controlUnchanged = FixtureIdentity(control.value, after) && after == controlId;
    const bool sameFileUnchanged = FixtureIdentity(sameFileControl.value, after) && after == sameFileId;
    const bool passed = !targetPresent && targetError == ERROR_INVALID_HANDLE && controlUnchanged && sameFileUnchanged;
    if (WaitForSingleObject(finish.value, 30000) != WAIT_OBJECT_0) return 5;
    return passed ? 0 : 6;
}

int M4DOwnedClosureTests() {
    int failures = 0;
    const auto check = [&](bool ok, const char* message) {
        std::printf("%s: D4 owned baseline: %s\n", ok ? "PASS" : "FAIL", message);
        if (!ok) ++failures;
    };
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return 1;
    const OwnedReference token(raw);
    if (CurrentContext(token.value) != Context::Ordinary) {
        std::puts("D4 OWNED NOT RUN: ordinary nondebug context required");
        return 1;
    }
    const SystemModule module;
    const auto compare = module.value ?
        std::bit_cast<decltype(&CompareObjectHandles)>(GetProcAddress(module.value, "CompareObjectHandles")) : nullptr;
    if (!compare) return 1;
    wchar_t directory[MAX_PATH]{}, first[MAX_PATH]{}, second[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpd", 0, first)) return 1;
    FixturePath targetPath{first};
    if (!GetTempFileNameW(directory, L"lpd", 0, second)) return 1;
    FixturePath controlPath{second};
    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    constexpr DWORD shares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const auto open = [&](const FixturePath& path) {
        return CreateFileW(path.path.c_str(), GENERIC_READ, shares, &inherit,
            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    };
    OwnedReference target(open(targetPath)), control(open(controlPath));
    const OwnedReference ready(CreateEventW(&inherit, TRUE, FALSE, nullptr));
    const OwnedReference inspect(CreateEventW(&inherit, TRUE, FALSE, nullptr));
    const OwnedReference finish(CreateEventW(&inherit, TRUE, FALSE, nullptr));
    lockpeek::TargetIdentity expected{}, unrelated{};
    if (!FixtureIdentity(target.value, expected) || !FixtureIdentity(control.value, unrelated) ||
        expected == unrelated || !ready.good() || !inspect.good() || !finish.good()) return 1;
    const auto duplicateLocal = [](HANDLE source) {
        HANDLE copy = nullptr;
        return DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &copy,
            0, FALSE, DUPLICATE_SAME_ACCESS) ? copy : nullptr;
    };
    const OwnedReference pin(duplicateLocal(target.value));
    const OwnedReference independentFile(CreateFileW(targetPath.path.c_str(), GENERIC_READ,
        shares, &inherit, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    lockpeek::TargetIdentity sameFile{};
    check(pin.good() && FixtureIdentity(independentFile.value, sameFile) && sameFile == expected &&
        compare(target.value, pin.value) && !compare(pin.value, independentFile.value),
        "retained object differs from independent open of same File ID");
    // Owned local fixture only: compare a normal metadata reopen with the
    // original limited-access object. A new open never supplies slot authority.
    {
        const OwnedReference limited(CreateFileW(targetPath.path.c_str(), FILE_WRITE_DATA,
            shares, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        const OwnedReference retainedLimited(duplicateLocal(limited.value));
        if (!limited.good() || !retainedLimited.good() ||
            !compare(limited.value, retainedLimited.value)) return 1;
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        const BOOL attributeOk = GetFileInformationByHandleEx(limited.value, FileAttributeTagInfo,
            &attributes, sizeof(attributes));
        const DWORD attributeError = attributeOk ? ERROR_SUCCESS : GetLastError();
        FILE_ID_INFO directId{};
        const BOOL idOk = GetFileInformationByHandleEx(limited.value, FileIdInfo,
            &directId, sizeof(directId));
        const DWORD idError = idOk ? ERROR_SUCCESS : GetLastError();
        lockpeek::TargetIdentity direct{};
        if (idOk) {
            direct.volume = directId.VolumeSerialNumber;
            std::memcpy(direct.fileId.data(), directId.FileId.Identifier, direct.fileId.size());
        }
        const OwnedReference reopened(ReOpenFile(limited.value, FILE_READ_ATTRIBUTES, shares,
            FILE_FLAG_OPEN_REPARSE_POINT));
        const DWORD reopenError = reopened.good() ? ERROR_SUCCESS : GetLastError();
        lockpeek::TargetIdentity reopenedId{};
        const bool sameFileId = reopened.good() && FixtureIdentity(reopened.value, reopenedId) &&
            reopenedId == expected;
        const bool sameObject = reopened.good() && compare(limited.value, reopened.value);
        std::printf("D4 OWNED METADATA attributes=%d attributeError=%lu directId=%d idError=%lu "
            "directMatches=%d reopen=%d reopenError=%lu reopenMatches=%d sameObject=%d\n",
            attributeOk != FALSE, attributeError, idOk != FALSE, idError, idOk && direct == expected,
            reopened.good(), reopenError, sameFileId, sameObject);
        check((!idOk || direct == expected) && (!reopened.good() || sameFileId) &&
            compare(limited.value, retainedLimited.value),
            "owned metadata observation preserves original object and checks File ID on success");
        auto metadataModel = SyntheticSatisfied();
        metadataModel.exactHandleIdentity = Evidence::Unknown;
        check(Assess(Action::FileHandle, metadataModel) == Decision::Refused,
            "metadata reopen cannot authorize a source slot");
    }
    if (failures) return failures;
    std::wstring exe(32768, L'\0');
    const DWORD exeLength = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!exeLength || exeLength >= exe.size()) return 1;
    exe.resize(exeLength);
    std::array<HANDLE, 6> inherited{target.value, control.value, ready.value, inspect.value, finish.value,
        independentFile.value};
    AttributeList attributes;
    if (!attributes.initialized || !UpdateProcThreadAttribute(attributes.value, 0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.data(), sizeof(inherited), nullptr, nullptr)) return 1;
    std::wstring command = lockpeek::QuoteArgument(exe) + L" --m4c-owned-d4";
    for (HANDLE handle : inherited) command += L" " + std::to_wstring(reinterpret_cast<uintptr_t>(handle));
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = attributes.value;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, nullptr, &si.StartupInfo, &pi)) return 1;
    const OwnedReference retained(pi.hProcess), thread(pi.hThread);
    const CooperativeCleanup cleanup{retained.value, inspect.value, finish.value};
    const HANDLE slot = target.value, controlSlot = control.value;
    if (!CloseHandle(target.value)) return 1;
    target.value = nullptr;
    if (!CloseHandle(control.value)) return 1;
    control.value = nullptr;
    if (WaitForSingleObject(ready.value, 10000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(retained.value, 0) != WAIT_TIMEOUT) return 1;
    const OwnedReference process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
        PROCESS_DUP_HANDLE, FALSE, pi.dwProcessId));
    if (!process.good() || !compare(retained.value, process.value) ||
        CurrentContext(token.value) != Context::Ordinary) return 1;
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(retained.value, &creation, &exit, &kernel, &user)) return 1;
    ULARGE_INTEGER created{};
    created.LowPart = creation.dwLowDateTime;
    created.HighPart = creation.dwHighDateTime;
    const lockpeek::D3Selection selected{{pi.dwProcessId, created.QuadPart}, expected, 1};
    const auto discovered = lockpeek::RunIsolatedD3Review(targetPath.path, selected, nullptr);
    check(discovered.status == lockpeek::D3ReviewStatus::HolderObserved && !discovered.error &&
        lockpeek::ValidScopedHolderObservation(discovered.scope, true) &&
        discovered.scope.matches == 2 && discovered.scope.sameObjectMatches == 2 &&
        !discovered.scope.objectRecheckFailed && WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT,
        "production scoped review discovers both independent same-file slots without supplied handle values");
    // A read-only second observation must distinguish the exact kernel
    // object from another independently opened object of the same file.
    raw = nullptr;
    if (!DuplicateHandle(process.value, slot, GetCurrentProcess(), &raw, 0, FALSE,
        DUPLICATE_SAME_ACCESS)) return 1;
    const OwnedReference fresh(raw);
    lockpeek::TargetIdentity observed{};
    check(fresh.good() && FixtureIdentity(fresh.value, observed) && observed == expected &&
        compare(pin.value, fresh.value) && !compare(independentFile.value, fresh.value),
        "fresh known owned slot matches retained object, not just File ID");
    const auto retainedReview = lockpeek::RunIsolatedD4RetainedFileReview(fresh.value, expected, nullptr);
    check(retainedReview.status == lockpeek::D3ReviewStatus::IdentityOnly && !retainedReview.error &&
        compare(pin.value, fresh.value) && WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT,
        "isolated retained-file worker verifies exact local copy without reopening its path");
    const auto rejectedReview = lockpeek::RunIsolatedD4RetainedFileReview(fresh.value, unrelated, nullptr);
    check(rejectedReview.status == lockpeek::D3ReviewStatus::FileChanged && rejectedReview.error &&
        compare(pin.value, fresh.value), "retained-file worker refuses wrong expected File ID");
    const auto unsupportedReview = lockpeek::RunIsolatedD4RetainedFileReview(ready.value, expected, nullptr);
    check(unsupportedReview.status == lockpeek::D3ReviewStatus::Unavailable && unsupportedReview.error &&
        WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT,
        "retained-file worker refuses an owned non-file object");
    volatile LONG canceled = 1;
    check(lockpeek::RunIsolatedD4RetainedFileReview(fresh.value, expected, &canceled).status ==
        lockpeek::D3ReviewStatus::Canceled && compare(pin.value, fresh.value),
        "retained-file worker cancellation leaves reference intact");
    check(ObserveFixtureSlot(process.value, controlSlot, expected) == SlotObservation::DifferentFile,
        "distinct owned control slot cannot satisfy selected File ID");
    auto model = SyntheticSatisfied();
    const auto exactObjectEvidence = [&](const OwnedReference& observation) {
        lockpeek::TargetIdentity identity{};
        if (!observation.good() || !FixtureIdentity(observation.value, identity)) return Evidence::Unknown;
        return identity == expected && compare(pin.value, observation.value) ?
            Evidence::Satisfied : Evidence::Rejected;
    };
    model.exactHandleIdentity = exactObjectEvidence(fresh);
    check(model.exactHandleIdentity == Evidence::Satisfied &&
        Assess(Action::FileHandle, model) == Decision::ReviewOnly,
        "actual owned object observation permits synthetic review only");
    model.exactHandleIdentity = exactObjectEvidence(independentFile);
    check(model.exactHandleIdentity == Evidence::Rejected &&
        Assess(Action::FileHandle, model) == Decision::Refused,
        "actual independent object of same File ID refuses synthetic review");
    raw = nullptr;
    if (!DuplicateHandle(process.value, independentFile.value, GetCurrentProcess(), &raw, 0, FALSE,
        DUPLICATE_SAME_ACCESS)) return 1;
    const OwnedReference sameFileRemote(raw);
    model.exactHandleIdentity = exactObjectEvidence(sameFileRemote);
    check(sameFileRemote.good() && compare(independentFile.value, sameFileRemote.value) &&
        model.exactHandleIdentity == Evidence::Rejected &&
        Assess(Action::FileHandle, model) == Decision::Refused,
        "actual alternate child slot for same File ID refuses synthetic review");
    model.exactHandleIdentity = exactObjectEvidence(fresh);
    model.tokenMode = TokenMode::ElevatedCaller;
    check(Assess(Action::FileHandle, model) == Decision::Refused,
        "synthetic elevated-caller review refused even with exact owned evidence");
    model.tokenMode = TokenMode::ElevatedBoth;
    check(Assess(Action::FileHandle, model) == Decision::Refused,
        "synthetic elevated-both review refused even with exact owned evidence");
    if (failures || CurrentContext(token.value) != Context::Ordinary ||
        WaitForSingleObject(retained.value, 0) != WAIT_TIMEOUT ||
        !compare(retained.value, process.value)) return 1;
    // One deliberately synchronized, test-owned source close. No generic
    // executor, production CLI, arbitrary selection, retry or claim of
    // atomicity. The child independently checks both of its slots.
    raw = nullptr;
    const BOOL closed = DuplicateHandle(process.value, slot, GetCurrentProcess(), &raw,
        0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    const DWORD error = closed ? ERROR_SUCCESS : GetLastError();
    const OwnedReference returned(raw);
    std::printf("D4 OWNED operation returned=%d error=%lu; no retry\n", closed != FALSE, error);
    check(closed && returned.good() && compare(returned.value, pin.value),
        "single owned source-close returns selected object");
    const auto after = ObserveFixtureSlot(process.value, slot, expected);
    check(after == SlotObservation::InvalidSlot &&
        ObserveFixtureSlot(process.value, controlSlot, unrelated) == SlotObservation::Matches &&
        WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT,
        "owned source slot absent, control file unchanged, child remains alive");
    raw = nullptr;
    if (!DuplicateHandle(process.value, independentFile.value, GetCurrentProcess(), &raw, 0, FALSE,
        DUPLICATE_SAME_ACCESS)) return 1;
    const OwnedReference sameFileAfter(raw);
    lockpeek::TargetIdentity sameFileAfterId{};
    check(sameFileAfter.good() && compare(sameFileAfter.value, independentFile.value) &&
        FixtureIdentity(sameFileAfter.value, sameFileAfterId) && sameFileAfterId == expected,
        "alternate owned child object of same file remains intact");
    const auto remaining = lockpeek::RunIsolatedD3Review(targetPath.path, selected, nullptr);
    check(remaining.status == lockpeek::D3ReviewStatus::HolderObserved && !remaining.error &&
        lockpeek::ValidScopedHolderObservation(remaining.scope, true) &&
        remaining.scope.matches == 1 && remaining.scope.sameObjectMatches == 1 &&
        !remaining.scope.objectRecheckFailed && WaitForSingleObject(retained.value, 0) == WAIT_TIMEOUT,
        "production scoped review observes only the surviving same-file object after owned closure");
    model.tokenMode = TokenMode::Ordinary;
    model.exactHandleIdentity = after == SlotObservation::InvalidSlot ? Evidence::Rejected : Evidence::Unknown;
    check(Assess(Action::FileHandle, model) == Decision::Refused,
        "observed absent owned source slot refuses synthetic review");
    DWORD exitCode = 0;
    check(SetEvent(inspect.value) && SetEvent(finish.value) &&
        WaitForSingleObject(retained.value, 10000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(retained.value, &exitCode) && exitCode == 0,
        "child independently confirms target invalid and both controls intact");
    if (!failures) {
        // Separate self-only failure fixture; never retry the remote operation.
        OwnedReference source(open(targetPath));
        const OwnedReference reference(duplicateLocal(source.value));
        const OwnedReference localControl(open(controlPath));
        const OwnedReference nonProcess(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        lockpeek::TargetIdentity sourceId{}, controlId{};
        const bool setup = source.good() && reference.good() && nonProcess.good() &&
            FixtureIdentity(source.value, sourceId) && sourceId == expected &&
            compare(source.value, reference.value) &&
            FixtureIdentity(localControl.value, controlId) && controlId == unrelated &&
            CurrentContext(token.value) == Context::Ordinary;
        check(setup, "separate self-only failure fixture has exact disposable references");
        if (setup) {
            const HANDLE localSlot = source.value;
            source.value = nullptr; // do not close a slot after an uncertain operation
            HANDLE unexpected = nullptr;
            const BOOL returnedOk = DuplicateHandle(GetCurrentProcess(), localSlot,
                nonProcess.value, &unexpected, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
            const DWORD returnedError = returnedOk ? ERROR_SUCCESS : GetLastError();
            DWORD flags = 0;
            const bool present = GetHandleInformation(localSlot, &flags) != FALSE;
            const DWORD slotError = present ? ERROR_SUCCESS : GetLastError();
            lockpeek::TargetIdentity afterId{}, afterControl{};
            const bool absent = !present && slotError == ERROR_INVALID_HANDLE;
            const bool same = present && compare(localSlot, reference.value) &&
                FixtureIdentity(localSlot, afterId) && afterId == sourceId;
            if (same) source.value = localSlot; // reclaim only verified local reference
            std::printf("D4 SELF FAILURE returned=%d error=%lu source=%s slotError=%lu; no retry\n",
                returnedOk != FALSE, returnedError, absent ? "absent" : same ? "retained" : "unknown", slotError);
            check(!returnedOk && returnedError != ERROR_SUCCESS && !unexpected,
                "self-only operation reports failure for a non-process destination");
            check((absent || same) &&
                FixtureIdentity(localControl.value, afterControl) && afterControl == controlId,
                "independent self-only observation classifies actual source state and intact control");
        }
    }
    std::printf("D4 OWNED BASELINE FAILURES: %d\n", failures);
    return failures;
}
