#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <array>
#include <bit>
#include <cstdio>
#include <cstddef>
#include <cstdint>

namespace {
enum class Action : uint8_t { Process, FileHandle };
enum class Evidence : uint8_t { Unknown, Satisfied, Rejected };
enum class Gate : size_t {
    OrdinaryCaller, OrdinaryTarget, SamePrincipal, SameLogon, SameSession,
    KnownNonCritical, KnownUnprotected, KnownNonService, ReviewedProfile,
    RetainedProcessIdentity, FreshFileIdentity, CompleteHolderEvidence,
    SupportedTarget, LocalExplicitRequest, IdleSelection, ConfirmedCurrent,
    NoCancellation, SingleUse, Count
};
enum class Decision : uint8_t { Refused, ReviewOnly };
constexpr size_t count = static_cast<size_t>(Gate::Count);
using EvidenceSet = std::array<Evidence, count>;

struct Model {
    bool processOptIn = false;
    bool handleOptIn = false;
    EvidenceSet evidence{};
    Evidence exactHandleIdentity = Evidence::Unknown;
    Evidence safeSlotLifetime = Evidence::Unknown;
};

constexpr Decision Assess(Action action, const Model& model) noexcept {
    switch (action) {
    case Action::Process:
        if (!model.processOptIn) return Decision::Refused;
        break;
    case Action::FileHandle:
        if (!model.handleOptIn ||
            model.exactHandleIdentity != Evidence::Satisfied ||
            model.safeSlotLifetime != Evidence::Satisfied) return Decision::Refused;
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
    model.evidence.fill(Evidence::Satisfied);
    model.exactHandleIdentity = model.safeSlotLifetime = Evidence::Satisfied;
    return model;
}

constexpr bool RefusalMatrix() noexcept {
    constexpr std::array actions{Action::Process, Action::FileHandle};
    constexpr std::array invalid{Evidence::Unknown, Evidence::Rejected, static_cast<Evidence>(255)};
    for (const auto action : actions) {
        if (Assess(action, {}) != Decision::Refused) return false;
        if (Assess(action, SyntheticSatisfied()) != Decision::ReviewOnly) return false;
        for (size_t i = 0; i < count; ++i) {
            for (const auto value : invalid) {
                auto model = SyntheticSatisfied();
                model.evidence[i] = value;
                if (Assess(action, model) != Decision::Refused) return false;
            }
        }
    }
    for (const auto value : invalid) {
        auto model = SyntheticSatisfied();
        model.exactHandleIdentity = value;
        if (Assess(Action::FileHandle, model) != Decision::Refused) return false;
        model = SyntheticSatisfied();
        model.safeSlotLifetime = value;
        if (Assess(Action::FileHandle, model) != Decision::Refused) return false;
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
    ~OwnedReference() { if (value) CloseHandle(value); }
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

static_assert(DialogMatrix());
static_assert(count == 18);
static_assert(RefusalMatrix());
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
    check(RefusalMatrix() && DialogMatrix(), "synthetic refusal and dialog matrices");
    return failures;
}
