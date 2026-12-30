#pragma once
#ifndef UNICODE
#error LockPeek requires Unicode Windows APIs
#endif
#include <windows.h>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <span>
#include <vector>
#include <optional>
#include <memory>
#include "mapping_coverage.h"

namespace lockpeek {
constexpr unsigned kMaxHits = 128;
// Keep the fixed IPC record below the 8 KiB anonymous pipe capacity.
constexpr unsigned kMaxInaccessibleDetails = 256;
constexpr DWORD kScanDeadlineMs = 26000;
constexpr DWORD kScanPollMs = 200;
constexpr DWORD kDeleteProbeDeadlineMs = 8000;
constexpr unsigned kElevatedScanWorkers = 4; // bounded concurrent inspection

// Only the worker process calls ScanHandles. The UI never calls potentially
// blocking filesystem/native-object operations on its own threads.
enum class Match : uint32_t { FileId = 1, Path = 2 };
enum class DebugPrivilegeStatus : uint32_t { NotElevated = 0, Enabled = 1, NotAssigned = 2, Failed = 3, DisabledForAction = 4 };
enum class ScanStage : uint32_t { None = 0, OpenProcess = 1, Duplicate = 2, FileType = 3, FileId = 4, Path = 5 };
struct Hit {
    DWORD pid = 0;
    uint64_t creation = 0; // 0 means identity is not verified
    Match match = Match::Path;
    std::wstring image;
    std::wstring service; // available Windows service display name(s)
    bool serviceMetadataUnavailable = false;
};
struct InaccessibleProcess {
    uint32_t pid = 0;
    DWORD win32Error = ERROR_SUCCESS;
    uint64_t creation = 0; // zero means name attribution is unsafe
    std::wstring image; // basename, enriched by parent only after PID identity check
};
struct TargetIdentity {
    uint64_t volume = 0;
    std::array<uint8_t, 16> fileId{};
    bool operator==(const TargetIdentity&) const = default;
};
struct ProvisionalHit {
    DWORD pid = 0;
    uint64_t creation = 0;
    Match match = Match::Path;
};
struct ScanResult {
    DWORD win32Error = ERROR_SUCCESS;
    uint32_t ntstatus = 0;
    bool partial = false;
    bool truncated = false;
    bool targetIdentityAvailable = false;
    uint64_t targetVolume = 0;
    std::array<uint8_t, 16> targetFileId{};
    bool timeout = false;
    bool canceled = false;
    uint32_t inaccessible = 0; // all unique PIDs with failed PROCESS_DUP_HANDLE
    std::vector<InaccessibleProcess> inaccessibleProcesses; // capped details
    uint32_t uninspectable = 0;
    uint32_t eligibleHandles = 0;
    uint32_t examinedHandles = 0;
    uint32_t cachedNegativeHandles = 0;
    uint32_t skippedPathQueries = 0; // file ID unknown for candidate, target ID verified
    uint32_t inaccessibleHandleCandidates = 0;
    uint32_t duplicateFailures = 0;
    uint32_t unknownFileTypes = 0;
    uint32_t unavailablePaths = 0;
    uint32_t elapsedMs = 0;
    DebugPrivilegeStatus debugPrivilegeStatus = DebugPrivilegeStatus::NotElevated;
    uint32_t debugPrivilegeError = 0;
    uint32_t workersUsed = 0;
    uint32_t slowestOperationMs = 0;
    uint32_t slowestOperationPid = 0;
    ScanStage slowestOperationStage = ScanStage::None;
    std::vector<Hit> hits;
    uint32_t groupTargetCount = 0, groupSnapshotCount = 0;
    std::vector<ProvisionalHit> provisional; // historical observations, never action candidates
    std::optional<TargetIdentity> provisionalIdentity; // pinned group identity, not current path authority
    bool mappingRequested = false;
    MappingSweep mapping{}; // separate exact-path evidence; never a holder/action row
    std::vector<std::wstring> mappingNames; // optional basenames in mapping row order
    std::optional<uint32_t> mappingElapsedMs; // parent-observed mapping phase, including metadata/cleanup
};

// Fixed-size, versioned IPC payload. No C++ objects or pointers cross the pipe.
constexpr uint32_t kMagic = 0x374B504C; // LPK7: disjoint candidate inspection failure counters
struct WireHit {
    uint32_t pid;
    uint32_t match;
    uint64_t creation;
};
struct WireInaccessible {
    uint32_t pid;
    uint32_t win32Error;
    uint64_t creation;
};
static_assert(sizeof(WireInaccessible) == 16);
struct WireResult {
    uint32_t magic = kMagic;
    uint32_t size = 0;
    uint32_t win32Error = ERROR_SUCCESS;
    uint32_t ntstatus = 0;
    uint32_t flags = 0; // bit0=partial, bit1=truncated, bit2=target-ID, bit3=internal-timeout
    uint32_t inaccessible = 0;
    uint32_t uninspectable = 0;
    uint32_t count = 0;
    uint32_t eligibleHandles = 0;
    uint32_t examinedHandles = 0;
    uint32_t cachedNegativeHandles = 0;
    uint32_t elapsedMs = 0;
    uint32_t inaccessibleDetailsCount = 0;
    uint32_t debugPrivilegeStatus = 0;
    uint32_t debugPrivilegeError = 0;
    uint32_t workersUsed = 0;
    uint32_t slowestOperationMs = 0;
    uint32_t slowestOperationPid = 0;
    uint32_t slowestOperationStage = 0;
    uint32_t skippedPathQueries = 0;
    uint32_t inaccessibleHandleCandidates = 0;
    uint32_t duplicateFailures = 0;
    uint32_t unknownFileTypes = 0;
    uint32_t unavailablePaths = 0;
    uint64_t targetVolume = 0;
    std::array<uint8_t, 16> targetFileId{};
    WireHit hits[kMaxHits]{};
    WireInaccessible inaccessibleDetails[kMaxInaccessibleDetails]{};
};
static_assert(sizeof(WireHit) == 16);
static_assert(sizeof(WireResult) == 120 + 16 * kMaxHits + 16 * kMaxInaccessibleDetails);
static_assert(sizeof(WireResult) <= 8192, "Worker must fit pipe buffer");

// A separately requested DELETE-access observation, never a deletion operation.
enum class DeleteProbeStatus : uint32_t {
    NotRequested = 0, Opened = 1, SharingViolation = 2, AccessDenied = 3,
    Missing = 4, Changed = 5, Unsupported = 6, OpenFailed = 7,
    PreflightFailed = 8, Unavailable = 9, TimedOut = 10, Canceled = 11
};
struct DeleteProbeResult {
    DeleteProbeStatus status = DeleteProbeStatus::NotRequested;
    DWORD error = ERROR_SUCCESS;
};
constexpr uint32_t kDeleteProbeMagic = 0x3150444C; // LDP1
struct WireDeleteProbe {
    uint32_t magic = kDeleteProbeMagic;
    uint32_t size = 0;
    uint32_t status = 0;
    uint32_t error = 0;
    TargetIdentity verified{}; // populated only for a verified successful open
};
static_assert(sizeof(WireDeleteProbe) == 40);
bool ValidDeleteProbeWire(const WireDeleteProbe& wire, const TargetIdentity& expected) noexcept;
int RunDeleteProbeWorker(const std::wstring& filename, const std::wstring& identity);
DeleteProbeResult RunIsolatedDeleteProbe(const std::wstring& file, const TargetIdentity& expected,
                                        const volatile LONG* cancellation);

// A weak observation only: an incomplete scan cannot prove release.
bool NoMatchingHandlesObserved(const ScanResult& result) noexcept;
bool ValidWire(const WireResult& w) noexcept;
uint32_t EncodeScanFlags(const ScanResult& result) noexcept;
void DecodeScanFlags(ScanResult& result, uint32_t flags) noexcept;
// Only explicitly known non-disk types may be cached as negative evidence.
bool IsDefiniteNonDiskType(DWORD fileType) noexcept;
// Avoid potentially blocking foreign-handle name queries when target File ID
// is already verified; uncertain candidates are recorded as uninspectable.
bool ShouldFallbackToPath(bool targetIdentityAvailable) noexcept;
// Keep all duplicate FILE_OBJECT entries on the same worker for cache safety.
size_t ScanShardForObject(uintptr_t object, size_t position, size_t workers) noexcept;
// Fairly interleave handles by PID while retaining original order within each PID.
std::vector<size_t> FairHandleOrder(const std::vector<uint32_t>& pids);
bool ValidateExtendedHandleBuffer(const void* data, size_t capacity, size_t bytes, size_t& count) noexcept;
std::wstring NormalizePath(const std::wstring& path);
std::wstring ModuleName();
std::wstring QuoteArgument(const std::wstring& s);
ScanResult ScanHandles(const std::wstring& filename, HANDLE progressPipe = nullptr); // INTERNAL SUBPROCESS ONLY
int RunScanWorker(const std::wstring& filename, bool noDebug = false);
ScanResult RunIsolatedScan(const std::wstring& file, const volatile LONG* cancellation, bool noDebug = false);
ScanResult RunExtendedDiagnosticScan(const std::wstring& file, const volatile LONG* cancellation);
int RunMappingWorker(const std::wstring& file, std::wstring_view identity, std::wstring_view deadline);

// Ordinary read-only diagnostics in groups of up to three paths. The compact
// reply retains the full per-file holder limit, but omits unused per-PID
// inaccessible details. Counters and snapshot timing are shared by the group.
inline constexpr size_t kScanGroupSize = 3;
inline constexpr uint32_t kGroupMagic = 0x3147504c; // LPG1
struct WireGroupRow {
    uint32_t flags = 0; // 0: individual fallback; otherwise partial/truncated/verified-ID
    uint32_t count = 0;
    TargetIdentity identity{};
    WireHit hits[kMaxHits]{};
};
struct WireGroup {
    uint32_t magic = kGroupMagic, size = 0, count = 0, snapshots = 0;
    uint32_t flags = 0, win32Error = 0, ntstatus = 0; // shared partial/internal timeout
    uint32_t eligible = 0, examined = 0, cachedNegative = 0, inaccessible = 0;
    uint32_t inaccessibleCandidates = 0, duplicateFailures = 0, unknownTypes = 0, skippedIds = 0;
    uint32_t elapsedMs = 0;
    WireGroupRow rows[kScanGroupSize]{};
};
static_assert(sizeof(WireGroup) <= 8192);
bool ValidGroupWire(const WireGroup& wire, size_t count) noexcept;
int RunDiagnosticGroupWorker(std::span<const std::wstring> paths);
std::vector<ScanResult> RunIsolatedDiagnosticGroup(std::span<const std::wstring> paths,
                                                  const volatile LONG* cancellation);
// Separate optional SCM metadata reply; the mandatory scan record is unchanged.
constexpr DWORD kServiceDeadlineMs = 4000;
constexpr uint32_t kServiceMagic = 0x3153504C; // LPS1
constexpr uint32_t kMappingNamesMagic = 0x314e504c; // LPN1
constexpr uint32_t kServiceUnavailable = 0xffffffffu;
constexpr uint32_t kServiceTextCapacity = 3000;
struct ServiceIdentity {
    uint32_t pid = 0;
    uint64_t creation = 0;
    bool operator==(const ServiceIdentity&) const = default;
};
struct WireServiceEntry {
    uint32_t pid = 0;
    uint32_t length = kServiceUnavailable;
    uint64_t creation = 0;
};
struct WireServiceResult {
    uint32_t magic = kServiceMagic;
    uint32_t size = 0;
    uint32_t count = 0;
    uint32_t used = 0;
    WireServiceEntry entries[kMaxHits]{};
    wchar_t text[kServiceTextCapacity]{};
};
static_assert(sizeof(wchar_t) == 2 && sizeof(WireServiceEntry) == 16);
static_assert(sizeof(WireServiceResult) == 8064 && sizeof(WireServiceResult) + 1 <= 8192);
std::wstring EncodeServiceRequest(std::span<const ServiceIdentity> request);
bool DecodeServiceRequest(std::wstring_view encoded, std::vector<ServiceIdentity>& request);
bool ValidServiceWire(const WireServiceResult& wire, std::span<const ServiceIdentity> request) noexcept;
int RunServiceWorker(std::wstring_view encoded);
bool ValidMappingNamesWire(const WireServiceResult& wire, std::span<const ServiceIdentity> request) noexcept;
int RunMappingNamesWorker(std::wstring_view encoded);
void PopulateProcessNames(ScanResult& result, const volatile LONG* cancellation = nullptr);
// D3 technical observations are not action authority; only the confirmed GUI lifecycle can act.
constexpr ULONGLONG kD3PreflightFreshMs = 3000;
struct D3Selection {
    ServiceIdentity process{};
    TargetIdentity file{};
    uint64_t generation = 0;
    bool operator==(const D3Selection&) const = default;
};
// D4 binds one exact observed regular-file handle slot to a selected row.
// Slot identity is point-in-time evidence, never atomic authority.
struct D4Selection {
    ServiceIdentity process{};
    TargetIdentity file{};
    uint64_t generation = 0;
    uintptr_t slot = 0;
    bool operator==(const D4Selection&) const = default;
};
enum class D3ReviewStatus : uint32_t {
    Unavailable, IdentityOnly, FileChanged, ProcessChanged, Excluded,
    ContextUnsupported, Canceled, TimedOut, HolderObserved, HolderNotObserved,
    ForceReady, RoleUnavailable, ActionDenied, Terminated, TerminationFailed, TerminationUnconfirmed
};
inline constexpr uint32_t kScopedReviewCandidateLimit = 32768;
struct ScopedHolderObservation {
    uint32_t candidates = 0, matches = 0, uncertain = 0, flags = 0;
    uint32_t invalidRecords = 0, duplicateFailures = 0, unknownTypes = 0;
    uint32_t attributeFailures = 0, unsupportedObjects = 0, identityFailures = 0;
    uint32_t firstAttributeError = 0, mixedAttributeErrors = 0;
    uint32_t attributeDeniedSnapshotNoRead = 0, attributeDeniedSnapshotRead = 0;
    uint32_t sameObjectMatches = 0, objectRecheckFailed = 0;
    uint32_t fileType = 0;
    uint32_t firstTypeError = 0, firstIdentityError = 0;
    uint32_t unknownDevice = 0, attributeDevice = 0, identityDevice = 0;
    bool available() const noexcept { return (flags & 1u) != 0; }
    bool limited() const noexcept { return (flags & 2u) != 0; }
    bool operator==(const ScopedHolderObservation&) const = default;
};
// Snapshot access is diagnostic evidence only, not current access authority.
constexpr void RecordScopedAttributeFailure(ScopedHolderObservation& s, DWORD error, ULONG snapshotAccess) noexcept {
    const auto observedError = error ? error : ERROR_GEN_FAILURE;
    if (!s.attributeFailures) s.firstAttributeError = observedError;
    else if (s.firstAttributeError != observedError) s.mixedAttributeErrors = 1u;
    if (observedError == ERROR_ACCESS_DENIED) {
        if (snapshotAccess & FILE_READ_ATTRIBUTES) ++s.attributeDeniedSnapshotRead;
        else ++s.attributeDeniedSnapshotNoRead;
    }
    ++s.attributeFailures;
    ++s.uncertain;
}
constexpr bool ValidScopedHolderObservation(const ScopedHolderObservation& s, bool matched) noexcept {
    const auto denied = uint64_t{s.attributeDeniedSnapshotNoRead} + s.attributeDeniedSnapshotRead;
    return (s.flags == 1u || s.flags == 3u) && s.candidates <= kScopedReviewCandidateLimit &&
        s.matches <= s.candidates && s.uncertain <= s.candidates - s.matches &&
        (s.matches != 0) == matched && (s.flags != 3u || s.candidates == kScopedReviewCandidateLimit) &&
        uint64_t{s.sameObjectMatches} + s.objectRecheckFailed == s.matches &&
        uint64_t{s.invalidRecords} + s.duplicateFailures + s.unknownTypes +
            s.attributeFailures + s.unsupportedObjects + s.identityFailures == s.uncertain &&
        (s.unknownTypes || (!s.firstTypeError && !s.unknownDevice)) &&
        (s.attributeFailures || !s.attributeDevice) && (s.identityFailures || !s.identityDevice) &&
        (s.identityFailures != 0) == (s.firstIdentityError != 0) &&
        (s.attributeFailures ? s.firstAttributeError != 0 : s.firstAttributeError == 0) &&
        s.mixedAttributeErrors <= 1u && (!s.mixedAttributeErrors || s.attributeFailures >= 2) &&
        denied <= s.attributeFailures &&
        (s.mixedAttributeErrors ? (denied < s.attributeFailures &&
             (s.firstAttributeError != ERROR_ACCESS_DENIED || denied != 0)) :
             denied == (s.firstAttributeError == ERROR_ACCESS_DENIED ? s.attributeFailures : 0u));
}
// Other candidate gaps do not invalidate a verified single slot.
constexpr bool D4ScopedSelectionReady(const ScopedHolderObservation& s) noexcept {
    return ValidScopedHolderObservation(s, true) && !s.limited() && !s.invalidRecords &&
        s.matches == 1 && s.sameObjectMatches == 1 && !s.objectRecheckFailed;
}
struct D3ReviewResult {
    D3ReviewStatus status = D3ReviewStatus::Unavailable;
    DWORD error = ERROR_GEN_FAILURE;
    ULONGLONG observedAt = 0;
    ScopedHolderObservation scope{};
};
enum class D4ReviewStatus : uint32_t {
    Unavailable, Eligible, NoHandle, AmbiguousHandles, Uncertain,
    FileChanged, ProcessChanged, Excluded, ContextUnsupported, RoleUnavailable, AccessDenied,
    Canceled, TimedOut, ActionAccessDenied
};
// A local, read-only duplicate held from the pre-confirmation review through
// the single D4 attempt. It binds the user's confirmation to one kernel object.
// consumed_ is set after the attempt so a reused reference cannot close twice.
struct D4RetainedObject {
    HANDLE value = nullptr;
    bool consumed_ = false;
    explicit D4RetainedObject(HANDLE handle) noexcept : value(handle) {}
    ~D4RetainedObject() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    D4RetainedObject(const D4RetainedObject&) = delete;
    D4RetainedObject& operator=(const D4RetainedObject&) = delete;
    bool tryConsume() noexcept {
        if (consumed_ || !value || value == INVALID_HANDLE_VALUE) return false;
        consumed_ = true;
        return true;
    }
};
enum class D4ReviewStage : uint32_t { None, InitialReview, Process, Duplicate, RetainedFile, Recheck, Retain };
struct D4ReviewResult {
    D4ReviewStatus status = D4ReviewStatus::Unavailable;
    DWORD error = ERROR_GEN_FAILURE;
    ULONGLONG observedAt = 0;
    uintptr_t slot = 0;
    ScopedHolderObservation scope{};
    std::shared_ptr<D4RetainedObject> retained;
    D4ReviewStage stage = D4ReviewStage::None;
    bool operator==(const D4ReviewResult&) const = default;
};
enum class D4CloseStatus : uint32_t {
    Refused, Canceled, ActionAccessDeniedBeforeClose, RequestFailedUncertain,
    ClosedExpected, ClosedObjectMismatch, ClosedUnconfirmed
};
enum class D4SlotAfter : uint32_t { NotObserved, Absent, ExpectedPresent, DifferentObject, Unknown };
struct D4CloseResult {
    D4CloseStatus status = D4CloseStatus::Refused;
    DWORD error = ERROR_GEN_FAILURE;
    uint32_t sourceCloseCalls = 0;
    bool apiSuccess = false;
    DWORD apiError = 0;
    bool returnedExpectedObject = false;
    bool returnedDifferentObject = false;
    D4SlotAfter slotAfter = D4SlotAfter::NotObserved;
    bool operator==(const D4CloseResult&) const = default;
};
int RunD3ReviewWorker(const std::wstring& filename, std::wstring_view identity, std::wstring_view process,
                      const std::wstring& expectedImage = {});
// Internal read-only attribute worker; never takes process-operation rights.
int RunD3FinalFileWorker(const std::wstring& filename, std::wstring_view identity, bool elevated = false);
// Read-only worker inspecting only an inherited local reference.
int RunD4RetainedFileWorker(std::wstring_view identity, bool elevated = false);
std::wstring D4ElevationOrigin();
bool ValidateD4ElevationOrigin(std::wstring_view encoded);
D3ReviewResult RunIsolatedD4RetainedFileReview(HANDLE retained, const TargetIdentity& expected,
    const volatile LONG* cancellation, bool elevated = false);
int RunD4PreflightWorker(const std::wstring& filename, std::wstring_view identity,
                         std::wstring_view process, const std::wstring& expectedImage,
                         std::wstring_view expectedSlot, bool retainedInput, bool elevated = false);
D4ReviewResult RunIsolatedD4Preflight(const std::wstring& filename, const D4Selection& selection,
    const std::wstring& expectedImage, const volatile LONG* cancellation, std::wstring_view origin = {});
D4CloseResult RunConfirmedD4Close(const std::wstring& filename, const D4Selection& selection,
    const std::wstring& expectedImage, std::shared_ptr<D4RetainedObject> confirmedObject,
    bool sessionOptIn, ULONGLONG confirmedFrom,
    const volatile LONG* cancellation, std::wstring_view origin = {});
D3ReviewResult RunIsolatedD3Preflight(const std::wstring& filename, const D3Selection& selection,
                                     const std::wstring& expectedImage, const volatile LONG* cancellation);
D3ReviewResult RunConfirmedD3Close(const std::wstring& filename, const D3Selection& selection,
                                  const std::wstring& expectedImage, ULONGLONG confirmedFrom,
                                  const volatile LONG* cancellation);
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
// Only the test harness calls this with its retained CreateProcess reference.
bool D4ExclusionFixture(HANDLE pinned, HANDLE same, HANDLE other, const TargetIdentity& selected) noexcept;
bool D4DeviceFixture(HANDLE pinned, HANDLE same, HANDLE other, HANDLE pipe) noexcept;
bool D4SameRetainedObjectForTest(HANDLE first, HANDLE second) noexcept;
D3ReviewResult RunOwnedD3CloseFixture(HANDLE owned, const std::wstring& filename,
                                    const D3Selection& selection, const std::wstring& expectedImage,
                                    const volatile LONG* cancellation,
                                    ULONGLONG confirmedFrom = GetTickCount64(),
                                    bool (*beforeFinalFile)(void*) = nullptr, void* fixtureContext = nullptr);
D4CloseResult RunOwnedD4CloseFixture(HANDLE owned, const std::wstring& filename,
    const D4Selection& selection, std::shared_ptr<D4RetainedObject> confirmedObject,
    const std::wstring& expectedImage,
    const volatile LONG* cancellation, ULONGLONG confirmedFrom = GetTickCount64(),
    bool (*beforeClose)(void*) = nullptr, void* fixtureContext = nullptr,
    HANDLE destinationOverride = nullptr);
#endif
D3ReviewResult RunIsolatedD3Review(const std::wstring& filename, const D3Selection& selection,
                                  const volatile LONG* cancellation);
} // namespace lockpeek
