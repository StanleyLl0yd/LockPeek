#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "scanner.h"
#include "scan_progress.h"
#include "mapping_wire.h"
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
#include "../tests/ipc_mutation.h"
#include <cstdio>
#endif
#include <mutex>
#include <type_traits>
#include "folder_diagnostics.h"
#include "diagnostics.h"
#include "settings.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <winsvc.h>
#include <winioctl.h>
#include <winternl.h>
#include <cstring>
#include <deque>
#include <exception>
#include <thread>
#include <cwchar>
#include <cwctype>
#include <limits>
#include <memory>
#include <new>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace lockpeek {
namespace {
class Handle {
    HANDLE h_ = nullptr;
public:
    Handle() noexcept : h_(nullptr) {}
    explicit Handle(HANDLE h) noexcept : h_(h) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& o) noexcept : h_(o.release()) {}
    Handle& operator=(Handle&& o) noexcept { if (this != &o) reset(o.release()); return *this; }
    HANDLE get() const noexcept { return h_; }
    bool valid() const noexcept { return h_ && h_ != INVALID_HANDLE_VALUE; }
    HANDLE release() noexcept { auto h = h_; h_ = nullptr; return h; }
    void reset(HANDLE next = nullptr) noexcept { if (valid()) CloseHandle(h_); h_ = next; }
};

class ServiceHandle {
    SC_HANDLE h_ = nullptr;
public:
    explicit ServiceHandle(SC_HANDLE h) noexcept : h_(h) {}
    ~ServiceHandle() { if (h_) CloseServiceHandle(h_); }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
};

// These layouts are intentionally private: SystemExtendedHandleInformation is
// not a documented stable Win32 contract. Never dereference Object.
struct NtHandle {
    void* object;
    ULONG_PTR pid;
    ULONG_PTR handle;
    ULONG access;
    USHORT creatorBackTraceIndex;
    USHORT typeIndex;
    ULONG attributes;
    ULONG reserved;
};
struct NtHandleHeader { ULONG_PTR count; ULONG_PTR reserved; };
static_assert(sizeof(NtHandle) == 40 && sizeof(NtHandleHeader) == 16,
              "This scanner supports 64-bit Windows only");
using QuerySystemInfo = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using NtStatusToDos = ULONG(NTAPI*)(LONG);
constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr LONG kLengthMismatch = static_cast<LONG>(0xC0000004u);
constexpr LONG kBufferTooSmall = static_cast<LONG>(0xC0000023u);
constexpr size_t kMaxSnapshot = 128u * 1024u * 1024u;
// Leave time for the worker to confirm matches and send a complete IPC reply
// before the parent watchdog fires on machines with many file handles.
constexpr ULONGLONG kInternalDeadlineMs = 22000;

// The high privilege is scoped to this short-lived isolated worker only.
// A successful AdjustTokenPrivileges call is not sufficient; the resulting
// token must actually contain the enabled privilege.
class ScopedDebugPrivilege {
    Handle token_;
    TOKEN_PRIVILEGES previous_{};
    bool restore_ = false;
public:
    DebugPrivilegeStatus status = DebugPrivilegeStatus::Failed;
    DWORD error = ERROR_SUCCESS;

    ScopedDebugPrivilege(bool noDebug = false) {
        HANDLE raw = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | (noDebug ? 0 : TOKEN_ADJUST_PRIVILEGES), &raw)) {
            error = GetLastError(); return;
        }
        token_.reset(raw);
        TOKEN_ELEVATION elevated{};
        DWORD used = 0;
        if (!GetTokenInformation(token_.get(), TokenElevation, &elevated, sizeof(elevated), &used)) {
            error = GetLastError(); if (!error) error = ERROR_GEN_FAILURE; return;
        }
        if (used != sizeof(elevated)) { error = ERROR_INVALID_DATA; return; }
        if (!elevated.TokenIsElevated) {
            status = DebugPrivilegeStatus::NotElevated;
            return;
        }
        LUID luid{};
        if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
            error = GetLastError(); return;
        }
        if (noDebug) {
            alignas(TOKEN_PRIVILEGES) std::array<std::byte, 4096> privileges{};
            DWORD privilegeBytes = 0, count = 0;
            constexpr size_t offset = offsetof(TOKEN_PRIVILEGES, Privileges);
            if (!GetTokenInformation(token_.get(), TokenPrivileges, privileges.data(),
                    static_cast<DWORD>(privileges.size()), &privilegeBytes) ||
                privilegeBytes < offset || privilegeBytes > privileges.size()) {
                error = ERROR_INVALID_DATA; return;
            }
            std::memcpy(&count, privileges.data(), sizeof(count));
            if (count > (privilegeBytes - offset) / sizeof(LUID_AND_ATTRIBUTES)) {
                error = ERROR_INVALID_DATA; return;
            }
            for (DWORD i = 0; i < count; ++i) {
                LUID_AND_ATTRIBUTES entry{};
                std::memcpy(&entry, privileges.data() + offset + i * sizeof(entry), sizeof(entry));
                if (entry.Luid.LowPart == luid.LowPart && entry.Luid.HighPart == luid.HighPart &&
                    (entry.Attributes & SE_PRIVILEGE_ENABLED)) {
                    error = ERROR_ACCESS_DENIED; return;
                }
            }
            status = DebugPrivilegeStatus::DisabledForAction;
            return;
        }
        TOKEN_PRIVILEGES requested{};
        requested.PrivilegeCount = 1;
        requested.Privileges[0].Luid = luid;
        requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        DWORD previousBytes = sizeof(previous_);
        SetLastError(ERROR_SUCCESS);
        const BOOL changed = AdjustTokenPrivileges(token_.get(), FALSE, &requested,
                                                  sizeof(previous_), &previous_, &previousBytes);
        const DWORD adjustError = GetLastError();
        if (!changed || adjustError != ERROR_SUCCESS) {
            status = adjustError == ERROR_NOT_ALL_ASSIGNED ?
                DebugPrivilegeStatus::NotAssigned : DebugPrivilegeStatus::Failed;
            error = adjustError ? adjustError : ERROR_GEN_FAILURE;
            return;
        }
        restore_ = previous_.PrivilegeCount != 0;
        DWORD bytes = 0;
        GetTokenInformation(token_.get(), TokenPrivileges, nullptr, 0, &bytes);
        if (!bytes || bytes > 65536) { error = ERROR_INVALID_DATA; return; }
        std::vector<std::byte> data(bytes);
        if (!GetTokenInformation(token_.get(), TokenPrivileges, data.data(), bytes, &bytes)) {
            error = GetLastError(); return;
        }
        const auto* info = reinterpret_cast<const TOKEN_PRIVILEGES*>(data.data());
        for (DWORD i = 0; i < info->PrivilegeCount; ++i) {
            if (info->Privileges[i].Luid.LowPart == luid.LowPart &&
                info->Privileges[i].Luid.HighPart == luid.HighPart &&
                (info->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)) {
                status = DebugPrivilegeStatus::Enabled;
                return;
            }
        }
        error = ERROR_NOT_ALL_ASSIGNED;
        status = DebugPrivilegeStatus::NotAssigned;
    }
    ~ScopedDebugPrivilege() {
        if (restore_) AdjustTokenPrivileges(token_.get(), FALSE, &previous_, 0, nullptr, nullptr);
    }
    ScopedDebugPrivilege(const ScopedDebugPrivilege&) = delete;
    ScopedDebugPrivilege& operator=(const ScopedDebugPrivilege&) = delete;
};

std::wstring ModuleName() {
    std::wstring s(32768, L'\0');
    DWORD count = GetModuleFileNameW(nullptr, s.data(), static_cast<DWORD>(s.size()));
    if (count == 0 || count >= s.size()) return {};
    s.resize(count);
    return s;
}

DWORD ToWin32(LONG status) {
    auto* ntdll = GetModuleHandleW(L"ntdll.dll");
    auto* f = ntdll ? reinterpret_cast<NtStatusToDos>(GetProcAddress(ntdll, "RtlNtStatusToDosError")) : nullptr;
    return f ? f(status) : ERROR_INVALID_FUNCTION;
}

struct Snapshot {
    std::vector<std::byte> storage;
    const NtHandle* handles = nullptr;
    size_t count = 0;
    LONG status = 0;
};

bool TakeSnapshot(Snapshot& snapshot) {
    auto* ntdll = GetModuleHandleW(L"ntdll.dll");
    auto* query = ntdll ? reinterpret_cast<QuerySystemInfo>(GetProcAddress(ntdll, "NtQuerySystemInformation")) : nullptr;
    if (!query) { snapshot.status = static_cast<LONG>(0xC0000002u); return false; }
    size_t capacity = 1u << 20;
    for (int retry = 0; retry < 12 && capacity <= kMaxSnapshot; ++retry) {
        snapshot.storage.resize(capacity);
        ULONG wanted = 0;
        snapshot.status = query(kSystemExtendedHandleInformation, snapshot.storage.data(),
                                static_cast<ULONG>(capacity), &wanted);
        if (snapshot.status == 0) {
            size_t count = 0;
            // Validate only the bytes the native query reports as written, not the allocation.
            if (!ValidateExtendedHandleBuffer(snapshot.storage.data(), capacity, wanted, count)) {
                snapshot.status = static_cast<LONG>(0xC000000Du);
                return false;
            }
            snapshot.count = count;
            snapshot.handles = reinterpret_cast<const NtHandle*>(snapshot.storage.data() + sizeof(NtHandleHeader));
            return true;
        }
        // Treat even nonzero warning statuses as unsupported: do not parse a
        // potentially partial native table as a complete successful result.
        if (snapshot.status != kLengthMismatch && snapshot.status != kBufferTooSmall) return false;
        size_t required = wanted > capacity ? static_cast<size_t>(wanted) : capacity + 1;
        if (required > kMaxSnapshot) return false;
        // A changing system table may keep increasing: leave room for growth.
        capacity = std::max(capacity * 2, required + required / 4);
    }
    return false;
}

std::wstring FinalPath(HANDLE h) {
    // Called ONLY inside the disposable worker process. Filesystem filter
    // drivers can stall this call indefinitely; the parent owns a watchdog.
    DWORD size = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED);
    if (!size || size > 32767) return {};
    std::wstring value(size + 1, L'\0');
    DWORD read = GetFinalPathNameByHandleW(h, value.data(), static_cast<DWORD>(value.size()), FILE_NAME_NORMALIZED);
    if (!read || read >= value.size()) return {};
    value.resize(read);
    return value;
}

bool FileIdentity(HANDLE h, FILE_ID_INFO& info) {
    if (!GetFileInformationByHandleEx(h, FileIdInfo, &info, sizeof(info))) return false;
    if (std::none_of(std::begin(info.FileId.Identifier), std::end(info.FileId.Identifier),
                     [](BYTE b) { return b != 0; })) {
        info = {};
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

bool SameIdentity(const FILE_ID_INFO& a, const FILE_ID_INFO& b) {
    return a.VolumeSerialNumber == b.VolumeSerialNumber &&
           std::memcmp(&a.FileId, &b.FileId, sizeof(a.FileId)) == 0;
}

bool SamePath(const std::wstring& a, const std::wstring& b) {
    if (a.empty() || b.empty()) return false;
    // Windows also permits case-sensitive directories; path-only matches are
    // therefore always explicitly marked as heuristic, not definitive.
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

uint64_t CreationTime(HANDLE process) {
    FILETIME c{}, x{}, k{}, u{};
    if (!GetProcessTimes(process, &c, &x, &k, &u)) return 0;
    ULARGE_INTEGER t{};
    t.LowPart = c.dwLowDateTime;
    t.HighPart = c.dwHighDateTime;
    return t.QuadPart;
}

struct Process {
    Handle duplicator;
    Handle identity;
    uint64_t creation = 0;
};
struct Evidence {
    ULONG_PTR pid = 0;
    ULONG_PTR handle = 0;
    void* object = nullptr;
    USHORT type = 0;
    Match match = Match::Path;
    uint64_t creation = 0;
};
struct EvidenceKey {
    ULONG_PTR pid;
    ULONG_PTR handle;
    void* object;
    USHORT type;
    bool operator==(const EvidenceKey&) const = default;
};
struct EvidenceHasher {
    size_t operator()(const EvidenceKey& k) const noexcept {
        size_t h = std::hash<ULONG_PTR>{}(k.pid);
        h ^= std::hash<ULONG_PTR>{}(k.handle) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<void*>{}(k.object) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h ^ k.type;
    }
};

bool ReadAll(HANDLE pipe, void* data, DWORD bytes) {
    auto* at = static_cast<std::byte*>(data);
    DWORD total = 0;
    while (total < bytes) {
        DWORD chunk = 0;
        if (!ReadFile(pipe, at + total, bytes - total, &chunk, nullptr) || !chunk) return false;
        total += chunk;
    }
    return true;
}

bool WriteAll(HANDLE pipe, const void* data, DWORD bytes) {
    const auto* at = static_cast<const std::byte*>(data);
    DWORD total = 0;
    while (total < bytes) {
        DWORD chunk = 0;
        if (!WriteFile(pipe, at + total, bytes - total, &chunk, nullptr) || !chunk) return false;
        total += chunk;
    }
    return true;
}
} // namespace

bool ValidateExtendedHandleBuffer(const void* data, size_t capacity, size_t bytes, size_t& count) noexcept {
    count = 0;
    if (!data || bytes > capacity || bytes < sizeof(NtHandleHeader)) return false;
    NtHandleHeader hdr{};
    std::memcpy(&hdr, data, sizeof(hdr));
    const size_t available = (bytes - sizeof(NtHandleHeader)) / sizeof(NtHandle);
    if (hdr.count > available) return false;
    count = static_cast<size_t>(hdr.count);
    return true;
}

bool NoMatchingHandlesObserved(const ScanResult& result) noexcept {
    return result.targetIdentityAvailable && result.hits.empty() && result.provisional.empty() &&
           !result.win32Error && !result.ntstatus && !result.timeout && !result.canceled && !result.truncated;
}

bool ValidWire(const WireResult& w) noexcept {
    if (w.magic != kMagic || w.size != sizeof(WireResult) || w.count > kMaxHits) return false;
    if ((w.flags & ~15u) || ((w.flags & 10u) && !(w.flags & 1u))) return false;
    const bool knownId = std::any_of(w.targetFileId.begin(), w.targetFileId.end(),
        [](uint8_t b) { return b != 0; });
    if (knownId != ((w.flags & 4u) != 0) || (!knownId && w.targetVolume)) return false;
    if (w.examinedHandles > w.eligibleHandles || w.cachedNegativeHandles > w.examinedHandles ||
        (w.examinedHandles < w.eligibleHandles && !(w.flags & 8u)) ||
        (w.count && (w.win32Error || w.ntstatus))) return false;
    const uint64_t failedInspection = uint64_t{w.duplicateFailures} + w.unknownFileTypes +
        w.unavailablePaths + w.skippedPathQueries;
    if (failedInspection != w.uninspectable ||
        failedInspection + w.inaccessibleHandleCandidates + w.cachedNegativeHandles + w.count > w.examinedHandles ||
        ((w.uninspectable || w.inaccessibleHandleCandidates) && !(w.flags & 1u)) ||
        (w.skippedPathQueries && (w.flags & 5u) != 5u) ||
        (w.unavailablePaths && (w.flags & 4u)) ||
        w.inaccessible > w.inaccessibleHandleCandidates ||
        ((w.inaccessible == 0) != (w.inaccessibleHandleCandidates == 0))) return false;
    if (w.inaccessible > w.examinedHandles ||
        w.inaccessibleDetailsCount != std::min(w.inaccessible, static_cast<uint32_t>(kMaxInaccessibleDetails))) return false;
    if (w.debugPrivilegeStatus > static_cast<uint32_t>(DebugPrivilegeStatus::DisabledForAction) ||
        w.workersUsed > kElevatedScanWorkers ||
        w.slowestOperationStage > static_cast<uint32_t>(ScanStage::Path)) return false;
    if (w.debugPrivilegeStatus == static_cast<uint32_t>(DebugPrivilegeStatus::Enabled) && w.debugPrivilegeError) return false;
    if ((w.debugPrivilegeStatus == static_cast<uint32_t>(DebugPrivilegeStatus::NotElevated) ||
         w.debugPrivilegeStatus == static_cast<uint32_t>(DebugPrivilegeStatus::DisabledForAction)) && w.debugPrivilegeError) return false;
    if (w.slowestOperationStage == 0 && (w.slowestOperationMs || w.slowestOperationPid)) return false;
    if (w.slowestOperationStage != 0 && !w.slowestOperationPid) return false;
    for (uint32_t i = 0; i < w.inaccessibleDetailsCount; ++i) {
        const auto& entry = w.inaccessibleDetails[i];
        if (!entry.pid || !entry.win32Error) return false;
        for (uint32_t j = 0; j < i; ++j) {
            if (w.inaccessibleDetails[j].pid == entry.pid) return false;
        }
    }
    for (uint32_t i = 0; i < w.count; ++i) {
        const auto& hit = w.hits[i];
        if (!hit.pid || (hit.match != 1 && hit.match != 2) ||
            (!hit.creation && !(w.flags & 1u))) return false;
        if ((hit.match == static_cast<uint32_t>(Match::FileId)) != ((w.flags & 4u) != 0)) return false;
        for (uint32_t j = 0; j < i; ++j) {
            if (w.hits[j].pid == hit.pid && w.hits[j].creation == hit.creation) return false;
        }
    }
    return true;
}

uint32_t EncodeScanFlags(const ScanResult& result) noexcept {
    return (result.partial ? 1u : 0u) | (result.truncated ? 2u : 0u) |
           (result.targetIdentityAvailable ? 4u : 0u) | (result.timeout ? 8u : 0u);
}

void DecodeScanFlags(ScanResult& result, uint32_t flags) noexcept {
    result.partial = (flags & 1u) != 0;
    result.truncated = (flags & 2u) != 0;
    result.targetIdentityAvailable = (flags & 4u) != 0;
    result.timeout = (flags & 8u) != 0;
}

bool IsDefiniteNonDiskType(DWORD fileType) noexcept {
    return fileType == FILE_TYPE_PIPE || fileType == FILE_TYPE_CHAR;
}

bool ShouldFallbackToPath(bool targetIdentityAvailable) noexcept {
    return !targetIdentityAvailable;
}

size_t ScanShardForObject(uintptr_t object, size_t position, size_t workers) noexcept {
    if (!workers) return 0;
    if (!object) return position % workers;
    const uintptr_t mixed = (object >> 5) ^ (object >> 17) ^ (object >> 29);
    return static_cast<size_t>(mixed % workers);
}

// A process with many handles must not exhaust the bounded worker's time
// before smaller processes have a chance to be inspected. Interleave the
// first, second, third, ... eligible file handles of each PID. Use the
// snapshot's first-appearance PID order without any privilege assumptions.
std::vector<size_t> FairHandleOrder(const std::vector<uint32_t>& pids) {
    struct Group {
        std::vector<size_t> positions;
        size_t next = 0;
    };
    std::unordered_map<uint32_t, size_t> groupByPid;
    std::vector<Group> groups;
    for (size_t i = 0; i < pids.size(); ++i) {
        auto [it, added] = groupByPid.try_emplace(pids[i], groups.size());
        if (added) groups.emplace_back();
        groups[it->second].positions.push_back(i);
    }
    std::deque<size_t> pending;
    for (size_t i = 0; i < groups.size(); ++i) pending.push_back(i);
    std::vector<size_t> order;
    order.reserve(pids.size());
    while (!pending.empty()) {
        const size_t index = pending.front();
        pending.pop_front();
        Group& group = groups[index];
        order.push_back(group.positions[group.next++]);
        if (group.next < group.positions.size()) pending.push_back(index);
    }
    return order;
}

std::wstring NormalizePath(const std::wstring& input) {
    if (input.empty() || input.size() >= 32767) return {};
    std::wstring path = input;
    // Do not feed NT namespace paths through GetFullPathNameW as DOS paths.
    if (path.starts_with(L"\\\\?\\UNC\\")) {
        path = L"\\\\" + path.substr(8);
    } else if (path.starts_with(L"\\\\?\\")) {
        // Only ordinary DOS drive paths may safely lose this prefix.
        // Volume GUID, GLOBALROOT and device namespaces are not DOS paths.
        path = path.substr(4);
        if (path.size() < 3) return {};
        const bool driveLetter = (path[0] >= L'A' && path[0] <= L'Z') ||
                                 (path[0] >= L'a' && path[0] <= L'z');
        if (!driveLetter || path[1] != L':' ||
            (path[2] != L'\\' && path[2] != L'/')) return {};
    }
    if (path.starts_with(L"\\??\\") || path.starts_with(L"\\\\.\\")) return {};
    std::wstring absolute(32768, L'\0');
    const DWORD n = GetFullPathNameW(path.c_str(), static_cast<DWORD>(absolute.size()), absolute.data(), nullptr);
    if (!n || n >= absolute.size()) return {};
    absolute.resize(n);
    for (auto& ch : absolute) if (ch == L'/') ch = L'\\';
    return absolute;
}

std::wstring QuoteArgument(const std::wstring& in) {
    // Windows CommandLineToArgvW quoting, including trailing backslashes.
    std::wstring out = L"\"";
    size_t slashes = 0;
    for (wchar_t c : in) {
        if (c == L'\\') { ++slashes; continue; }
        if (c == L'\"') {
            out.append(slashes * 2 + 1, L'\\');
            out.push_back(L'\"');
        } else {
            out.append(slashes, L'\\');
            out.push_back(c);
        }
        slashes = 0;
    }
    out.append(slashes * 2, L'\\');
    out.push_back(L'\"');
    return out;
}

#ifdef LOCKPEEK_UI_REGRESSION_TESTS
static void MaybeProgressFault(DWORD process) {
    wchar_t fault[32]{};
    const DWORD length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", fault,
        static_cast<DWORD>(std::size(fault)));
    if (length && length < std::size(fault)) {
        const std::wstring_view mode(fault);
        wchar_t expected[32]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_PID", expected,
            static_cast<DWORD>(std::size(expected)));
        if (n && n < std::size(expected) && std::to_wstring(process) == expected) {
            if (mode == L"progress-exit") ExitProcess(7);
            if (mode == L"progress-hang") {
                wchar_t eventName[256]{};
                const DWORD eventLength = GetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_READY",
                    eventName, static_cast<DWORD>(std::size(eventName)));
                if (eventLength && eventLength < std::size(eventName)) {
                    const Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName));
                    if (event.valid()) SetEvent(event.get());
                }
                Sleep(60000);
            }
        }
    }
}
#endif

ScanResult ScanHandles(const std::wstring& file, HANDLE progressPipe, bool noDebug) {
    ScanResult result{};
    std::mutex progressMutex;
    std::array<uint32_t, kMaxHits> emitted{};
    size_t emittedCount = 0;
    bool progressFailed = false;
    const auto publish = [&](DWORD process, uint64_t creation, Match match) {
        if (!progressPipe || progressPipe == INVALID_HANDLE_VALUE || !process || !creation) return;
        const std::lock_guard lock(progressMutex);
        if (progressFailed || emittedCount == emitted.size()) return;
        for (size_t i = 0; i < emittedCount; ++i)
            if (emitted[i] == process) return;
        WireScanProgress frame{};
        frame.size = sizeof(frame);
        frame.hit = {process, static_cast<uint32_t>(match), creation};
        if (!WriteAll(progressPipe, &frame, sizeof(frame))) { progressFailed = true; return; }
        emitted[emittedCount++] = process;
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        MaybeProgressFault(process);
#endif
    };
    ScopedDebugPrivilege privilege(noDebug);
    result.debugPrivilegeStatus = privilege.status;
    result.debugPrivilegeError = privilege.error;
    if (noDebug && privilege.status != DebugPrivilegeStatus::DisabledForAction) {
        result.win32Error = privilege.error ? privilege.error : ERROR_ACCESS_DENIED;
        return result;
    }
    const std::wstring targetPath = NormalizePath(file);
    if (targetPath.empty()) { result.win32Error = ERROR_INVALID_NAME; return result; }
    // Extended-length Win32 paths preserve Unicode names past MAX_PATH.
    std::wstring win32Target;
    if (targetPath.starts_with(L"\\\\")) win32Target = L"\\\\?\\UNC\\" + targetPath.substr(2);
    else win32Target = L"\\\\?\\" + targetPath;
    DWORD attributes = GetFileAttributesW(win32Target.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND || error == ERROR_INVALID_NAME) {
            result.win32Error = error;
            return result;
        }
        result.partial = true;
    } else if (attributes & FILE_ATTRIBUTE_DIRECTORY) {
        result.win32Error = ERROR_DIRECTORY;
        return result;
    } else if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        // Do not silently switch the inspected object to a symlink target.
        result.win32Error = ERROR_NOT_SUPPORTED;
        return result;
    }

    Handle target(CreateFileW(win32Target.c_str(), FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (target.valid()) {
        // Validate the actual opened object, not just earlier path attributes.
        // OPEN_REPARSE_POINT prevents following a changed final component.
        if (GetFileType(target.get()) != FILE_TYPE_DISK) {
            result.win32Error = ERROR_NOT_SUPPORTED;
            return result;
        }
        FILE_ATTRIBUTE_TAG_INFO opened{};
        if (!GetFileInformationByHandleEx(target.get(), FileAttributeTagInfo, &opened, sizeof(opened))) {
            const DWORD error = GetLastError();
            result.win32Error = error ? error : ERROR_GEN_FAILURE;
            result.partial = true;
            return result;
        }
        if (opened.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            result.win32Error = ERROR_DIRECTORY;
            return result;
        }
        if (opened.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            result.win32Error = ERROR_NOT_SUPPORTED;
            return result;
        }
    }
    FILE_ID_INFO targetId{};
    const bool hasId = target.valid() && FileIdentity(target.get(), targetId);
    result.targetIdentityAvailable = hasId;
    if (hasId) {
        result.targetVolume = targetId.VolumeSerialNumber;
        static_assert(sizeof(targetId.FileId.Identifier) == 16);
        std::memcpy(result.targetFileId.data(), targetId.FileId.Identifier, 16);
    }
    if (!hasId) result.partial = true;
    std::wstring physicalTarget = target.valid() ? NormalizePath(FinalPath(target.get())) : std::wstring{};
    if (physicalTarget.empty()) physicalTarget = targetPath;

    // Determine the current boot's FILE ObjectTypeIndex from a known file
    // handle in our own process. Never hardcode an index from another boot.
    Handle exemplar(CreateFileW(ModuleName().c_str(), FILE_READ_ATTRIBUTES,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!exemplar.valid()) { result.win32Error = GetLastError(); return result; }
    Snapshot snapshot;
    if (!TakeSnapshot(snapshot)) {
        result.ntstatus = static_cast<uint32_t>(snapshot.status);
        result.win32Error = ToWin32(snapshot.status);
        return result;
    }
    USHORT fileType = 0;
    const auto pid = static_cast<ULONG_PTR>(GetCurrentProcessId());
    const auto refHandle = reinterpret_cast<ULONG_PTR>(exemplar.get());
    for (size_t i = 0; i < snapshot.count; ++i) {
        const auto& h = snapshot.handles[i];
        if (h.pid == pid && h.handle == refHandle) { fileType = h.typeIndex; break; }
    }
    if (!fileType) { result.win32Error = ERROR_NOT_SUPPORTED; return result; }

    // All work on independent file objects is parallelizable. Every handle
    // sharing a FILE_OBJECT pointer goes to the same bounded worker, so the
    // proven-positive/negative caches remain sound without shared locks.
    // Non-elevated scans stay single-threaded to preserve their fast baseline.
    struct ScanScratch {
        std::unordered_map<ULONG_PTR, Process> processes;
        std::vector<Evidence> possible;
        std::unordered_set<ULONG_PTR> inaccessiblePids;
        std::vector<InaccessibleProcess> inaccessibleDetails;
        std::unordered_map<void*, Match> positiveObjects;
        std::unordered_set<void*> negativeObjects;
        uint32_t examined = 0;
        uint32_t cachedNegative = 0;
        uint32_t uninspectable = 0;
        uint32_t skippedPathQueries = 0;
        uint32_t inaccessibleHandleCandidates = 0;
        uint32_t duplicateFailures = 0;
        uint32_t unknownFileTypes = 0;
        uint32_t unavailablePaths = 0;
        uint32_t slowestMs = 0;
        uint32_t slowestPid = 0;
        ScanStage slowestStage = ScanStage::None;
        bool partial = false;
        bool timeout = false;
    };
    const ULONGLONG started = GetTickCount64();
    std::vector<size_t> eligible;
    std::vector<uint32_t> eligiblePids;
    for (size_t i = 0; i < snapshot.count; ++i) {
        const auto& h = snapshot.handles[i];
        if (h.typeIndex != fileType || h.pid == pid || h.pid == 0 || h.pid > UINT32_MAX) continue;
        eligible.push_back(i);
        eligiblePids.push_back(static_cast<uint32_t>(h.pid));
    }
    result.eligibleHandles = static_cast<uint32_t>(eligible.size());
    const auto order = FairHandleOrder(eligiblePids);
    const unsigned workers = (privilege.status == DebugPrivilegeStatus::NotElevated || order.empty()) ?
        1u : std::min<unsigned>(kElevatedScanWorkers, static_cast<unsigned>(order.size()));
    result.workersUsed = workers;
    std::array<ScanScratch, kElevatedScanWorkers> scratch;
    std::array<std::exception_ptr, kElevatedScanWorkers> failures{};
    std::atomic<bool> timedOut{false};
    auto runShard = [&](unsigned shard) {
        try {
            auto& part = scratch[shard];
            auto recordTime = [&](DWORD targetPid, ScanStage stage, ULONGLONG begun) {
                const auto ms = static_cast<uint32_t>(GetTickCount64() - begun);
                if (ms > part.slowestMs) {
                    part.slowestMs = ms;
                    part.slowestPid = targetPid;
                    part.slowestStage = stage;
                }
            };
            for (size_t position : order) {
                const auto& h = snapshot.handles[eligible[position]];
                if (ScanShardForObject(reinterpret_cast<uintptr_t>(h.object), position, workers) != shard) continue;
                if (timedOut.load(std::memory_order_relaxed) ||
                    GetTickCount64() - started >= kInternalDeadlineMs) {
                    part.timeout = true;
                    timedOut.store(true, std::memory_order_relaxed);
                    break;
                }
                ++part.examined;
                const DWORD targetPid = static_cast<DWORD>(h.pid);
                auto [it, inserted] = part.processes.try_emplace(h.pid);
                if (inserted) {
                    const auto begun = GetTickCount64();
                    HANDLE duplicateAccess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, targetPid);
                    const DWORD duplicateError = duplicateAccess ? ERROR_SUCCESS : GetLastError();
                    it->second.duplicator.reset(duplicateAccess);
                    it->second.identity.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, targetPid));
                    if (it->second.identity.valid()) it->second.creation = CreationTime(it->second.identity.get());
                    recordTime(targetPid, ScanStage::OpenProcess, begun);
                    if (!it->second.duplicator.valid()) {
                        if (part.inaccessiblePids.insert(h.pid).second &&
                            part.inaccessibleDetails.size() < kMaxInaccessibleDetails) {
                            part.inaccessibleDetails.push_back({targetPid,
                                duplicateError ? duplicateError : ERROR_GEN_FAILURE, it->second.creation, {}});
                        }
                        part.partial = true;
                    }
                }
                if (!it->second.duplicator.valid()) {
                    ++part.inaccessibleHandleCandidates;
                    continue;
                }
                if (h.object && part.negativeObjects.contains(h.object)) {
                    ++part.cachedNegative;
                    continue;
                }
                if (h.object) {
                    const auto known = part.positiveObjects.find(h.object);
                    if (known != part.positiveObjects.end()) {
                        part.possible.push_back({h.pid, h.handle, h.object, h.typeIndex,
                                                 known->second, it->second.creation});
                        continue;
                    }
                }
                HANDLE raw = nullptr;
                const auto duplicateStarted = GetTickCount64();
                const BOOL copied = DuplicateHandle(it->second.duplicator.get(),
                    reinterpret_cast<HANDLE>(h.handle), GetCurrentProcess(), &raw,
                    0, FALSE, DUPLICATE_SAME_ACCESS);
                recordTime(targetPid, ScanStage::Duplicate, duplicateStarted);
                if (!copied) {
                    ++part.duplicateFailures;
                    ++part.uninspectable;
                    part.partial = true;
                    continue;
                }
                Handle duplicated(raw);
                const auto typeStarted = GetTickCount64();
                const DWORD kind = GetFileType(duplicated.get());
                recordTime(targetPid, ScanStage::FileType, typeStarted);
                if (kind != FILE_TYPE_DISK) {
                    if (h.object && IsDefiniteNonDiskType(kind)) part.negativeObjects.insert(h.object);
                    if (!IsDefiniteNonDiskType(kind)) {
                        ++part.unknownFileTypes;
                        ++part.uninspectable;
                        part.partial = true;
                    }
                    continue;
                }
                Match match = Match::Path;
                bool matched = false;
                FILE_ID_INFO candidate{};
                bool idAvailable = false;
                if (hasId) {
                    const auto idStarted = GetTickCount64();
                    idAvailable = FileIdentity(duplicated.get(), candidate);
                    recordTime(targetPid, ScanStage::FileId, idStarted);
                }
                if (idAvailable) {
                    matched = SameIdentity(targetId, candidate);
                    match = Match::FileId;
                    if (!matched && h.object) part.negativeObjects.insert(h.object);
                } else if (ShouldFallbackToPath(hasId)) {
                    const auto pathStarted = GetTickCount64();
                    const std::wstring actual = NormalizePath(FinalPath(duplicated.get()));
                    recordTime(targetPid, ScanStage::Path, pathStarted);
                    if (!actual.empty()) matched = SamePath(actual, physicalTarget) || SamePath(actual, targetPath);
                    else { ++part.unavailablePaths; ++part.uninspectable; part.partial = true; }
                } else {
                    ++part.skippedPathQueries;
                    ++part.uninspectable;
                    part.partial = true;
                }
                if (matched) {
                    publish(targetPid, it->second.creation, match);
                    if (!h.object) part.partial = true;
                    else part.positiveObjects[h.object] = match;
                    part.possible.push_back({h.pid, h.handle, h.object, h.typeIndex, match,
                                             it->second.creation});
                }
            }
        } catch (...) {
            failures[shard] = std::current_exception();
        }
    };
    // std::jthread joins even if another worker cannot be created. The outer
    // parent watchdog may still terminate the entire isolated worker on a
    // hung filesystem driver; it never terminates a discovered process.
    std::vector<std::jthread> threads;
    threads.reserve(workers - 1);
    for (unsigned i = 1; i < workers; ++i) threads.emplace_back(runShard, i);
    runShard(0);
    for (auto& thread : threads) thread.join();
    for (unsigned i = 0; i < workers; ++i) if (failures[i]) std::rethrow_exception(failures[i]);
    std::vector<Evidence> possible;
    bool hasPossible = false;
    std::unordered_set<ULONG_PTR> inaccessiblePids;
    for (unsigned i = 0; i < workers; ++i) {
        auto& part = scratch[i];
        result.examinedHandles += part.examined;
        result.cachedNegativeHandles += part.cachedNegative;
        result.uninspectable += part.uninspectable;
        result.skippedPathQueries += part.skippedPathQueries;
        result.inaccessibleHandleCandidates += part.inaccessibleHandleCandidates;
        result.duplicateFailures += part.duplicateFailures;
        result.unknownFileTypes += part.unknownFileTypes;
        result.unavailablePaths += part.unavailablePaths;
        result.partial = result.partial || part.partial;
        result.timeout = result.timeout || part.timeout;
        if (part.slowestMs > result.slowestOperationMs) {
            result.slowestOperationMs = part.slowestMs;
            result.slowestOperationPid = part.slowestPid;
            result.slowestOperationStage = part.slowestStage;
        }
        for (const auto& entry : part.inaccessibleDetails) {
            if (inaccessiblePids.insert(entry.pid).second &&
                result.inaccessibleProcesses.size() < kMaxInaccessibleDetails) {
                result.inaccessibleProcesses.push_back(entry);
            }
        }
        // Keep the total even when the individual diagnostic list is capped.
        inaccessiblePids.insert(part.inaccessiblePids.begin(), part.inaccessiblePids.end());
        hasPossible = hasPossible || !part.possible.empty();
    }
    result.inaccessible = static_cast<uint32_t>(inaccessiblePids.size());
    if (result.examinedHandles < result.eligibleHandles) {
        result.partial = true;
        result.timeout = true;
    }
    // Re-check handle + kernel object identity against a fresh snapshot to
    // reject stale snapshot entries and reused handle values. A pinned process
    // handle additionally prevents its PID being silently recycled.
    Snapshot confirm;
    if (hasPossible) {
        bool confirmed = false;
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        wchar_t fault[32]{};
        const DWORD length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", fault,
            static_cast<DWORD>(std::size(fault)));
        if (length && length < std::size(fault) && std::wstring_view(fault) == L"confirm-fail")
            confirm.status = static_cast<LONG>(0xC0000001u);
        else
#endif
            confirmed = TakeSnapshot(confirm);
        if (confirmed) {
            std::unordered_set<EvidenceKey, EvidenceHasher> wanted, fresh;
            for (unsigned i = 0; i < workers; ++i)
                for (const auto& e : scratch[i].possible)
                    wanted.insert({e.pid, e.handle, e.object, e.type});
            for (size_t i = 0; i < confirm.count; ++i) {
                const auto& h = confirm.handles[i];
                if (h.typeIndex != fileType) continue;
                const EvidenceKey key{h.pid, h.handle, h.object, h.typeIndex};
                if (wanted.contains(key)) fresh.insert(key);
            }
            for (unsigned i = 0; i < workers; ++i) {
                const auto& part = scratch[i];
                for (const auto& e : part.possible) {
                    if (!fresh.contains({e.pid, e.handle, e.object, e.type})) {
                        result.partial = true;
                        continue;
                    }
                    // Ordinary snapshots may redact object pointers. A
                    // fresh slot alone is then insufficient: re-observe
                    // the target through the original retained process.
                    if (!e.object) {
                        result.partial = true;
                        if (GetTickCount64() - started >= kInternalDeadlineMs) {
                            result.timeout = true;
                            continue;
                        }
                        const auto it = part.processes.find(e.pid);
                        HANDLE raw = nullptr;
                        if (it == part.processes.end() || !it->second.duplicator.valid() ||
                            !DuplicateHandle(it->second.duplicator.get(), reinterpret_cast<HANDLE>(e.handle),
                                GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS)) continue;
                        const Handle copy(raw);
                        if (GetFileType(copy.get()) != FILE_TYPE_DISK) continue;
                        if (e.match == Match::FileId) {
                            FILE_ID_INFO id{};
                            if (!hasId || !FileIdentity(copy.get(), id) || !SameIdentity(id, targetId)) continue;
                        } else {
                            if (hasId) continue;
                            const auto actual = NormalizePath(FinalPath(copy.get()));
                            if (!SamePath(actual, physicalTarget) && !SamePath(actual, targetPath)) continue;
                        }
                    }
                    possible.push_back(e);
                }
            }
        } else {
            // Do not publish the initial candidates as current holders.
            // This is a failed observation, never successful absence.
            result.partial = true;
            result.ntstatus = static_cast<uint32_t>(confirm.status);
            result.win32Error = ToWin32(confirm.status);
            if (!result.win32Error) result.win32Error = ERROR_GEN_FAILURE;
        }
    }
    // Deduplicate multiple handles owned by one process. Prefer file ID
    // evidence over path heuristics and preserve the process creation time.
    for (const auto& e : possible) {
        if (e.pid > UINT32_MAX) continue;
        const auto p = static_cast<DWORD>(e.pid);
        auto it = std::find_if(result.hits.begin(), result.hits.end(),
                               [p, &e](const Hit& h) { return h.pid == p && h.creation == e.creation; });
        if (it != result.hits.end()) {
            if (e.match == Match::FileId) it->match = Match::FileId;
        } else if (result.hits.size() < kMaxHits) {
            result.hits.push_back({p, e.creation, e.match, {}});
        } else {
            result.truncated = true;
            result.partial = true;
        }
    }
    // A PID is not a stable process identity. Missing creation time is
    // evidence of a limitation, even when the file-object match succeeded.
    for (const auto& hit : result.hits) {
        if (!hit.creation) { result.partial = true; break; }
    }
    result.elapsedMs = static_cast<uint32_t>(GetTickCount64() - started);
    return result;
}

namespace {
constexpr DWORD kAllFileShares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

bool UsableIdentity(const TargetIdentity& id) noexcept {
    return std::any_of(id.fileId.begin(), id.fileId.end(), [](uint8_t b) { return b != 0; });
}
TargetIdentity IdentityValue(const FILE_ID_INFO& id) noexcept {
    TargetIdentity result{};
    result.volume = id.VolumeSerialNumber;
    std::memcpy(result.fileId.data(), id.FileId.Identifier, result.fileId.size());
    return result;
}
std::wstring EncodeIdentity(const TargetIdentity& id) {
    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring encoded;
    encoded.reserve(48);
    for (int shift = 60; shift >= 0; shift -= 4)
        encoded.push_back(hex[(id.volume >> shift) & 15u]);
    for (const auto b : id.fileId) {
        encoded.push_back(hex[b >> 4]);
        encoded.push_back(hex[b & 15u]);
    }
    return encoded;
}
bool ParseIdentity(std::wstring_view encoded, TargetIdentity& id) noexcept {
    id = {};
    if (encoded.size() != 48) return false;
    TargetIdentity parsed{};
    for (size_t i = 0; i < encoded.size(); ++i) {
        const wchar_t c = encoded[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
        const auto digit = static_cast<uint8_t>(c <= L'9' ? c - L'0' : c - L'a' + 10);
        if (i < 16) parsed.volume = (parsed.volume << 4) | digit;
        else {
            auto& byte = parsed.fileId[(i - 16) / 2];
            byte = static_cast<uint8_t>((byte << 4) | digit);
        }
    }
    if (!UsableIdentity(parsed)) return false;
    id = parsed;
    return true;
}
bool MissingPath(DWORD error) noexcept {
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}
WireDeleteProbe ProbeReply(DeleteProbeStatus status, DWORD error, TargetIdentity id = {}) noexcept {
    WireDeleteProbe wire{};
    wire.size = sizeof(wire);
    wire.status = static_cast<uint32_t>(status);
    wire.error = error;
    wire.verified = id;
    return wire;
}
WireDeleteProbe PreflightError(DWORD error) noexcept {
    return ProbeReply(MissingPath(error) ? DeleteProbeStatus::Missing : DeleteProbeStatus::PreflightFailed,
                      error ? error : ERROR_GEN_FAILURE);
}
DWORD CheckProbePath(const std::wstring& path) {
    // Refuse device/UNC/ADS/relative paths, long paths, directories and known
    // reparse points (including ancestors). These checks cannot freeze a path.
    if (!RevealPathEligible(path) || GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED)
        return ERROR_NOT_SUPPORTED;
    for (size_t end = path.find(L'\\', 3); ; end = path.find(L'\\', end + 1)) {
        const bool last = end == std::wstring::npos;
        const DWORD attributes = GetFileAttributesW(path.substr(0, end).c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) return GetLastError();
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (last && (attributes & FILE_ATTRIBUTE_DIRECTORY)) ||
            (!last && !(attributes & FILE_ATTRIBUTE_DIRECTORY))) return ERROR_NOT_SUPPORTED;
        if (last) return ERROR_SUCCESS;
    }
}
WireDeleteProbe ValidationFailure(DWORD error) noexcept {
    if (error == ERROR_NOT_SUPPORTED) return ProbeReply(DeleteProbeStatus::Unsupported, error);
    return PreflightError(error);
}
WireDeleteProbe CheckProbeHandle(HANDLE handle, const TargetIdentity& expected) {
    if (GetFileType(handle) != FILE_TYPE_DISK) return ValidationFailure(ERROR_NOT_SUPPORTED);
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes, sizeof(attributes)))
        return ValidationFailure(GetLastError());
    if (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        return ValidationFailure(ERROR_NOT_SUPPORTED);
    FILE_ID_INFO identity{};
    if (!FileIdentity(handle, identity)) return ValidationFailure(GetLastError());
    if (IdentityValue(identity) != expected)
        return ProbeReply(DeleteProbeStatus::Changed, ERROR_FILE_INVALID);
    return ProbeReply(DeleteProbeStatus::Opened, ERROR_SUCCESS, expected);
}
WireDeleteProbe ProbeDeleteAccess(const std::wstring& path, const TargetIdentity& expected) {
    // This worker never enables SeDebugPrivilege (or any other privilege).
    DWORD error = CheckProbePath(path);
    if (error) return ValidationFailure(error);
    Handle pinned(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!pinned.valid()) return PreflightError(GetLastError());
    const auto pinnedCheck = CheckProbeHandle(pinned.get(), expected);
    if (pinnedCheck.error) return pinnedCheck;
    // Resolve the attribute-only pinned handle, never the transient DELETE
    // handle, to avoid a potentially slow name query during DELETE sharing.
    const auto finalPath = NormalizePath(FinalPath(pinned.get()));
    if (finalPath.empty() || !SamePath(path, finalPath)) return ValidationFailure(ERROR_NOT_SUPPORTED);
    error = CheckProbePath(path);
    if (error) return ValidationFailure(error);
    Handle probe(CreateFileW(path.c_str(), DELETE | FILE_READ_ATTRIBUTES, kAllFileShares,
                             nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!probe.valid()) {
        error = GetLastError();
        // No handle: this is only an observation of an attempted path open.
        if (error == ERROR_SHARING_VIOLATION) return ProbeReply(DeleteProbeStatus::SharingViolation, error);
        if (error == ERROR_ACCESS_DENIED) return ProbeReply(DeleteProbeStatus::AccessDenied, error);
        if (MissingPath(error)) return ProbeReply(DeleteProbeStatus::Missing, error);
        return ProbeReply(DeleteProbeStatus::OpenFailed, error ? error : ERROR_GEN_FAILURE);
    }
    const auto verified = CheckProbeHandle(probe.get(), expected);
    probe.reset(); // Release DELETE access before any further path checks or reply.
    if (verified.error) return verified;
    error = CheckProbePath(path);
    if (error) return ValidationFailure(error);
    return ProbeReply(DeleteProbeStatus::Opened, ERROR_SUCCESS, expected);
}
} // namespace

bool ValidDeleteProbeWire(const WireDeleteProbe& w, const TargetIdentity& expected) noexcept {
    if (w.magic != kDeleteProbeMagic || w.size != sizeof(w) || !UsableIdentity(expected)) return false;
    const auto status = static_cast<DeleteProbeStatus>(w.status);
    if (status == DeleteProbeStatus::Opened)
        return w.error == ERROR_SUCCESS && w.verified == expected;
    if (w.verified != TargetIdentity{} || !w.error) return false;
    switch (status) {
    case DeleteProbeStatus::SharingViolation: return w.error == ERROR_SHARING_VIOLATION;
    case DeleteProbeStatus::AccessDenied: return w.error == ERROR_ACCESS_DENIED;
    case DeleteProbeStatus::Missing: return MissingPath(w.error);
    case DeleteProbeStatus::Changed: return w.error == ERROR_FILE_INVALID;
    case DeleteProbeStatus::Unsupported: return w.error == ERROR_NOT_SUPPORTED;
    case DeleteProbeStatus::OpenFailed:
        return !MissingPath(w.error) && w.error != ERROR_SHARING_VIOLATION && w.error != ERROR_ACCESS_DENIED;
    case DeleteProbeStatus::PreflightFailed: return !MissingPath(w.error);
    default: return false;
    }
}

int RunDeleteProbeWorker(const std::wstring& filename, const std::wstring& identity) {
    TargetIdentity expected{};
    if (!ParseIdentity(identity, expected)) return 2;
    WireDeleteProbe out{};
    try {
        out = ProbeDeleteAccess(filename, expected);
    } catch (const std::bad_alloc&) {
        out = PreflightError(ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        out = PreflightError(ERROR_GEN_FAILURE);
    }
    const auto stdoutHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!stdoutHandle || stdoutHandle == INVALID_HANDLE_VALUE) return 3;
    return WriteAll(stdoutHandle, &out, sizeof(out)) ? 0 : 4;
}

namespace {
constexpr uint32_t kD3ReviewMagic = 0x4252444C; // LDRB
constexpr DWORD kD3ReviewDeadlineMs = 8000;
struct WireD3Review {
    uint32_t magic = kD3ReviewMagic, size = 0, status = 0, error = ERROR_GEN_FAILURE;
    TargetIdentity file{};
    uint64_t creation = 0;
    uint32_t pid = 0, reserved = 0;
    ULONGLONG observedAt = 0;
    ScopedHolderObservation scope{};
};
WireD3Review D3Reply(D3ReviewStatus status, DWORD error, const D3Selection* verified = nullptr) noexcept {
    WireD3Review out{};
    out.size = sizeof(out);
    out.status = static_cast<uint32_t>(status);
    out.error = error;
    if (verified) {
        out.file = verified->file;
        out.pid = verified->process.pid;
        out.creation = verified->process.creation;
        out.observedAt = GetTickCount64();
    }
    return out;
}
bool ValidD3Review(const WireD3Review& w, const D3Selection& expected, bool force) noexcept {
    if (w.magic != kD3ReviewMagic || w.size != sizeof(w) || w.reserved) return false;
    const auto status = static_cast<D3ReviewStatus>(w.status);
    if (status == D3ReviewStatus::HolderObserved || status == D3ReviewStatus::HolderNotObserved ||
        status == D3ReviewStatus::ForceReady)
        return !w.error && w.observedAt && w.observedAt <= GetTickCount64() &&
            (status != D3ReviewStatus::ForceReady || force) &&
            (status != D3ReviewStatus::HolderObserved || !force) &&
            w.file == expected.file && w.pid == expected.process.pid && w.creation == expected.process.creation &&
            (force ? w.scope == ScopedHolderObservation{} :
                ValidScopedHolderObservation(w.scope, status == D3ReviewStatus::HolderObserved));
    if (!w.error || w.file != TargetIdentity{} || w.pid || w.creation || w.observedAt ||
        w.scope != ScopedHolderObservation{}) return false;
    return status == D3ReviewStatus::Unavailable || status == D3ReviewStatus::FileChanged ||
           status == D3ReviewStatus::ProcessChanged || status == D3ReviewStatus::Excluded ||
           status == D3ReviewStatus::ContextUnsupported ||
           (force && (status == D3ReviewStatus::RoleUnavailable || status == D3ReviewStatus::ActionDenied));
}
template<class T>
bool ReadD3Token(HANDLE token, TOKEN_INFORMATION_CLASS type, T& value) noexcept {
    DWORD used = 0;
    return GetTokenInformation(token, type, &value, static_cast<DWORD>(sizeof(value)), &used) &&
           used == sizeof(value);
}
bool D3NoThreadToken() noexcept {
    HANDLE raw = nullptr;
    const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw);
    const DWORD error = opened ? ERROR_SUCCESS : GetLastError();
    const Handle thread(raw);
    return !opened && error == ERROR_NO_TOKEN;
}
struct D3Sid {
    alignas(DWORD) std::array<std::byte, SECURITY_MAX_SID_SIZE> bytes{};
    DWORD size = 0;
    bool operator==(const D3Sid&) const = default;
};
bool ReadD3Sid(HANDLE token, TOKEN_INFORMATION_CLASS type, D3Sid& value) noexcept {
    alignas(SID_AND_ATTRIBUTES) std::array<std::byte, sizeof(SID_AND_ATTRIBUTES) + SECURITY_MAX_SID_SIZE> buffer{};
    DWORD used = 0;
    if (!GetTokenInformation(token, type, buffer.data(), static_cast<DWORD>(buffer.size()), &used) ||
        used < sizeof(SID_AND_ATTRIBUTES) || used > buffer.size()) return false;
    SID_AND_ATTRIBUTES record{};
    std::memcpy(&record, buffer.data(), sizeof(record));
    const auto start = reinterpret_cast<uintptr_t>(buffer.data());
    const auto address = reinterpret_cast<uintptr_t>(record.Sid);
    if (address < start || address - start < sizeof(record) || address - start > used ||
        used - (address - start) < 8 || address % alignof(DWORD)) return false;
    const size_t offset = address - start;
    const auto sub = std::to_integer<unsigned>(buffer[offset + 1]);
    if (sub > SID_MAX_SUB_AUTHORITIES || 8u + 4u * sub > used - offset || !IsValidSid(record.Sid)) return false;
    value.size = GetLengthSid(record.Sid);
    if (!value.size || value.size > value.bytes.size() || value.size > used - offset) return false;
    std::memcpy(value.bytes.data(), record.Sid, value.size);
    return true;
}
struct D3TokenFacts {
    D3Sid user{}, integrity{};
    DWORD session = 0;
    TOKEN_ELEVATION_TYPE elevationType = TokenElevationTypeDefault;
    LUID logon{}, tokenId{}, modifiedId{};
    TOKEN_TYPE tokenType = TokenPrimary;
};
bool D3SameLuid(const LUID& a, const LUID& b) noexcept {
    return a.LowPart == b.LowPart && a.HighPart == b.HighPart;
}
bool D3TokenUnchanged(HANDLE token, const D3TokenFacts& facts) noexcept {
    TOKEN_STATISTICS statistics{};
    return ReadD3Token(token, TokenStatistics, statistics) && statistics.TokenType == facts.tokenType &&
        D3SameLuid(statistics.AuthenticationId, facts.logon) &&
        D3SameLuid(statistics.TokenId, facts.tokenId) && D3SameLuid(statistics.ModifiedId, facts.modifiedId);
}
bool ObserveD3Token(HANDLE token, D3TokenFacts& facts, bool elevated = false, bool linkedQuery = false) noexcept {
    TOKEN_ELEVATION elevation{};
    TOKEN_STATISTICS statistics{};
    DWORD appContainer = 0, uiAccess = 0;
    if (!ReadD3Token(token, TokenElevation, elevation) || (elevation.TokenIsElevated != 0) != elevated ||
        !ReadD3Token(token, TokenElevationType, facts.elevationType) ||
        (elevated ? facts.elevationType != TokenElevationTypeFull :
            (facts.elevationType != TokenElevationTypeDefault && facts.elevationType != TokenElevationTypeLimited)) ||
        !ReadD3Token(token, TokenStatistics, statistics) ||
        (statistics.TokenType != TokenPrimary && (!linkedQuery || statistics.TokenType != TokenImpersonation)) ||
        !ReadD3Token(token, TokenSessionId, facts.session) || !facts.session ||
        !ReadD3Token(token, TokenIsAppContainer, appContainer) || appContainer ||
        !ReadD3Token(token, TokenUIAccess, uiAccess) || uiAccess ||
        !ReadD3Sid(token, TokenUser, facts.user) || !ReadD3Sid(token, TokenIntegrityLevel, facts.integrity))
        return false;
    facts.tokenType = statistics.TokenType;
    facts.logon = statistics.AuthenticationId;
    facts.tokenId = statistics.TokenId;
    facts.modifiedId = statistics.ModifiedId;
    // Restricted SID configurations are outside this first ordinary-mode observation.
    // This does not interpret historical TokenHasRestrictions or assert all effective rights.
    alignas(TOKEN_GROUPS) std::array<std::byte, 4096> restrictions{};
    DWORD restrictedBytes = 0, restrictedCount = 0;
    if (!GetTokenInformation(token, TokenRestrictedSids, restrictions.data(),
            static_cast<DWORD>(restrictions.size()), &restrictedBytes) ||
        restrictedBytes < sizeof(restrictedCount) || restrictedBytes > restrictions.size()) return false;
    std::memcpy(&restrictedCount, restrictions.data(), sizeof(restrictedCount));
    if (restrictedCount) return false;
    LUID debug{};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &debug)) return false;
    alignas(TOKEN_PRIVILEGES) std::array<std::byte, 4096> privileges{};
    DWORD used = 0, count = 0;
    constexpr size_t offset = offsetof(TOKEN_PRIVILEGES, Privileges);
    if (!GetTokenInformation(token, TokenPrivileges, privileges.data(), static_cast<DWORD>(privileges.size()), &used) ||
        used < offset || used > privileges.size()) return false;
    std::memcpy(&count, privileges.data(), sizeof(count));
    if (count > (used - offset) / sizeof(LUID_AND_ATTRIBUTES)) return false;
    for (DWORD i = 0; i < count; ++i) {
        LUID_AND_ATTRIBUTES entry{};
        std::memcpy(&entry, privileges.data() + offset + i * sizeof(entry), sizeof(entry));
        if (entry.Luid.LowPart == debug.LowPart && entry.Luid.HighPart == debug.HighPart &&
            (entry.Attributes & SE_PRIVILEGE_ENABLED)) return false;
    }
    return D3TokenUnchanged(token, facts);
}
bool D3SameContext(const D3TokenFacts& a, const D3TokenFacts& b) noexcept {
    return a.session == b.session && D3SameLuid(a.logon, b.logon) &&
        a.user.size && a.user == b.user && a.integrity.size && a.integrity == b.integrity &&
        a.elevationType == b.elevationType;
}
bool D3SameTokenObservation(const D3TokenFacts& a, const D3TokenFacts& b) noexcept {
    return D3SameContext(a, b) && D3SameLuid(a.tokenId, b.tokenId) && D3SameLuid(a.modifiedId, b.modifiedId);
}
D3ReviewResult D3ProcessIdentity(HANDLE process, const ServiceIdentity& expected) noexcept {
    const DWORD pid = GetProcessId(process);
    if (!pid) return {D3ReviewStatus::Unavailable, GetLastError()};
    const uint64_t creation = CreationTime(process);
    if (!creation) return {D3ReviewStatus::Unavailable, GetLastError()};
    const DWORD wait = WaitForSingleObject(process, 0);
    if (wait != WAIT_TIMEOUT && wait != WAIT_OBJECT_0)
        return {D3ReviewStatus::Unavailable, wait == WAIT_FAILED ? GetLastError() : ERROR_INVALID_DATA};
    if (pid != expected.pid || creation != expected.creation || wait == WAIT_OBJECT_0)
        return {D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA};
    return {D3ReviewStatus::IdentityOnly, ERROR_SUCCESS};
}
D3ReviewResult D3ProcessProtection(HANDLE process) noexcept {
    BOOL critical = TRUE;
    PROCESS_PROTECTION_LEVEL_INFORMATION protection{};
    if (!IsProcessCritical(process, &critical) ||
        !GetProcessInformation(process, ProcessProtectionLevelInfo, &protection, static_cast<DWORD>(sizeof(protection))))
        return {D3ReviewStatus::Unavailable, GetLastError()};
    if (critical || protection.ProtectionLevel != PROTECTION_LEVEL_NONE)
        return {D3ReviewStatus::Excluded, ERROR_ACCESS_DENIED};
    return {D3ReviewStatus::IdentityOnly, ERROR_SUCCESS};
}
bool D3InteractiveToken(HANDLE token, const D3TokenFacts& facts, bool elevated = false) {
    if (IsWellKnownSid(const_cast<std::byte*>(facts.user.bytes.data()), WinLocalSystemSid) ||
        IsWellKnownSid(const_cast<std::byte*>(facts.user.bytes.data()), WinLocalServiceSid) ||
        IsWellKnownSid(const_cast<std::byte*>(facts.user.bytes.data()), WinNetworkServiceSid) ||
        !IsWellKnownSid(const_cast<std::byte*>(facts.integrity.bytes.data()), elevated ? WinHighLabelSid : WinMediumLabelSid)) return false;
    DWORD bytes = 0;
    if (GetTokenInformation(token, TokenGroups, nullptr, 0, &bytes) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes < offsetof(TOKEN_GROUPS, Groups) || bytes > 65536)
        return false;
    std::vector<std::byte> storage(bytes);
    DWORD used = 0;
    if (!GetTokenInformation(token, TokenGroups, storage.data(), bytes, &used) ||
        used > storage.size() || used < offsetof(TOKEN_GROUPS, Groups)) return false;
    DWORD count = 0;
    std::memcpy(&count, storage.data(), sizeof(count));
    constexpr size_t offset = offsetof(TOKEN_GROUPS, Groups);
    if (count > (used - offset) / sizeof(SID_AND_ATTRIBUTES)) return false;
    const size_t recordsEnd = offset + size_t{count} * sizeof(SID_AND_ATTRIBUTES);
    const auto start = reinterpret_cast<uintptr_t>(storage.data());
    bool interactive = false;
    const SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    for (DWORD i = 0; i < count; ++i) {
        SID_AND_ATTRIBUTES group{};
        std::memcpy(&group, storage.data() + offset + size_t{i} * sizeof(group), sizeof(group));
        const auto address = reinterpret_cast<uintptr_t>(group.Sid);
        if (address < start || address - start < recordsEnd || address - start > used ||
            used - (address - start) < 8 || address % alignof(DWORD)) return false;
        const size_t sidOffset = address - start;
        const auto sub = std::to_integer<unsigned>(storage[sidOffset + 1]);
        if (sub > SID_MAX_SUB_AUTHORITIES || 8u + 4u * sub > used - sidOffset || !IsValidSid(group.Sid))
            return false;
        if (IsWellKnownSid(group.Sid, WinServiceSid) ||
            (sub && std::memcmp(GetSidIdentifierAuthority(group.Sid), &ntAuthority, sizeof(ntAuthority)) == 0 &&
             *GetSidSubAuthority(group.Sid, 0) == SECURITY_SERVICE_ID_BASE_RID)) return false;
        if (IsWellKnownSid(group.Sid, WinInteractiveSid) && (group.Attributes & SE_GROUP_ENABLED) &&
            !(group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY)) interactive = true;
    }
    return interactive && D3TokenUnchanged(token, facts);
}
// A full split token has a distinct logon LUID. The linked limited token is
// used solely as evidence, never assigned, impersonated or used for access.
bool ObserveD4Caller(HANDLE token, D3TokenFacts& actual, bool elevated,
                     D3TokenFacts* counterpart = nullptr) {
    if (!ObserveD3Token(token, actual, elevated) || !D3InteractiveToken(token, actual, elevated))
        return false;
    D3TokenFacts normal = actual;
    if (elevated) {
        TOKEN_LINKED_TOKEN link{};
        if (!ReadD3Token(token, TokenLinkedToken, link) || !link.LinkedToken) return false;
        const Handle linked(link.LinkedToken);
        if (!ObserveD3Token(linked.get(), normal, false, true) ||
            normal.elevationType != TokenElevationTypeLimited ||
            !D3InteractiveToken(linked.get(), normal) || actual.user != normal.user ||
            actual.session != normal.session || !D3TokenUnchanged(token, actual)) return false;
    }
    if (counterpart) *counterpart = normal;
    return true;
}
bool D4CallerMatchesTarget(HANDLE token, D3TokenFacts& actual, const D3TokenFacts& target,
                           bool elevated) {
    D3TokenFacts normal{};
    return ObserveD4Caller(token, actual, elevated, &normal) && D3SameContext(normal, target);
}
std::wstring D3Image(HANDLE process) {
    std::wstring image(32768, L'\0');
    DWORD count = static_cast<DWORD>(image.size());
    if (!QueryFullProcessImageNameW(process, 0, image.data(), &count) || !count || count >= image.size()) return {};
    image.resize(count);
    return image;
}
bool D3PlainImage(const std::wstring& image) noexcept {
    if (!RevealPathEligible(image)) return false;
    for (const wchar_t c : image) {
        if (c < 32 || (c >= 127 && c <= 159) || c == 0x061c || c == 0x200e || c == 0x200f ||
            (c >= 0x2028 && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) return false;
    }
    return true;
}
bool D3Inside(const std::wstring& root, const std::wstring& path) noexcept {
    return path.size() >= root.size() && !root.empty() &&
        CompareStringOrdinal(root.c_str(), static_cast<int>(root.size()), path.c_str(),
                             static_cast<int>(root.size()), TRUE) == CSTR_EQUAL &&
        (path.size() == root.size() || root.back() == L'\\' || path[root.size()] == L'\\');
}
D3ReviewResult D3MachineRole(HANDLE process, const D3Selection& selection, const std::wstring& expectedImage) {
    const auto unavailable = [](DWORD error) {
        return D3ReviewResult{D3ReviewStatus::RoleUnavailable, error ? error : ERROR_GEN_FAILURE};
    };
    const auto excluded = D3ReviewResult{D3ReviewStatus::Excluded, ERROR_ACCESS_DENIED};
    const auto image = D3Image(process);
    if (image.empty()) return unavailable(ERROR_INVALID_DATA);
    if (image != expectedImage) return {D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA};
    if (!D3PlainImage(image)) return unavailable(ERROR_NOT_SUPPORTED);
    const DWORD pathError = CheckProbePath(image);
    if (pathError) return unavailable(pathError);
    const Handle executable(CreateFileW(image.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!executable.valid()) return unavailable(GetLastError());
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (GetFileType(executable.get()) != FILE_TYPE_DISK ||
        !GetFileInformationByHandleEx(executable.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
        (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        return unavailable(ERROR_NOT_SUPPORTED);
    const auto physical = NormalizePath(FinalPath(executable.get()));
    if (physical.empty() || !SamePath(physical, NormalizePath(image))) return unavailable(ERROR_INVALID_DATA);
    FILE_ID_INFO imageId{}, selfId{};
    const Handle self(CreateFileW(ModuleName().c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (physical.empty() || !self.valid() || !FileIdentity(executable.get(), imageId) ||
        !FileIdentity(self.get(), selfId)) return unavailable(ERROR_INVALID_DATA);
    if (SameIdentity(imageId, selfId)) return excluded;
    std::wstring windows(32768, L'\0');
    const UINT length = GetSystemWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size()));
    if (!length || length >= windows.size()) return unavailable(ERROR_INVALID_DATA);
    windows.resize(length);
    const Handle root(CreateFileW(windows.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!root.valid()) return unavailable(GetLastError());
    const auto systemRoot = NormalizePath(FinalPath(root.get()));
    if (systemRoot.empty()) return unavailable(ERROR_INVALID_DATA);
    if (D3Inside(systemRoot, physical) || D3Inside(NormalizePath(windows), image)) return excluded;
    if (const HWND shell = GetShellWindow()) {
        DWORD shellPid = 0;
        if (!GetWindowThreadProcessId(shell, &shellPid) || !shellPid) return unavailable(ERROR_INVALID_DATA);
        if (shellPid == selection.process.pid) return excluded;
    }
    // A successful SCM enumeration can omit services without query access.
    // This is a mandatory exclusion observation, not positive role proof.
    const SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return unavailable(GetLastError());
    const ServiceHandle closeScm(scm);
    DWORD bytes = 0, count = 0, resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                             nullptr, 0, &bytes, &count, &resume, nullptr) ||
        GetLastError() != ERROR_MORE_DATA || !bytes || bytes > 4u * 1024u * 1024u)
        return unavailable(ERROR_INVALID_DATA);
    std::vector<std::byte> storage(bytes);
    const DWORD capacity = bytes;
    count = resume = 0;
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        reinterpret_cast<LPBYTE>(storage.data()), capacity, &bytes, &count, &resume, nullptr))
        return unavailable(GetLastError());
    if (resume || count > storage.size() / sizeof(ENUM_SERVICE_STATUS_PROCESSW))
        return unavailable(ERROR_INVALID_DATA);
    const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(storage.data());
    for (DWORD i = 0; i < count; ++i)
        if (entries[i].ServiceStatusProcess.dwProcessId == selection.process.pid) return excluded;
    return {D3ReviewStatus::IdentityOnly, ERROR_SUCCESS};
}
// A distinct reply magic prevents treating a DELETE-access probe as final
// action-path evidence. This worker performs attribute reads only.
constexpr uint32_t kD3FinalFileMagic = 0x3146444C; // LDF1
constexpr uint32_t kD4RetainedFileMagic = 0x314F444C; // LDO1
WireDeleteProbe ObserveD3FinalFile(const std::wstring& filename, const TargetIdentity& expected, bool elevated) {
    if (!D3NoThreadToken()) return PreflightError(ERROR_ACCESS_DENIED);
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return PreflightError(GetLastError());
    const Handle caller(raw);
    D3TokenFacts facts{};
    DWORD session = 0;
    if (!(elevated ? ObserveD4Caller(caller.get(), facts, true) :
        (ObserveD3Token(caller.get(), facts) && D3InteractiveToken(caller.get(), facts))) ||
        !ProcessIdToSessionId(GetCurrentProcessId(), &session) || session != facts.session)
        return PreflightError(ERROR_ACCESS_DENIED);
    const auto error = CheckProbePath(filename);
    if (error) return ValidationFailure(error);
    const Handle pinned(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!pinned.valid()) return PreflightError(GetLastError());
    const auto initial = CheckProbeHandle(pinned.get(), expected);
    if (initial.error) return initial;
    const auto resolved = NormalizePath(FinalPath(pinned.get()));
    if (resolved.empty() || !SamePath(NormalizePath(filename), resolved))
        return ValidationFailure(ERROR_NOT_SUPPORTED);
    // Reopen the selected spelling after resolution; the retained first handle
    // alone would not detect a name replacement.
    const auto pathError = CheckProbePath(filename);
    if (pathError) return ValidationFailure(pathError);
    const Handle fresh(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fresh.valid()) return PreflightError(GetLastError());
    const auto verified = CheckProbeHandle(fresh.get(), expected);
    if (verified.error) return verified;
    const auto freshResolved = NormalizePath(FinalPath(fresh.get()));
    if (freshResolved.empty() || !SamePath(NormalizePath(filename), freshResolved))
        return ValidationFailure(ERROR_NOT_SUPPORTED);
    const auto finalPathError = CheckProbePath(filename);
    if (finalPathError) return ValidationFailure(finalPathError);
    raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return PreflightError(GetLastError());
    const Handle currentCaller(raw);
    if (!D3NoThreadToken() || !D3TokenUnchanged(currentCaller.get(), facts))
        return PreflightError(ERROR_ACCESS_DENIED);
    return verified;
}
bool D3CompareObjects(HANDLE first, HANDLE second, bool& equal) noexcept {
    const auto system = GetModuleHandleW(L"KernelBase.dll");
    const auto compare = system ?
        std::bit_cast<decltype(&CompareObjectHandles)>(GetProcAddress(system, "CompareObjectHandles")) : nullptr;
    equal = false;
    if (!compare) return false;
    equal = compare(first, second) != FALSE;
    return true;
}
bool D3SameObject(HANDLE first, HANDLE second) noexcept {
    bool equal = false;
    return D3CompareObjects(first, second, equal) && equal;
}
// Negative evidence only, from handles already held by the isolated worker.
using D4QueryInfo = LONG (NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
struct D4DeviceInfo { ULONG type, characteristics; };
static_assert(sizeof(D4DeviceInfo) == 8);

D4QueryInfo D4ResolveQuery(const char* name) noexcept {
    const auto module = GetModuleHandleW(L"ntdll.dll");
    return module ? std::bit_cast<D4QueryInfo>(GetProcAddress(module, name)) : nullptr;
}

template<class T>
bool D4Query(D4QueryInfo query, HANDLE file, ULONG kind, T& out) noexcept {
    if (!query || !file || file == INVALID_HANDLE_VALUE) return false;
    // Keep storage alive and never reuse it on an unexpected pending return.
    struct Buffers { IO_STATUS_BLOCK io{}; T value{}; bool pending = false; };
    static thread_local Buffers buffers;
    if (buffers.pending) return false;
    buffers = {};
    const LONG status = query(file, &buffers.io, &buffers.value, static_cast<ULONG>(sizeof(T)), kind);
    buffers.pending = status == 0x103; // STATUS_PENDING
    if (status != 0 || buffers.io.Status != 0 || buffers.io.Information != sizeof(T)) return false;
    out = buffers.value;
    return true;
}

ULONG D4DeviceType(HANDLE file) noexcept {
    static const auto query = D4ResolveQuery("NtQueryVolumeInformationFile");
    D4DeviceInfo info{};
    constexpr ULONG deviceInfo = 4; // FileFsDeviceInformation
    return D4Query(query, file, deviceInfo, info) ? info.type : 0;
}

constexpr bool D4NonDiskDevice(ULONG target, ULONG candidate) noexcept {
    if (target != FILE_DEVICE_DISK) return false;
    switch (candidate) {
    case FILE_DEVICE_NAMED_PIPE:
    case FILE_DEVICE_MAILSLOT:
    case FILE_DEVICE_CONSOLE:
    case FILE_DEVICE_NULL:
    case FILE_DEVICE_NETWORK:
    case FILE_DEVICE_TRANSPORT:
    case FILE_DEVICE_KEYBOARD:
    case FILE_DEVICE_MOUSE:
    case FILE_DEVICE_PRINTER:
    case FILE_DEVICE_SOUND:
    case FILE_DEVICE_BEEP:
    case FILE_DEVICE_KS:
    case FILE_DEVICE_KSEC:
        return true;
    default:
        return false;
    }
}

bool D4DifferentInternalIndex(HANDLE pinned, HANDLE candidate) noexcept {
    static const auto query = D4ResolveQuery("NtQueryInformationFile");
    const auto index = [](HANDLE file, DWORD& serial, LARGE_INTEGER& id) {
        constexpr ULONG internalInfo = 6; // FileInternalInformation
        wchar_t fs[32]{};
        return D4Query(query, file, internalInfo, id) && id.QuadPart != 0 &&
            GetVolumeInformationByHandleW(file, nullptr, 0, &serial, nullptr, nullptr,
                                          fs, static_cast<DWORD>(std::size(fs))) &&
            serial != 0 && std::wstring_view(fs) == L"NTFS";
    };
    DWORD a = 0, b = 0;
    LARGE_INTEGER first{}, second{};
    return index(candidate, b, second) && index(pinned, a, first) &&
        a == b && first.QuadPart != second.QuadPart;
}

// Negative evidence only. Compare two live NTFS handles using the same API.
// A legacy index must never supply a match, slot or authorization.
bool D4DifferentNtfsFile(HANDLE pinned, HANDLE candidate) noexcept {
    const auto index = [](HANDLE handle, BY_HANDLE_FILE_INFORMATION& info) {
        wchar_t fs[32]{};
        return GetFileInformationByHandle(handle, &info) &&
            info.dwVolumeSerialNumber && (info.nFileIndexHigh || info.nFileIndexLow) &&
            !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
            GetVolumeInformationByHandleW(handle, nullptr, 0, nullptr, nullptr, nullptr,
                                          fs, static_cast<DWORD>(std::size(fs))) &&
            std::wstring_view(fs) == L"NTFS";
    };
    BY_HANDLE_FILE_INFORMATION first{}, second{};
    return index(candidate, second) && index(pinned, first) &&
        first.dwVolumeSerialNumber == second.dwVolumeSerialNumber &&
        (first.nFileIndexHigh != second.nFileIndexHigh || first.nFileIndexLow != second.nFileIndexLow);
}
bool D4NonTargetFallback(HANDLE pinned, HANDLE candidate, ULONG& device) noexcept {
    device = D4DeviceType(candidate);
    if (device && device != FILE_DEVICE_DISK && D4NonDiskDevice(D4DeviceType(pinned), device))
        return true;
    return D4DifferentNtfsFile(pinned, candidate) ||
        (device == FILE_DEVICE_DISK && D4DifferentInternalIndex(pinned, candidate));
}
bool D4ExcludedCandidate(HANDLE pinned, HANDLE candidate, const TargetIdentity& selected, ULONG& device) noexcept {
    FILE_ID_INFO native{};
    if (FileIdentity(candidate, native)) {
        const auto id = IdentityValue(native);
        return UsableIdentity(id) && id != selected;
    }
    FILE_STANDARD_INFO standard{};
    if (GetFileInformationByHandleEx(candidate, FileStandardInfo, &standard, sizeof(standard)) &&
        standard.Directory) return true;
    return D4NonTargetFallback(pinned, candidate, device);
}
// Scope the existing scanner primitive to one independently bound process.
// No names, contents, source closure, global negative cache or privilege fallback.
D3ReviewResult ObserveD3Holder(HANDLE process, HANDLE pinned, const D3Selection& selection,
                              ScopedHolderObservation* scope, uintptr_t* matchedSlot = nullptr,
                              HANDLE expectedObject = nullptr, uintptr_t expectedSlot = 0,
                              bool* expectedObjectObserved = nullptr) {
    const Handle duplicateAccess(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
        PROCESS_DUP_HANDLE, FALSE, selection.process.pid));
    if (!duplicateAccess.valid()) return {D3ReviewStatus::Unavailable, GetLastError()};
    const auto identity = D3ProcessIdentity(duplicateAccess.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return identity;
    if (!D3SameObject(process, duplicateAccess.get()))
        return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};

    Snapshot snapshot;
    if (!TakeSnapshot(snapshot)) return {D3ReviewStatus::Unavailable, ToWin32(snapshot.status)};
    const auto self = static_cast<ULONG_PTR>(GetCurrentProcessId());
    const auto localSlot = reinterpret_cast<ULONG_PTR>(pinned);
    USHORT fileType = 0;
    for (size_t i = 0; i < snapshot.count; ++i) {
        const auto& item = snapshot.handles[i];
        if (item.pid == self && item.handle == localSlot) {
            fileType = item.typeIndex;
            break;
        }
    }
    if (scope) { scope->flags = 1u; scope->fileType = fileType; }
    const auto typeFiltered = fileType != 0;
    const auto uncertain = [&](uint32_t ScopedHolderObservation::* reason) {
        if (scope) { ++scope->uncertain; ++(scope->*reason); }
    };
    for (size_t i = 0; i < snapshot.count; ++i) {
        const auto& item = snapshot.handles[i];
        if (item.pid != selection.process.pid ||
            (typeFiltered && item.typeIndex != fileType && (!scope || item.typeIndex != 0))) continue;
        if (scope) {
            if (scope->candidates == kScopedReviewCandidateLimit) {
                scope->flags |= 2u;
                break;
            }
            ++scope->candidates;
        }
        if ((typeFiltered && item.typeIndex != fileType) || !item.handle ||
            reinterpret_cast<intptr_t>(reinterpret_cast<HANDLE>(item.handle)) <= 0) {
            uncertain(&ScopedHolderObservation::invalidRecords);
            continue;
        }
        HANDLE raw = nullptr;
        if (!DuplicateHandle(duplicateAccess.get(), reinterpret_cast<HANDLE>(item.handle),
                             GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            uncertain(&ScopedHolderObservation::duplicateFailures);
            continue;
        }
        const Handle copy(raw);
        if (!copy.valid()) { uncertain(&ScopedHolderObservation::duplicateFailures); continue; }
        ULONG device = 0;
        SetLastError(ERROR_SUCCESS);
        const auto kind = GetFileType(copy.get());
        if (kind != FILE_TYPE_DISK) {
            const DWORD typeError = GetLastError();
            if (IsDefiniteNonDiskType(kind)) continue;
            if (matchedSlot && D4ExcludedCandidate(pinned, copy.get(), selection.file, device)) continue;
            if (scope && !scope->unknownTypes) {
                scope->firstTypeError = typeError;
                scope->unknownDevice = device;
            }
            uncertain(&ScopedHolderObservation::unknownTypes);
            continue;
        }
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        FILE_ID_INFO actual{};
        if (!GetFileInformationByHandleEx(copy.get(), FileAttributeTagInfo, &attributes, sizeof(attributes))) {
            const DWORD error = GetLastError();
            if (matchedSlot && D4ExcludedCandidate(pinned, copy.get(), selection.file, device)) continue;
            if (scope && !scope->attributeFailures) scope->attributeDevice = device;
            if (scope) RecordScopedAttributeFailure(*scope, error, item.access);
            continue;
        }
        if (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (matchedSlot && (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            uncertain(&ScopedHolderObservation::unsupportedObjects);
            continue;
        }
        if (!FileIdentity(copy.get(), actual)) {
            const DWORD error = GetLastError();
            if (matchedSlot && D4NonTargetFallback(pinned, copy.get(), device)) continue;
            if (scope && !scope->identityFailures) scope->identityDevice = device;
            if (scope && !scope->identityFailures) scope->firstIdentityError = error ? error : ERROR_GEN_FAILURE;
            uncertain(&ScopedHolderObservation::identityFailures);
            continue;
        }
        const auto observed = IdentityValue(actual);
        if (scope && !UsableIdentity(observed)) {
            if (!scope->identityFailures) scope->firstIdentityError = ERROR_INVALID_DATA;
            uncertain(&ScopedHolderObservation::identityFailures);
            continue;
        }
        if (observed != selection.file) continue;
        if (matchedSlot && !*matchedSlot) *matchedSlot = static_cast<uintptr_t>(item.handle);
        if (expectedObject && expectedObjectObserved && item.handle == expectedSlot) {
            bool sameExpected = false;
            if (D3CompareObjects(copy.get(), expectedObject, sameExpected) && sameExpected)
                *expectedObjectObserved = true;
        }
        // Positive observations are point-in-time, not retained objects or authority.
        if (!scope) return {D3ReviewStatus::HolderObserved, ERROR_SUCCESS};
        ++scope->matches;
        // Retain the first reference while observing the same slot again.
        HANDLE repeatedRaw = nullptr;
        if (DuplicateHandle(duplicateAccess.get(), reinterpret_cast<HANDLE>(item.handle),
                            GetCurrentProcess(), &repeatedRaw, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            const Handle repeated(repeatedRaw);
            if (repeated.valid() && D3SameObject(copy.get(), repeated.get())) {
                ++scope->sameObjectMatches;
                continue;
            }
        }
        ++scope->objectRecheckFailed;
    }
    // Disallow a malformed snapshot with repeated records for the selected slot.
    if (matchedSlot && *matchedSlot) {
        size_t records = 0;
        for (size_t i = 0; i < snapshot.count; ++i) {
            const auto& item = snapshot.handles[i];
            if (item.pid == selection.process.pid && item.handle == *matchedSlot && ++records > 1)
                return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
        }
        if (records != 1) return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    }
    // Skipped/unknown candidates and changing handles forbid an absence claim.
    return {scope && scope->matches ? D3ReviewStatus::HolderObserved : D3ReviewStatus::HolderNotObserved,
            ERROR_SUCCESS};
}
WireD3Review ObserveD3Identity(const std::wstring& filename, const D3Selection& selection,
                              const std::wstring& expectedImage) {
    const bool force = !expectedImage.empty();
    const auto fail = [](D3ReviewStatus status, DWORD error) {
        return D3Reply(status, error ? error : ERROR_GEN_FAILURE);
    };
    if (!selection.process.pid || !selection.process.creation ||
        selection.process.pid == GetCurrentProcessId() || !UsableIdentity(selection.file))
        return fail(D3ReviewStatus::Excluded, ERROR_INVALID_DATA);
    if (!D3NoThreadToken()) return fail(D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return fail(D3ReviewStatus::ContextUnsupported, GetLastError());
    const Handle caller(raw);
    D3TokenFacts callerFacts{};
    if (!ObserveD3Token(caller.get(), callerFacts))
        return fail(D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    DWORD actualSession = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &actualSession) || actualSession != callerFacts.session)
        return fail(D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    DWORD error = CheckProbePath(filename);
    if (error) return fail(MissingPath(error) ? D3ReviewStatus::FileChanged : D3ReviewStatus::Unavailable, error);
    const Handle pinned(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!pinned.valid()) {
        error = GetLastError();
        return fail(MissingPath(error) ? D3ReviewStatus::FileChanged : D3ReviewStatus::Unavailable, error);
    }
    const auto fileCheck = CheckProbeHandle(pinned.get(), selection.file);
    if (fileCheck.error) return fail(static_cast<DeleteProbeStatus>(fileCheck.status) == DeleteProbeStatus::Changed ?
        D3ReviewStatus::FileChanged : D3ReviewStatus::Unavailable, fileCheck.error);
    const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, selection.process.pid));
    if (!process.valid()) {
        error = GetLastError();
        return fail(error == ERROR_INVALID_PARAMETER ? D3ReviewStatus::ProcessChanged : D3ReviewStatus::Unavailable, error);
    }
    const auto initialIdentity = D3ProcessIdentity(process.get(), selection.process);
    if (initialIdentity.status != D3ReviewStatus::IdentityOnly) return fail(initialIdentity.status, initialIdentity.error);
    const auto initialProtection = D3ProcessProtection(process.get());
    if (initialProtection.status != D3ReviewStatus::IdentityOnly) return fail(initialProtection.status, initialProtection.error);
    raw = nullptr;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &raw))
        return fail(D3ReviewStatus::ContextUnsupported, GetLastError());
    const Handle target(raw);
    D3TokenFacts targetFacts{};
    if (!ObserveD3Token(target.get(), targetFacts) || !D3SameContext(callerFacts, targetFacts) ||
        !ProcessIdToSessionId(selection.process.pid, &actualSession) || actualSession != targetFacts.session)
        return fail(D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    if (force && (!D3InteractiveToken(caller.get(), callerFacts) || !D3InteractiveToken(target.get(), targetFacts)))
        return fail(D3ReviewStatus::Excluded, ERROR_ACCESS_DENIED);
    const ULONGLONG evidenceStarted = GetTickCount64();
    ScopedHolderObservation scope{};
    const auto holder = ObserveD3Holder(process.get(), pinned.get(), selection, force ? nullptr : &scope);
    if (holder.status != D3ReviewStatus::HolderObserved && holder.status != D3ReviewStatus::HolderNotObserved)
        return fail(holder.status, holder.error);
    error = CheckProbePath(filename);
    if (error) return fail(MissingPath(error) ? D3ReviewStatus::FileChanged : D3ReviewStatus::Unavailable, error);
    const Handle fresh(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fresh.valid()) {
        error = GetLastError();
        return fail(MissingPath(error) ? D3ReviewStatus::FileChanged : D3ReviewStatus::Unavailable, error);
    }
    const auto freshCheck = CheckProbeHandle(fresh.get(), selection.file);
    if (freshCheck.error) return fail(static_cast<DeleteProbeStatus>(freshCheck.status) == DeleteProbeStatus::Changed ?
        D3ReviewStatus::FileChanged : D3ReviewStatus::Unavailable, freshCheck.error);
    D3TokenFacts freshCaller{}, freshTarget{};
    raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return fail(D3ReviewStatus::ContextUnsupported, GetLastError());
    const Handle currentCaller(raw);
    raw = nullptr;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &raw))
        return fail(D3ReviewStatus::ContextUnsupported, GetLastError());
    const Handle currentTarget(raw);
    if (!D3NoThreadToken() || !ObserveD3Token(currentCaller.get(), freshCaller) ||
        !ObserveD3Token(currentTarget.get(), freshTarget) || !D3SameTokenObservation(callerFacts, freshCaller) ||
        !D3SameTokenObservation(targetFacts, freshTarget))
        return fail(D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    const auto freshProtection = D3ProcessProtection(process.get());
    if (freshProtection.status != D3ReviewStatus::IdentityOnly) return fail(freshProtection.status, freshProtection.error);
    const auto freshIdentity = D3ProcessIdentity(process.get(), selection.process);
    if (freshIdentity.status != D3ReviewStatus::IdentityOnly) return fail(freshIdentity.status, freshIdentity.error);
    if (!force || holder.status != D3ReviewStatus::HolderObserved) {
        auto reply = D3Reply(holder.status, ERROR_SUCCESS, &selection);
        reply.scope = scope;
        return reply;
    }
    if (!D3InteractiveToken(currentCaller.get(), freshCaller) ||
        !D3InteractiveToken(currentTarget.get(), freshTarget))
        return fail(D3ReviewStatus::Excluded, ERROR_ACCESS_DENIED);
    const auto role = D3MachineRole(process.get(), selection, expectedImage);
    if (role.status != D3ReviewStatus::IdentityOnly) return fail(role.status, role.error);
    const Handle action(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        FALSE, selection.process.pid));
    if (!action.valid()) return fail(D3ReviewStatus::ActionDenied, GetLastError());
    if (!D3SameObject(process.get(), action.get()))
        return fail(D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA);
    const auto finalIdentity = D3ProcessIdentity(action.get(), selection.process);
    if (finalIdentity.status != D3ReviewStatus::IdentityOnly) return fail(finalIdentity.status, finalIdentity.error);
    const auto finalProtection = D3ProcessProtection(action.get());
    if (finalProtection.status != D3ReviewStatus::IdentityOnly) return fail(finalProtection.status, finalProtection.error);
    if (D3Image(action.get()) != expectedImage) return fail(D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA);
    // No authority crosses the worker boundary. ForceReady is a short-lived
    // technical observation, still requiring explicit human role recognition.
    const auto now = GetTickCount64();
    if (!evidenceStarted || now < evidenceStarted || now - evidenceStarted > kD3PreflightFreshMs)
        return fail(D3ReviewStatus::Unavailable, ERROR_TIMEOUT);
    auto ready = D3Reply(D3ReviewStatus::ForceReady, ERROR_SUCCESS, &selection);
    // Age is measured from the beginning of the holder/role sample, not the
    // serialization time; slow evidence collection consumes the budget.
    ready.observedAt = evidenceStarted;
    return ready;
}
constexpr uint32_t kD4PreflightMagic = 0x4352444C; // LDRC
struct WireD4Review {
    uint32_t magic = kD4PreflightMagic, size = 0, status = 0, error = ERROR_GEN_FAILURE;
    TargetIdentity file{};
    uint64_t creation = 0;
    uint32_t pid = 0, reserved = 0;
    uintptr_t slot = 0;
    ULONGLONG observedAt = 0;
    ScopedHolderObservation scope{};
};
WireD4Review D4Reply(D4ReviewStatus status, DWORD error, const D4Selection* verified = nullptr,
                     uintptr_t slot = 0, const ScopedHolderObservation* scope = nullptr) noexcept {
    WireD4Review out{};
    out.size = sizeof(out);
    out.status = static_cast<uint32_t>(status);
    out.error = error;
    if (scope) out.scope = *scope;
    if (verified) {
        out.file = verified->file;
        out.pid = verified->process.pid;
        out.creation = verified->process.creation;
        out.observedAt = GetTickCount64();
        out.slot = slot;
    }
    return out;
}
bool ValidD4Review(const WireD4Review& w, const D4Selection& expected) noexcept {
    if (w.magic != kD4PreflightMagic || w.size != sizeof(w) || w.reserved) return false;
    const auto status = static_cast<D4ReviewStatus>(w.status);
    if (status == D4ReviewStatus::Eligible)
        return !w.error && w.observedAt && w.observedAt <= GetTickCount64() && w.slot &&
            w.file == expected.file && w.pid == expected.process.pid &&
            w.creation == expected.process.creation &&
            (!expected.slot || w.slot == expected.slot) &&
            D4ScopedSelectionReady(w.scope);
    if (!w.error || w.file != TargetIdentity{} || w.pid || w.creation || w.slot || w.observedAt) return false;
    if (w.scope != ScopedHolderObservation{}) {
        if (!ValidScopedHolderObservation(w.scope, true)) return false;
        if (status == D4ReviewStatus::AmbiguousHandles)
            return w.error == ERROR_MORE_DATA && w.scope.matches > 1;
        return status == D4ReviewStatus::Uncertain && w.error == ERROR_INVALID_DATA &&
            w.scope.matches == 1 && !D4ScopedSelectionReady(w.scope);
    }
    return status == D4ReviewStatus::Unavailable || status == D4ReviewStatus::NoHandle ||
           status == D4ReviewStatus::AmbiguousHandles || status == D4ReviewStatus::Uncertain ||
           status == D4ReviewStatus::FileChanged || status == D4ReviewStatus::ProcessChanged ||
           status == D4ReviewStatus::Excluded || status == D4ReviewStatus::ContextUnsupported ||
           status == D4ReviewStatus::RoleUnavailable || status == D4ReviewStatus::AccessDenied ||
           status == D4ReviewStatus::ActionAccessDenied;
}
WireD4Review ObserveD4Candidate(const std::wstring& filename, const D4Selection& selection,
                                const std::wstring& expectedImage, HANDLE expectedObject, bool elevated) {
    const auto fail = [](D4ReviewStatus status, DWORD error) {
        return D4Reply(status, error ? error : ERROR_GEN_FAILURE);
    };
    if (!selection.process.pid || !selection.process.creation ||
        selection.process.pid == GetCurrentProcessId() || !UsableIdentity(selection.file) ||
        !D3PlainImage(expectedImage) || (expectedObject && !selection.slot) ||
        (!expectedObject && selection.slot))
        return fail(D4ReviewStatus::Excluded, ERROR_INVALID_DATA);
    if (!D3NoThreadToken()) return fail(D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return fail(D4ReviewStatus::ContextUnsupported, GetLastError());
    const Handle caller(raw);
    D3TokenFacts callerFacts{};
    if (!ObserveD4Caller(caller.get(), callerFacts, elevated))
        return fail(D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    DWORD actualSession = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &actualSession) || actualSession != callerFacts.session)
        return fail(D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    DWORD error = CheckProbePath(filename);
    if (error) return fail(MissingPath(error) ? D4ReviewStatus::FileChanged : D4ReviewStatus::Unavailable, error);
    const Handle pinned(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!pinned.valid()) {
        error = GetLastError();
        return fail(MissingPath(error) ? D4ReviewStatus::FileChanged : D4ReviewStatus::Unavailable, error);
    }
    const auto fileCheck = CheckProbeHandle(pinned.get(), selection.file);
    if (fileCheck.error) return fail(static_cast<DeleteProbeStatus>(fileCheck.status) == DeleteProbeStatus::Changed ?
        D4ReviewStatus::FileChanged : D4ReviewStatus::Unavailable, fileCheck.error);
    const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, selection.process.pid));
    if (!process.valid()) {
        error = GetLastError();
        if (error == ERROR_ACCESS_DENIED) return fail(D4ReviewStatus::AccessDenied, error);
        return fail(error == ERROR_INVALID_PARAMETER ? D4ReviewStatus::ProcessChanged :
            D4ReviewStatus::Unavailable, error);
    }
    const auto initialIdentity = D3ProcessIdentity(process.get(), selection.process);
    if (initialIdentity.status != D3ReviewStatus::IdentityOnly) {
        if (initialIdentity.status == D3ReviewStatus::Unavailable &&
            initialIdentity.error == ERROR_ACCESS_DENIED)
            return fail(D4ReviewStatus::AccessDenied, initialIdentity.error);
        return fail(initialIdentity.status == D3ReviewStatus::ProcessChanged ?
            D4ReviewStatus::ProcessChanged : D4ReviewStatus::Unavailable, initialIdentity.error);
    }
    const auto initialProtection = D3ProcessProtection(process.get());
    if (initialProtection.status != D3ReviewStatus::IdentityOnly) {
        if (initialProtection.status == D3ReviewStatus::Unavailable &&
            initialProtection.error == ERROR_ACCESS_DENIED)
            return fail(D4ReviewStatus::AccessDenied, initialProtection.error);
        return fail(initialProtection.status == D3ReviewStatus::Excluded ?
            D4ReviewStatus::Excluded : D4ReviewStatus::Unavailable, initialProtection.error);
    }
    raw = nullptr;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &raw))
        return fail(D4ReviewStatus::ContextUnsupported, GetLastError());
    const Handle target(raw);
    D3TokenFacts targetFacts{}, verifiedCaller{};
    if (!ObserveD3Token(target.get(), targetFacts) ||
        !D4CallerMatchesTarget(caller.get(), verifiedCaller, targetFacts, elevated) ||
        !D3SameTokenObservation(callerFacts, verifiedCaller) ||
        !ProcessIdToSessionId(selection.process.pid, &actualSession) || actualSession != targetFacts.session)
        return fail(D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    if (!D3InteractiveToken(caller.get(), callerFacts, elevated) || !D3InteractiveToken(target.get(), targetFacts))
        return fail(D4ReviewStatus::Excluded, ERROR_ACCESS_DENIED);
    const D3Selection d3sel{selection.process, selection.file, selection.generation};
    const auto role = D3MachineRole(process.get(), d3sel, expectedImage);
    if (role.status != D3ReviewStatus::IdentityOnly) {
        if (role.status == D3ReviewStatus::ProcessChanged)
            return fail(D4ReviewStatus::ProcessChanged, role.error);
        if (role.status == D3ReviewStatus::Excluded)
            return fail(D4ReviewStatus::Excluded, role.error);
        return fail(D4ReviewStatus::RoleUnavailable, role.error);
    }
    const ULONGLONG evidenceStarted = GetTickCount64();
    ScopedHolderObservation scope{};
    uintptr_t slot = 0;
    bool expectedObjectObserved = false;
    const auto holder = ObserveD3Holder(process.get(), pinned.get(), d3sel, &scope, &slot,
        expectedObject, selection.slot, &expectedObjectObserved);
    if (holder.status != D3ReviewStatus::HolderObserved &&
        holder.status != D3ReviewStatus::HolderNotObserved) {
        if (holder.status == D3ReviewStatus::Unavailable && holder.error == ERROR_ACCESS_DENIED)
            return fail(D4ReviewStatus::ActionAccessDenied, holder.error);
        return fail(holder.status == D3ReviewStatus::ProcessChanged ?
            D4ReviewStatus::ProcessChanged : D4ReviewStatus::Unavailable, holder.error);
    }
    if (!ValidScopedHolderObservation(scope, holder.status == D3ReviewStatus::HolderObserved))
        return fail(D4ReviewStatus::Uncertain, ERROR_INVALID_DATA);
    if (holder.status == D3ReviewStatus::HolderNotObserved)
        return fail(D4ReviewStatus::NoHandle, ERROR_NOT_FOUND);
    if (scope.matches > 1)
        return D4Reply(D4ReviewStatus::AmbiguousHandles, ERROR_MORE_DATA, nullptr, 0, &scope);
    if (!D4ScopedSelectionReady(scope))
        return D4Reply(D4ReviewStatus::Uncertain, ERROR_INVALID_DATA, nullptr, 0, &scope);
    if (!slot) return fail(D4ReviewStatus::Uncertain, ERROR_INVALID_DATA);
    if (expectedObject && (slot != selection.slot || !expectedObjectObserved))
        return fail(D4ReviewStatus::Uncertain, ERROR_INVALID_DATA);
    error = CheckProbePath(filename);
    if (error) return fail(MissingPath(error) ? D4ReviewStatus::FileChanged : D4ReviewStatus::Unavailable, error);
    const Handle fresh(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
                                  nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!fresh.valid()) {
        error = GetLastError();
        return fail(MissingPath(error) ? D4ReviewStatus::FileChanged : D4ReviewStatus::Unavailable, error);
    }
    const auto freshCheck = CheckProbeHandle(fresh.get(), selection.file);
    if (freshCheck.error) return fail(static_cast<DeleteProbeStatus>(freshCheck.status) == DeleteProbeStatus::Changed ?
        D4ReviewStatus::FileChanged : D4ReviewStatus::Unavailable, freshCheck.error);
    D3TokenFacts freshCaller{}, freshTarget{};
    raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return fail(D4ReviewStatus::ContextUnsupported, GetLastError());
    const Handle currentCaller(raw);
    raw = nullptr;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &raw))
        return fail(D4ReviewStatus::ContextUnsupported, GetLastError());
    const Handle currentTarget(raw);
    if (!D3NoThreadToken() || !ObserveD3Token(currentTarget.get(), freshTarget) ||
        !D4CallerMatchesTarget(currentCaller.get(), freshCaller, freshTarget, elevated) ||
        !D3SameTokenObservation(callerFacts, freshCaller) ||
        !D3SameTokenObservation(targetFacts, freshTarget))
        return fail(D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED);
    const auto freshProtection = D3ProcessProtection(process.get());
    if (freshProtection.status != D3ReviewStatus::IdentityOnly)
        return fail(freshProtection.status == D3ReviewStatus::Excluded ?
            D4ReviewStatus::Excluded : D4ReviewStatus::Unavailable, freshProtection.error);
    const auto freshIdentity = D3ProcessIdentity(process.get(), selection.process);
    if (freshIdentity.status != D3ReviewStatus::IdentityOnly)
        return fail(freshIdentity.status == D3ReviewStatus::ProcessChanged ?
            D4ReviewStatus::ProcessChanged : D4ReviewStatus::Unavailable, freshIdentity.error);
    if (!D3InteractiveToken(currentCaller.get(), freshCaller, elevated) ||
        !D3InteractiveToken(currentTarget.get(), freshTarget))
        return fail(D4ReviewStatus::Excluded, ERROR_ACCESS_DENIED);
    const auto now = GetTickCount64();
    if (!evidenceStarted || now < evidenceStarted || now - evidenceStarted > kD3PreflightFreshMs)
        return fail(D4ReviewStatus::Unavailable, ERROR_TIMEOUT);
    auto ready = D4Reply(D4ReviewStatus::Eligible, ERROR_SUCCESS, &selection, slot, &scope);
    ready.observedAt = evidenceStarted;
    return ready;
}
} // namespace

std::wstring D4ElevationOrigin() {
    const ServiceIdentity self{GetCurrentProcessId(), CreationTime(GetCurrentProcess())};
    if (!self.creation) return {};
    return EncodeServiceRequest(std::span<const ServiceIdentity>(&self, 1));
}
bool ValidateD4ElevationOrigin(std::wstring_view encoded) {
    try {
        std::vector<ServiceIdentity> request;
        if (encoded.size() != 24 || !DecodeServiceRequest(encoded, request) || request.size() != 1 ||
            request[0].pid == GetCurrentProcessId() || !D3NoThreadToken()) return false;
        const Handle origin(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, request[0].pid));
        if (!origin.valid() || D3ProcessIdentity(origin.get(), request[0]).status != D3ReviewStatus::IdentityOnly)
            return false;
        const auto image = D3Image(GetCurrentProcess());
        if (!D3PlainImage(image) || D3Image(origin.get()) != image) return false;
        HANDLE raw = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
        const Handle caller(raw);
        raw = nullptr;
        if (!OpenProcessToken(origin.get(), TOKEN_QUERY, &raw)) return false;
        const Handle original(raw);
        D3TokenFacts actual{}, normal{};
        DWORD currentSession = 0, originalSession = 0;
        return ObserveD3Token(original.get(), normal) && D3InteractiveToken(original.get(), normal) &&
            D4CallerMatchesTarget(caller.get(), actual, normal, true) &&
            ProcessIdToSessionId(GetCurrentProcessId(), &currentSession) && currentSession == actual.session &&
            ProcessIdToSessionId(request[0].pid, &originalSession) && originalSession == normal.session &&
            D3TokenUnchanged(original.get(), normal) &&
            D3ProcessIdentity(origin.get(), request[0]).status == D3ReviewStatus::IdentityOnly;
    } catch (...) { return false; }
}
int RunD3FinalFileWorker(const std::wstring& filename, std::wstring_view identity, bool elevated) {
    try {
        TargetIdentity expected{};
        if (!ParseIdentity(identity, expected)) return 2;
        auto out = ObserveD3FinalFile(filename, expected, elevated);
        out.magic = kD3FinalFileMagic;
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!output || output == INVALID_HANDLE_VALUE) return 3;
        return WriteAll(output, &out, sizeof(out)) ? 0 : 4;
    } catch (...) { return 5; }
}
int RunD4RetainedFileWorker(std::wstring_view identity, bool elevated) {
    try {
        TargetIdentity expected{};
        if (!ParseIdentity(identity, expected)) return 2;
        auto reply = PreflightError(ERROR_ACCESS_DENIED);
        HANDLE raw = nullptr;
        if (D3NoThreadToken() && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) {
            const Handle caller(raw);
            D3TokenFacts facts{};
            DWORD session = 0;
            if (ObserveD4Caller(caller.get(), facts, elevated) &&
                ProcessIdToSessionId(GetCurrentProcessId(), &session) && session == facts.session) {
                const auto input = GetStdHandle(STD_INPUT_HANDLE);
                if (input && input != INVALID_HANDLE_VALUE)
                    reply = CheckProbeHandle(input, expected);
                raw = nullptr;
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) {
                    reply = PreflightError(ERROR_ACCESS_DENIED);
                } else {
                    const Handle currentCaller(raw);
                    if (!D3NoThreadToken() || !D3TokenUnchanged(currentCaller.get(), facts))
                        reply = PreflightError(ERROR_ACCESS_DENIED);
                }
            }
        }
        reply.magic = kD4RetainedFileMagic;
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!output || output == INVALID_HANDLE_VALUE) return 3;
        return WriteAll(output, &reply, sizeof(reply)) ? 0 : 4;
    } catch (...) { return 5; }
}
int RunD3ReviewWorker(const std::wstring& filename, std::wstring_view identity, std::wstring_view process,
                      const std::wstring& expectedImage) {
    try {
        TargetIdentity expected{};
        std::vector<ServiceIdentity> request;
        if (!ParseIdentity(identity, expected) || process.size() != 24 ||
            !DecodeServiceRequest(process, request) || request.size() != 1) return 2;
        if (!expectedImage.empty() && !D3PlainImage(expectedImage)) return 2;
        const auto out = ObserveD3Identity(filename, {request.front(), expected, 0}, expectedImage);
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!output || output == INVALID_HANDLE_VALUE) return 3;
        return WriteAll(output, &out, sizeof(out)) ? 0 : 4;
    } catch (...) { return 5; }
}
int RunD4PreflightWorker(const std::wstring& filename, std::wstring_view identity,
                         std::wstring_view process, const std::wstring& expectedImage,
                         std::wstring_view expectedSlotText, bool retainedInput, bool elevated) {
    try {
        TargetIdentity expected{};
        std::vector<ServiceIdentity> request;
        if (!ParseIdentity(identity, expected) || process.size() != 24 ||
            !DecodeServiceRequest(process, request) || request.size() != 1 ||
            !D3PlainImage(expectedImage)) return 2;
        uintptr_t expectedSlot = 0;
        if (retainedInput) {
            if (expectedSlotText.empty() || expectedSlotText.size() > 20) return 2;
            uint64_t value = 0;
            for (const wchar_t c : expectedSlotText) {
                if (c < L'0' || c > L'9') return 2;
                const auto digit = static_cast<uint64_t>(c - L'0');
                if (value > ((std::numeric_limits<uint64_t>::max)() - digit) / 10) return 2;
                value = value * 10 + digit;
            }
            if (!value || value > (std::numeric_limits<uintptr_t>::max)()) return 2;
            expectedSlot = static_cast<uintptr_t>(value);
        } else if (!expectedSlotText.empty()) return 2;
        const auto input = GetStdHandle(STD_INPUT_HANDLE);
        if ((retainedInput && (!input || input == INVALID_HANDLE_VALUE || !expectedSlot)) ||
            (!retainedInput && expectedSlot)) return 2;
        const auto out = ObserveD4Candidate(filename,
            {request.front(), expected, 0, expectedSlot}, expectedImage,
            retainedInput ? input : nullptr, elevated);
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!output || output == INVALID_HANDLE_VALUE) return 3;
        return WriteAll(output, &out, sizeof(out)) ? 0 : 4;
    } catch (...) { return 5; }
}

namespace {
DWORD CheckFolderPath(const std::wstring& path) {
    if (!RevealPathEligible(path) || GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED)
        return ERROR_NOT_SUPPORTED;
    for (size_t end = path.find(L'\\', 3); ; end = path.find(L'\\', end + 1)) {
        const DWORD attributes = GetFileAttributesW(path.substr(0, end).c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            return error ? error : ERROR_GEN_FAILURE;
        }
        if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            return ERROR_NOT_SUPPORTED;
        if (end == std::wstring::npos) return ERROR_SUCCESS;
    }
}
bool FolderNameEligible(const std::wstring& folder, std::wstring_view name) {
    return !name.empty() && name.find_first_of(L"\\/") == std::wstring_view::npos &&
        name.find(L'\0') == std::wstring_view::npos &&
        RevealPathEligible(folder + L"\\" + std::wstring(name));
}
bool FolderHandleIdentity(HANDLE handle, const std::wstring& folder, FILE_ID_INFO& id) {
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    return GetFileType(handle) == FILE_TYPE_DISK &&
        GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes, sizeof(attributes)) &&
        (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !(attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        FileIdentity(handle, id) && UsableIdentity(IdentityValue(id)) &&
        SamePath(NormalizePath(folder), NormalizePath(FinalPath(handle)));
}
WireFolder FolderFailure(DWORD error) {
    WireFolder out{};
    out.size = sizeof(out);
    out.error = error ? error : ERROR_GEN_FAILURE;
    return out;
}
WireFolder EnumerateFolder(const std::wstring& folder) {
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return FolderFailure(ERROR_ACCESS_DENIED);
    const auto pathError = CheckFolderPath(folder);
    if (pathError) return FolderFailure(pathError);
    const Handle directory(CreateFileW(folder.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        kAllFileShares, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!directory.valid()) return FolderFailure(GetLastError());
    FILE_ID_INFO rootId{};
    if (!FolderHandleIdentity(directory.get(), folder, rootId))
        return FolderFailure(ERROR_NOT_SUPPORTED);

    WireFolder out{};
    out.size = sizeof(out);
    out.volume = rootId.VolumeSerialNumber;
    // The documented FileIdExtdDirectoryInfo record supplies 128-bit IDs.
    // Read only the pinned directory, never descend into child directories.
    struct alignas(8) DirectoryBuffer { std::array<std::byte, 32768> bytes{}; };
    const auto storage = std::make_unique<DirectoryBuffer>();
    auto& buffer = storage->bytes;
    constexpr size_t headerSize = offsetof(FILE_ID_EXTD_DIR_INFO, FileName);
    bool first = true, finished = false;
    while (!finished) {
        buffer.fill(std::byte{});
        const auto infoClass = first ? FileIdExtdDirectoryRestartInfo : FileIdExtdDirectoryInfo;
        first = false;
        if (!GetFileInformationByHandleEx(directory.get(), infoClass,
            buffer.data(), static_cast<DWORD>(buffer.size()))) {
            const DWORD error = GetLastError();
            if (error == ERROR_NO_MORE_FILES) break;
            return FolderFailure(error);
        }
        size_t offset = 0;
        for (;;) {
            if (offset > buffer.size() - headerSize) return FolderFailure(ERROR_INVALID_DATA);
            FILE_ID_EXTD_DIR_INFO entry{};
            std::memcpy(&entry, buffer.data() + offset, headerSize);
            const size_t remaining = buffer.size() - offset;
            const size_t length = entry.FileNameLength;
            const size_t next = entry.NextEntryOffset;
            if (!length || length % sizeof(wchar_t) || length > remaining - headerSize ||
                (next && (next % 8 || next < headerSize + length || next > remaining - headerSize)))
                return FolderFailure(ERROR_INVALID_DATA);
            std::wstring name(length / sizeof(wchar_t), L'\0');
            std::memcpy(name.data(), buffer.data() + offset + headerSize, length);
            if (name != L"." && name != L"..") {
                if (out.visited == kFolderMaxEntries) { out.flags = 1; finished = true; break; }
                ++out.visited;
                std::array<uint8_t, 16> fileId{};
                std::memcpy(fileId.data(), entry.FileId.Identifier, fileId.size());
                if (entry.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_DEVICE)) {
                    ++out.skipped;
                } else if (entry.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    ++out.subdirectories;
                } else if (!FolderNameEligible(folder, name) ||
                           std::all_of(fileId.begin(), fileId.end(), [](uint8_t b) { return b == 0; })) {
                    ++out.skipped;
                } else {
                    if (out.count == kFolderMaxFiles) { out.flags = 1; finished = true; break; }
                    auto& target = out.entries[out.count++];
                    target.fileId = fileId;
                    std::copy(name.begin(), name.end(), target.name);
                }
            }
            if (!next) break;
            offset += next;
        }
    }
    const auto finalError = CheckFolderPath(folder);
    if (finalError) return FolderFailure(finalError);
    const Handle fresh(CreateFileW(folder.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    FILE_ID_INFO freshId{};
    if (!fresh.valid() || !FolderHandleIdentity(fresh.get(), folder, freshId) ||
        !SameIdentity(rootId, freshId)) return FolderFailure(ERROR_INVALID_DATA);
    return out;
}
} // namespace

bool ValidFolderWire(const WireFolder& wire, const std::wstring& folder) {
    if (wire.magic != kFolderMagic || wire.size != sizeof(wire) || wire.flags > 1 ||
        wire.count > kFolderMaxFiles || wire.visited > kFolderMaxEntries) return false;
    if (wire.error && (wire.flags || wire.count || wire.visited || wire.subdirectories ||
                       wire.skipped || wire.volume)) return false;
    const auto accounted = static_cast<uint64_t>(wire.count) + wire.subdirectories + wire.skipped;
    if (accounted > wire.visited || wire.visited - accounted > (wire.flags ? 1u : 0u)) return false;
    if (wire.flags && wire.count != kFolderMaxFiles && wire.visited != kFolderMaxEntries) return false;
    for (size_t i = 0; i < kFolderMaxFiles; ++i) {
        const auto& entry = wire.entries[i];
        const auto end = std::find(std::begin(entry.name), std::end(entry.name), L'\0');
        const bool known = std::any_of(entry.fileId.begin(), entry.fileId.end(), [](uint8_t b) { return b != 0; });
        if (i >= wire.count) {
            if (known || std::any_of(std::begin(entry.name), std::end(entry.name), [](wchar_t c) { return c != 0; }))
                return false;
            continue;
        }
        if (!known || end == std::end(entry.name)) return false;
        const std::wstring_view name(entry.name, static_cast<size_t>(end - std::begin(entry.name)));
        if (!FolderNameEligible(folder, name) ||
            std::any_of(end, std::end(entry.name), [](wchar_t c) { return c != 0; })) return false;
        for (size_t j = 0; j < i; ++j)
            if (name == wire.entries[j].name) return false;
    }
    return true;
}
int RunFolderWorker(const std::wstring& folder) {
    WireFolder wire{};
    try { wire = EnumerateFolder(folder); }
    catch (const std::bad_alloc&) { wire = FolderFailure(ERROR_NOT_ENOUGH_MEMORY); }
    catch (...) { wire = FolderFailure(ERROR_GEN_FAILURE); }
    return WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), &wire, sizeof(wire)) ? 0 : 6;
}

int RunScanWorker(const std::wstring& filename, bool noDebug) {
    ScanResult result{};
    try {
        result = ScanHandles(filename, GetStdHandle(STD_OUTPUT_HANDLE), noDebug);
    } catch (const std::bad_alloc&) {
        result.win32Error = ERROR_NOT_ENOUGH_MEMORY;
        result.partial = true;
    } catch (...) {
        result.win32Error = ERROR_GEN_FAILURE;
        result.partial = true;
    }
    WireResult out{};
    out.size = sizeof(out);
    out.win32Error = result.win32Error;
    out.ntstatus = result.ntstatus;
    out.flags = EncodeScanFlags(result);
    out.inaccessible = result.inaccessible;
    out.inaccessibleDetailsCount = static_cast<uint32_t>(result.inaccessibleProcesses.size());
    for (uint32_t i = 0; i < out.inaccessibleDetailsCount; ++i) {
        const auto& entry = result.inaccessibleProcesses[i];
        out.inaccessibleDetails[i] = {entry.pid, entry.win32Error, entry.creation};
    }
    out.uninspectable = result.uninspectable;
    out.count = static_cast<uint32_t>(std::min<size_t>(result.hits.size(), kMaxHits));
    out.eligibleHandles = result.eligibleHandles;
    out.examinedHandles = result.examinedHandles;
    out.cachedNegativeHandles = result.cachedNegativeHandles;
    out.skippedPathQueries = result.skippedPathQueries;
    out.inaccessibleHandleCandidates = result.inaccessibleHandleCandidates;
    out.duplicateFailures = result.duplicateFailures;
    out.unknownFileTypes = result.unknownFileTypes;
    out.unavailablePaths = result.unavailablePaths;
    out.elapsedMs = result.elapsedMs;
    out.debugPrivilegeStatus = static_cast<uint32_t>(result.debugPrivilegeStatus);
    out.debugPrivilegeError = result.debugPrivilegeError;
    out.workersUsed = result.workersUsed;
    out.slowestOperationMs = result.slowestOperationMs;
    out.slowestOperationPid = result.slowestOperationPid;
    out.slowestOperationStage = static_cast<uint32_t>(result.slowestOperationStage);
    out.targetVolume = result.targetVolume;
    out.targetFileId = result.targetFileId;
    for (uint32_t i = 0; i < out.count; ++i) {
        out.hits[i] = {result.hits[i].pid, static_cast<uint32_t>(result.hits[i].match), result.hits[i].creation};
    }
    auto stdoutHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!stdoutHandle || stdoutHandle == INVALID_HANDLE_VALUE) return 3;
    return WriteAll(stdoutHandle, &out, sizeof(out)) ? 0 : 4;
}

namespace {
void PopulateIsolatedServices(ScanResult& result, const volatile LONG* cancel);
bool SafeServiceText(std::wstring_view text) noexcept {
    for (size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<uint16_t>(text[i]);
        if (c < 32 || (c >= 127 && c <= 159) || c == 0x2028 || c == 0x2029) return false;
        if (c >= 0xd800 && c <= 0xdbff) {
            if (++i == text.size()) return false;
            const auto low = static_cast<uint16_t>(text[i]);
            if (low < 0xdc00 || low > 0xdfff) return false;
        } else if (c >= 0xdc00 && c <= 0xdfff) return false;
    }
    return true;
}
bool SafeMappingName(std::wstring_view name) noexcept {
    if (name.empty() || name.size() > 255 || name == L"." || name == L".." ||
        !SafeServiceText(name)) return false;
    for (const auto c : name) {
        if (c == L'\\' || c == L'/' || c == L':' || c == L'|' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'*' || c == L'?' ||
            (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) ||
            c == 0x200e || c == 0x200f || c == 0x061c) return false;
    }
    return true;
}
bool LiveServiceProcess(HANDLE process, uint64_t creation) noexcept {
    return process && process != INVALID_HANDLE_VALUE && creation &&
           CreationTime(process) == creation && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}
std::wstring_view ServiceDisplayName(const std::vector<std::byte>& storage, const wchar_t* name) noexcept {
    const auto first = reinterpret_cast<uintptr_t>(storage.data());
    const auto address = reinterpret_cast<uintptr_t>(name);
    if (address < first || address - first >= storage.size() || address % alignof(wchar_t)) return {};
    const auto available = (storage.size() - (address - first)) / sizeof(wchar_t);
    const auto limit = std::min<size_t>(available, 257);
    size_t length = 0;
    while (length < limit && name[length]) ++length;
    if (!length || length == limit) return {};
    const std::wstring_view value(name, length);
    return SafeServiceText(value) ? value : std::wstring_view{};
}
} // namespace

std::wstring EncodeServiceRequest(std::span<const ServiceIdentity> request) {
    constexpr wchar_t hex[] = L"0123456789abcdef";
    if (request.empty() || request.size() > kMaxHits) return {};
    std::wstring encoded;
    encoded.reserve(request.size() * 24);
    for (size_t i = 0; i < request.size(); ++i) {
        const auto& id = request[i];
        if (!id.pid || !id.creation) return {};
        for (size_t j = 0; j < i; ++j) if (request[j].pid == id.pid) return {};
        for (int shift = 28; shift >= 0; shift -= 4) encoded.push_back(hex[(id.pid >> shift) & 15u]);
        for (int shift = 60; shift >= 0; shift -= 4) encoded.push_back(hex[(id.creation >> shift) & 15u]);
    }
    return encoded;
}
bool DecodeServiceRequest(std::wstring_view encoded, std::vector<ServiceIdentity>& request) {
    request.clear();
    if (encoded.empty() || encoded.size() % 24 || encoded.size() / 24 > kMaxHits) return false;
    std::vector<ServiceIdentity> parsed;
    parsed.reserve(encoded.size() / 24);
    for (size_t offset = 0; offset < encoded.size(); offset += 24) {
        ServiceIdentity id{};
        for (size_t i = 0; i < 24; ++i) {
            const wchar_t c = encoded[offset + i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
            const auto digit = static_cast<uint32_t>(c <= L'9' ? c - L'0' : c - L'a' + 10);
            if (i < 8) id.pid = (id.pid << 4) | digit;
            else id.creation = (id.creation << 4) | digit;
        }
        if (!id.pid || !id.creation ||
            std::any_of(parsed.begin(), parsed.end(), [&](const ServiceIdentity& other) { return other.pid == id.pid; }))
            return false;
        parsed.push_back(id);
    }
    request = std::move(parsed);
    return true;
}
namespace {
bool ValidMetadataWire(const WireServiceResult& wire, std::span<const ServiceIdentity> request,
                       bool mappingNames) noexcept {
    if (wire.magic != (mappingNames ? kMappingNamesMagic : kServiceMagic) ||
        wire.size != sizeof(wire) || request.empty() ||
        request.size() > kMaxHits || wire.count != request.size() || wire.used > kServiceTextCapacity) return false;
    uint32_t consumed = 0;
    for (size_t i = 0; i < request.size(); ++i) {
        const auto& entry = wire.entries[i];
        if (!entry.pid || !entry.creation || entry.pid != request[i].pid || entry.creation != request[i].creation)
            return false;
        for (size_t j = 0; j < i; ++j) if (wire.entries[j].pid == entry.pid) return false;
        if (entry.length == kServiceUnavailable) continue;
        if (entry.length > wire.used - consumed) return false;
        const std::wstring_view value(wire.text + consumed, entry.length);
        if (mappingNames ? !SafeMappingName(value) : !SafeServiceText(value)) return false;
        consumed += entry.length;
    }
    return consumed == wire.used;
}
}
bool ValidServiceWire(const WireServiceResult& wire, std::span<const ServiceIdentity> request) noexcept {
    return ValidMetadataWire(wire, request, false);
}
bool ValidMappingNamesWire(const WireServiceResult& wire, std::span<const ServiceIdentity> request) noexcept {
    return ValidMetadataWire(wire, request, true);
}

int RunMappingNamesWorker(std::wstring_view encoded) {
    try {
        if (RequireOrdinaryToken() != ERROR_SUCCESS) return 2;
        std::vector<ServiceIdentity> request;
        if (!DecodeServiceRequest(encoded, request)) return 2;
        WireServiceResult wire{};
        wire.magic = kMappingNamesMagic;
        wire.size = sizeof(wire);
        wire.count = static_cast<uint32_t>(request.size());
        std::wstring path(32768, L'\0');
        for (size_t i = 0; i < request.size(); ++i) {
            const auto& id = request[i];
            auto& entry = wire.entries[i];
            entry.pid = id.pid;
            entry.creation = id.creation;
            const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, id.pid));
            if (!LiveServiceProcess(process.get(), id.creation) || GetProcessId(process.get()) != id.pid)
                continue;
            DWORD length = static_cast<DWORD>(path.size());
            if (!QueryFullProcessImageNameW(process.get(), 0, path.data(), &length) ||
                !length || length >= path.size() || !LiveServiceProcess(process.get(), id.creation))
                continue;
            const std::wstring_view full(path.data(), length);
            const auto slash = full.find_last_of(L"\\/");
            const auto name = slash == std::wstring_view::npos ? full : full.substr(slash + 1);
            if (!SafeMappingName(name) || name.size() > kServiceTextCapacity - wire.used) continue;
            std::memcpy(wire.text + wire.used, name.data(), name.size() * sizeof(wchar_t));
            entry.length = static_cast<uint32_t>(name.size());
            wire.used += entry.length;
        }
        if (!ValidMappingNamesWire(wire, request)) return 5;
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!output || output == INVALID_HANDLE_VALUE) return 3;
        return WriteAll(output, &wire, sizeof(wire)) ? 0 : 4;
    } catch (...) { return 5; }
}

int RunServiceWorker(std::wstring_view encoded) {
    try {
        std::vector<ServiceIdentity> request;
        if (!DecodeServiceRequest(encoded, request)) return 2;
        WireServiceResult wire{};
        wire.size = sizeof(wire);
        wire.count = static_cast<uint32_t>(request.size());
        std::vector<Handle> processes(request.size());
        std::vector<std::wstring> names(request.size());
        std::vector<bool> unavailable(request.size(), true);
        bool anyLive = false;
        for (size_t i = 0; i < request.size(); ++i) {
            const auto& id = request[i];
            wire.entries[i].pid = id.pid;
            wire.entries[i].creation = id.creation;
            Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, id.pid));
            if (!LiveServiceProcess(process.get(), id.creation)) continue;
            processes[i] = std::move(process);
            anyLive = true;
        }
        if (anyLive) {
            const SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
            if (scm) {
                ServiceHandle closeScm(scm);
                DWORD bytes = 0, count = 0, resume = 0;
                if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                           nullptr, 0, &bytes, &count, &resume, nullptr) &&
                    GetLastError() == ERROR_MORE_DATA && bytes && bytes <= 4u * 1024u * 1024u) {
                    std::vector<std::byte> storage(bytes);
                    count = resume = 0;
                    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                              reinterpret_cast<LPBYTE>(storage.data()), bytes, &bytes,
                                              &count, &resume, nullptr) &&
                        count <= storage.size() / sizeof(ENUM_SERVICE_STATUS_PROCESSW)) {
                        for (size_t i = 0; i < request.size(); ++i)
                            unavailable[i] = !processes[i].valid();
                        const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(storage.data());
                        for (DWORD i = 0; i < count; ++i) {
                            const auto& status = entries[i].ServiceStatusProcess;
                            if (!status.dwProcessId || (status.dwCurrentState != SERVICE_RUNNING &&
                                status.dwCurrentState != SERVICE_PAUSE_PENDING &&
                                status.dwCurrentState != SERVICE_PAUSED &&
                                status.dwCurrentState != SERVICE_CONTINUE_PENDING)) continue;
                            for (size_t j = 0; j < request.size(); ++j) {
                                if (unavailable[j] || request[j].pid != status.dwProcessId) continue;
                                const auto name = ServiceDisplayName(storage, entries[i].lpDisplayName);
                                auto& value = names[j];
                                const size_t separator = value.empty() ? 0u : 2u;
                                if (!LiveServiceProcess(processes[j].get(), request[j].creation) ||
                                    name.empty() || value.size() + separator + name.size() > kServiceTextCapacity) {
                                    unavailable[j] = true;
                                    value.clear();
                                    continue;
                                }
                                if (separator) value += L", ";
                                value += name;
                            }
                        }
                    }
                }
            }
        }
        for (size_t i = 0; i < request.size(); ++i) {
            const auto& name = names[i];
            if (unavailable[i] || !LiveServiceProcess(processes[i].get(), request[i].creation) ||
                name.size() > kServiceTextCapacity - wire.used) continue;
            wire.entries[i].length = static_cast<uint32_t>(name.size());
            std::copy(name.begin(), name.end(), wire.text + wire.used);
            wire.used += wire.entries[i].length;
        }
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!output || output == INVALID_HANDLE_VALUE) return 3;
        return WriteAll(output, &wire, sizeof(wire)) ? 0 : 4;
    } catch (...) {
        return 5;
    }
}

void PopulateProcessNames(ScanResult& result, const volatile LONG* cancel) {
    // Names are optional; never attribute a recycled or unverifiable PID.
    for (auto& entry : result.inaccessibleProcesses) {
        if (!entry.creation) continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.pid));
        if (!process.valid() || CreationTime(process.get()) != entry.creation) continue;
        std::wstring buf(32768, L'\0');
        DWORD size = static_cast<DWORD>(buf.size());
        if (QueryFullProcessImageNameW(process.get(), 0, buf.data(), &size) && size) {
            buf.resize(size);
            const auto slash = buf.find_last_of(L"\\/");
            entry.image = slash == std::wstring::npos ? std::move(buf) : buf.substr(slash + 1);
        }
    }
    for (auto& hit : result.hits) {
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, hit.pid));
        if (!process.valid()) {
            result.partial = true; // cannot verify that the PID still denotes the same process
            continue;
        }
        const uint64_t now = CreationTime(process.get());
        if (hit.creation && now && hit.creation != now) { // PID reused between scan and display
            hit.pid = 0; // drop evidence rather than attributing it to the new process
            result.partial = true;
            continue;
        }
        if (!hit.creation || !now) {
            // PID alone cannot safely identify a process across the worker
            // boundary. Keep scan evidence but avoid attributing metadata.
            result.partial = true;
            continue;
        }
        std::wstring buf(32768, L'\0');
        DWORD size = static_cast<DWORD>(buf.size());
        if (QueryFullProcessImageNameW(process.get(), 0, buf.data(), &size)) {
            buf.resize(size);
            hit.image = std::move(buf);
        }
    }
    std::erase_if(result.hits, [](const Hit& hit) { return hit.pid == 0; });
    if (result.hits.empty()) return;
    PopulateIsolatedServices(result, cancel);
}

namespace {
template<class Progress>
bool DrainScanProgress(HANDLE pipe, Progress& reader) noexcept {
    std::array<std::byte, 1024> buffer{};
    constexpr size_t limit = Progress::kMaxStreamBytes;
    size_t drained = 0;
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) return true;
            reader.invalidate(); return false;
        }
        if (!available) return true;
        if (drained >= limit) { reader.invalidate(); return false; }
        const auto count = static_cast<DWORD>((std::min)({size_t{available}, buffer.size(), limit - drained}));
        DWORD received = 0;
        if (!ReadFile(pipe, buffer.data(), count, &received, nullptr) || !received || received > count) {
            reader.invalidate(); return false;
        }
        drained += received;
        if (!reader.append({buffer.data(), received})) return false;
    }
}
template<class Wire, class Progress = ScanProgressReader>
ScanResult RunWorkerTransport(const std::wstring& arguments, const volatile LONG* cancel, Wire& wire,
                              DWORD deadlineMs, Progress* progress = nullptr, HANDLE inputReference = nullptr) {
    ScanResult result{};
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)) {
        result.canceled = true;
        result.partial = true;
        return result;
    }
    const std::wstring exe = ModuleName();
    if (exe.empty()) { result.win32Error = ERROR_BAD_PATHNAME; return result; }
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rawRead = nullptr, rawWrite = nullptr;
    if (!CreatePipe(&rawRead, &rawWrite, &sa, 8192)) { result.win32Error = GetLastError(); return result; }
    Handle read(rawRead), write(rawWrite);
    if (!SetHandleInformation(read.get(), HANDLE_FLAG_INHERIT, 0)) {
        result.win32Error = GetLastError(); return result;
    }
    // Standard input/error must also be valid inherited handles when
    // STARTF_USESTDHANDLES is set. Use NUL unless a retained reference was
    // explicitly provided for stdin. Only stdout carries the bounded reply.
    Handle nullInput;
    if (inputReference) {
        HANDLE raw = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), inputReference, GetCurrentProcess(), &raw,
                             0, TRUE, DUPLICATE_SAME_ACCESS)) {
            result.win32Error = GetLastError(); return result;
        }
        nullInput.reset(raw);
        if (!nullInput.valid() || !D3SameObject(inputReference, nullInput.get())) {
            result.win32Error = ERROR_INVALID_DATA; return result;
        }
    } else {
        nullInput.reset(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    }
    Handle nullError(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!nullInput.valid() || !nullError.valid()) {
        result.win32Error = GetLastError(); return result;
    }
    // Only these three standard handles can reach the worker. D4 may use stdin
    // for an existing object reference, never for a target process handle.
    SIZE_T attrsSize = 0;
    if (InitializeProcThreadAttributeList(nullptr, 1, 0, &attrsSize) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || !attrsSize) {
        result.win32Error = ERROR_INVALID_DATA; return result;
    }
    std::vector<std::byte> attrStorage(attrsSize);
    auto* attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrStorage.data());
    if (!attrs || !InitializeProcThreadAttributeList(attrs, 1, 0, &attrsSize)) {
        result.win32Error = GetLastError(); return result;
    }
    struct AttrGuard { LPPROC_THREAD_ATTRIBUTE_LIST p; ~AttrGuard() { DeleteProcThreadAttributeList(p); } } attrsGuard{attrs};
    HANDLE inherited[] = {write.get(), nullInput.get(), nullError.get()};
    if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherited, sizeof(inherited), nullptr, nullptr)) {
        result.win32Error = GetLastError(); return result;
    }
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdOutput = write.get();
    si.StartupInfo.hStdError = nullError.get();
    si.StartupInfo.hStdInput = nullInput.get();
    si.lpAttributeList = attrs;
    PROCESS_INFORMATION pi{};
    std::wstring command = QuoteArgument(exe) + arguments;
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                        nullptr, nullptr, &si.StartupInfo, &pi)) {
        result.win32Error = GetLastError(); return result;
    }
    Handle process(pi.hProcess), thread(pi.hThread);
    write.reset(); // End-of-file when child closes its one output handle.
    if (inputReference) nullInput.reset();
    Handle job(CreateJobObjectW(nullptr, nullptr));
    if (job.valid()) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limit, sizeof(limit))) {
            if (!AssignProcessToJobObject(job.get(), process.get())) {
                // Already assigned by a parent job on some Windows runners.
                // The explicit watchdog below still applies.
            }
        }
    }
    const ULONGLONG started = GetTickCount64();
    for (;;) {
        if (progress && !DrainScanProgress(read.get(), *progress)) {
            result.win32Error = ERROR_INVALID_DATA; result.partial = true;
            TerminateProcess(process.get(), ERROR_INVALID_DATA);
            break;
        }
        const DWORD wait = WaitForSingleObject(process.get(), kScanPollMs);
        if (wait == WAIT_OBJECT_0) break;
        if (wait == WAIT_FAILED) { result.win32Error = GetLastError(); break; }
        if ((cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)) ||
            GetTickCount64() - started >= deadlineMs) {
            result.canceled = cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0);
            result.timeout = !result.canceled;
            result.partial = true;
            // ONLY our own diagnostic worker is terminated, never any process
            // found in the user's filesystem scan.
            TerminateProcess(process.get(), ERROR_TIMEOUT);
            break;
        }
    }
    // A worker stuck in a kernel driver may resist termination. Do not make
    // the GUI wait indefinitely for the process or pipe in that case.
    const bool exited = WaitForSingleObject(process.get(), 1000) == WAIT_OBJECT_0;
    if (progress && !DrainScanProgress(read.get(), *progress)) {
        result.win32Error = ERROR_INVALID_DATA; result.partial = true;
        return result;
    }
    if (!exited) {
        result.timeout = true; result.partial = true; result.win32Error = ERROR_TIMEOUT;
        return result;
    }
    if (result.canceled || result.timeout || result.win32Error) return result;
    DWORD code = 0;
    if (!GetExitCodeProcess(process.get(), &code) || code != 0) {
        result.win32Error = ERROR_GEN_FAILURE; result.partial = true; return result;
    }
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)) {
        result.canceled = true; result.partial = true; return result;
    }
    if (progress) {
        if constexpr (std::is_same_v<Wire, std::remove_cvref_t<decltype(*progress->terminal())>>) {
            if (const auto* terminal = progress->terminal()) wire = *terminal;
            else { progress->invalidate(); result.win32Error = ERROR_INVALID_DATA; result.partial = true; }
        } else {
            progress->invalidate(); result.win32Error = ERROR_INVALID_DATA; result.partial = true;
        }
    } else {
        DWORD available = 0;
        if (!PeekNamedPipe(read.get(), nullptr, 0, nullptr, &available, nullptr) ||
            available != sizeof(wire) || !ReadAll(read.get(), &wire, sizeof(wire))) {
            result.win32Error = ERROR_INVALID_DATA; result.partial = true;
        }
    }
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)) {
        result.canceled = true; result.partial = true;
    }
    return result;
}

void PopulateIsolatedServices(ScanResult& result, const volatile LONG* cancel) {
    std::vector<ServiceIdentity> request;
    std::vector<size_t> indices;
    std::vector<Handle> processes;
    for (size_t i = 0; i < result.hits.size(); ++i) {
        auto& hit = result.hits[i];
        hit.service.clear();
        hit.serviceMetadataUnavailable = true;
        if (!RecordedImageAvailable(hit)) continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, hit.pid));
        if (!LiveServiceProcess(process.get(), hit.creation)) continue;
        request.push_back({hit.pid, hit.creation});
        indices.push_back(i);
        processes.push_back(std::move(process));
    }
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)) {
        result.canceled = true;
        result.partial = true;
        return;
    }
    if (request.empty()) return;
    const auto encoded = EncodeServiceRequest(request);
    if (encoded.empty()) return;
    WireServiceResult wire{};
    const auto transport = RunWorkerTransport(L" --service-worker " + QuoteArgument(encoded), cancel, wire,
                                              kServiceDeadlineMs);
    if (transport.canceled ||
        (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0))) {
        result.canceled = true;
        result.partial = true;
        return;
    }
    if (transport.timeout || transport.win32Error || !ValidServiceWire(wire, request)) return;
    uint32_t offset = 0;
    for (size_t i = 0; i < request.size(); ++i) {
        const auto length = wire.entries[i].length;
        if (length == kServiceUnavailable) continue;
        auto& hit = result.hits[indices[i]];
        if (LiveServiceProcess(processes[i].get(), hit.creation)) {
            hit.service.assign(wire.text + offset, length);
            hit.serviceMetadataUnavailable = false;
        }
        offset += length;
    }
}
} // namespace

namespace {
MappingSweep MappingFailure(DWORD error, uint32_t flags = 0) noexcept {
    MappingSweep result{};
    result.error = error ? error : ERROR_GEN_FAILURE;
    result.flags = flags;
    return result;
}
bool MappingDecimal(std::wstring_view text, uint64_t& value) noexcept {
    value = 0;
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == L'0')) return false;
    for (const auto c : text) {
        if (c < L'0' || c > L'9') return false;
        const auto digit = static_cast<uint64_t>(c - L'0');
        if (value > ((std::numeric_limits<uint64_t>::max)() - digit) / 10) return false;
        value = value * 10 + digit;
    }
    return value != 0;
}
DWORD MappingRemaining(ULONGLONG deadline) noexcept {
    const auto now = GetTickCount64();
    if (deadline <= now || deadline - now > kMappingSweepBudgetMs) return 0;
    return static_cast<DWORD>(deadline - now);
}
MappingSweep ObserveMappingRequest(const std::wstring& filename, const TargetIdentity& expected,
                                  uint32_t pid, ULONGLONG deadline) {
    if (!MappingRemaining(deadline)) return MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
    auto error = CheckProbePath(filename);
    if (error) return MappingFailure(error);
    const Handle pinned(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!pinned.valid()) return MappingFailure(GetLastError());
    const auto checked = CheckProbeHandle(pinned.get(), expected);
    if (checked.error) return MappingFailure(checked.error);
    const auto target = NativeMappingTargetPath(pinned.get());
    if (!target.valid()) return MappingFailure(ERROR_NOT_SUPPORTED);
    const auto remaining = MappingRemaining(deadline);
    if (!remaining) return MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
    const std::array pids{pid};
    auto result = pid ? ObserveMappingProcessList(target, pids, remaining) :
                        ObserveMappingSnapshot(target, remaining);
    if (!MappingRemaining(deadline)) return MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
    error = CheckProbePath(filename);
    if (error) return MappingFailure(error);
    const Handle current(CreateFileW(filename.c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!current.valid()) return MappingFailure(GetLastError());
    const auto verified = CheckProbeHandle(current.get(), expected);
    if (verified.error) return MappingFailure(verified.error);
    const auto currentPaths = NativeMappingTargetPath(current.get());
    if (currentPaths.normalized != target.normalized || currentPaths.opened != target.opened)
        return MappingFailure(ERROR_FILE_INVALID);
    if (!MappingRemaining(deadline)) return MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
    return result;
}
int WriteMappingReply(const MappingSweep& result) {
    MappingWire wire{};
    if (!EncodeMappingWire(result, wire)) return 5;
    return WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), wire.data(), sizeof(wire)) ? 0 : 6;
}
}

int RunMappingWorker(const std::wstring& filename, std::wstring_view identity,
                     std::wstring_view deadlineText) {
    try {
        TargetIdentity expected{};
        uint64_t deadline = 0;
        if (!ParseIdentity(identity, expected) || !MappingDecimal(deadlineText, deadline)) return 2;
        const DWORD token = RequireOrdinaryToken();
        if (token) return WriteMappingReply(MappingFailure(token));
        return WriteMappingReply(ObserveMappingRequest(filename, expected, 0, deadline));
    } catch (...) { return 5; }
}

#ifdef LOCKPEEK_UI_REGRESSION_TESTS
int RunMappingTestWorker(const std::wstring& filename, std::wstring_view identity,
                         std::wstring_view pidText, std::wstring_view deadlineText) {
    try {
        TargetIdentity expected{};
        uint64_t pid = 0, deadline = 0;
        if (!ParseIdentity(identity, expected) || !MappingDecimal(pidText, pid) ||
            pid > UINT32_MAX || !MappingDecimal(deadlineText, deadline)) return 2;
        return WriteMappingReply(ObserveMappingRequest(filename, expected, static_cast<uint32_t>(pid), deadline));
    } catch (...) {
        return 5;
    }
}

#endif
namespace {
MappingSweep RunMappingTransport(const std::wstring& filename, const TargetIdentity& expected,
    uint32_t ownedPid, ULONGLONG deadline, const volatile LONG* cancel) {
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0))
        return MappingFailure(ERROR_CANCELLED, MappingCanceled);
    if (!UsableIdentity(expected) || !RevealPathEligible(filename))
        return MappingFailure(ERROR_INVALID_PARAMETER);
    const auto remaining = MappingRemaining(deadline);
    if (!remaining) return MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
    MappingWire wire{};
    std::wstring command;
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    if (ownedPid) command = L" --mapping-test-worker " + QuoteArgument(filename) +
        L" " + EncodeIdentity(expected) + L" " + std::to_wstring(ownedPid);
    else
#endif
    {
        if (ownedPid) return MappingFailure(ERROR_INVALID_PARAMETER);
        const DWORD token = RequireOrdinaryToken();
        if (token) return MappingFailure(token);
        command = L" --mapping-worker " + QuoteArgument(filename) + L" " + EncodeIdentity(expected);
    }
    const auto transport = RunWorkerTransport(command + L" " + std::to_wstring(deadline),
        cancel, wire, remaining);
    if (transport.canceled) return MappingFailure(ERROR_CANCELLED, MappingCanceled);
    if (transport.timeout || !MappingRemaining(deadline))
        return MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
    if (transport.win32Error) return MappingFailure(transport.win32Error);
    MappingSweep result{};
    if (!DecodeMappingWire(std::as_bytes(std::span{wire}), result))
        return MappingFailure(ERROR_INVALID_DATA);
    if (ownedPid && (result.requested > 1 || (!result.error && result.requested != 1) ||
        (result.flags & MappingSnapshotIncomplete) ||
        (result.count && result.hits[0].pid != ownedPid)))
        return MappingFailure(ERROR_INVALID_DATA);
    if (result.error) return MappingFailure(result.error, result.flags & (MappingTimedOut | MappingCanceled));
    return result;
}
}
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
MappingSweep RunIsolatedMappingTest(const std::wstring& filename, const TargetIdentity& expected,
    uint32_t ownedPid, ULONGLONG deadline, const volatile LONG* cancel) {
    if (!ownedPid) return MappingFailure(ERROR_INVALID_PARAMETER);
    return RunMappingTransport(filename, expected, ownedPid, deadline, cancel);
}
#endif

DeleteProbeResult RunIsolatedDeleteProbe(const std::wstring& filename, const TargetIdentity& expected,
                                        const volatile LONG* cancel) {
    if (!UsableIdentity(expected)) return {DeleteProbeStatus::Unavailable, ERROR_INVALID_DATA};
    if (!RevealPathEligible(filename)) return {DeleteProbeStatus::Unsupported, ERROR_NOT_SUPPORTED};
    WireDeleteProbe wire{};
    const auto transport = RunWorkerTransport(L" --delete-probe-worker " + QuoteArgument(filename) +
                                               L" " + EncodeIdentity(expected), cancel, wire,
                                               kDeleteProbeDeadlineMs);
    if (transport.canceled) return {DeleteProbeStatus::Canceled, ERROR_CANCELLED};
    if (transport.timeout) return {DeleteProbeStatus::TimedOut, ERROR_TIMEOUT};
    if (transport.win32Error) return {DeleteProbeStatus::Unavailable, transport.win32Error};
    if (!ValidDeleteProbeWire(wire, expected)) return {DeleteProbeStatus::Unavailable, ERROR_INVALID_DATA};
    return {static_cast<DeleteProbeStatus>(wire.status), wire.error};
}

namespace {
D3ReviewResult RunD3ReviewTransport(const std::wstring& filename, const D3Selection& selection,
                                  const std::wstring& expectedImage, const volatile LONG* cancel) {
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0))
        return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    if (!selection.generation || !selection.process.pid || selection.process.pid == GetCurrentProcessId() ||
        !selection.process.creation || !UsableIdentity(selection.file) || !RevealPathEligible(filename))
        return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    if (!D3NoThreadToken()) return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    const std::array request{selection.process};
    WireD3Review wire{};
    const bool force = !expectedImage.empty();
    std::wstring command = force ? L" --d3-preflight-worker " : L" --d3-review-worker ";
    command += QuoteArgument(filename) + L" " + EncodeIdentity(selection.file) + L" " + EncodeServiceRequest(request);
    if (force) {
        if (!D3PlainImage(expectedImage)) return {D3ReviewStatus::RoleUnavailable, ERROR_NOT_SUPPORTED};
        command += L" " + QuoteArgument(expectedImage);
    }
    const auto transport = RunWorkerTransport(command, cancel, wire, kD3ReviewDeadlineMs);
    if (transport.canceled) return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    if (transport.timeout) return {D3ReviewStatus::TimedOut, ERROR_TIMEOUT};
    if (transport.win32Error) return {D3ReviewStatus::Unavailable, transport.win32Error};
    if (!ValidD3Review(wire, selection, force)) return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    return {static_cast<D3ReviewStatus>(wire.status), wire.error, wire.observedAt, wire.scope};
}
bool D3Canceled(const volatile LONG* cancel) noexcept {
    return cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0);
}
bool D3Fresh(ULONGLONG at, ULONGLONG maxAge) noexcept {
    const auto now = GetTickCount64();
    return at && now >= at && now - at <= maxAge;
}
// The file check runs in a newly launched ordinary worker inheriting the
// current primary context, never the elevated diagnostic scanner. Bound its
// runtime by the remaining confirmation and scoped evidence budgets; any
// transport uncertainty is a refusal, not a successful identity observation.
D3ReviewResult D3FinalFileCheck(const std::wstring& filename, const D3Selection& selection,
    ULONGLONG confirmedFrom, ULONGLONG observedAt, const volatile LONG* cancel, bool elevated = false) {
    const auto now = GetTickCount64();
    if (D3Canceled(cancel) || !confirmedFrom || !observedAt || now < confirmedFrom || now < observedAt ||
        now - confirmedFrom >= 30000 || now - observedAt >= kD3PreflightFreshMs)
        return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    if (!D3NoThreadToken()) return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    const auto remaining = static_cast<DWORD>(std::min(30000ULL - (now - confirmedFrom),
        kD3PreflightFreshMs - (now - observedAt)));
    WireDeleteProbe wire{};
    const auto transport = RunWorkerTransport((elevated ? L" --d4-elevated-final-file-worker " : L" --d3-final-file-worker ") + QuoteArgument(filename) +
        L" " + EncodeIdentity(selection.file), cancel, wire, remaining);
    if (transport.canceled) return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    if (transport.timeout) return {D3ReviewStatus::TimedOut, ERROR_TIMEOUT};
    if (transport.win32Error) return {D3ReviewStatus::Unavailable, transport.win32Error};
    if (wire.magic != kD3FinalFileMagic) return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    wire.magic = kDeleteProbeMagic; // reuse the strict common attribute reply validator
    if (!ValidDeleteProbeWire(wire, selection.file)) return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    switch (static_cast<DeleteProbeStatus>(wire.status)) {
    case DeleteProbeStatus::Opened: return {D3ReviewStatus::IdentityOnly, ERROR_SUCCESS};
    case DeleteProbeStatus::Changed:
    case DeleteProbeStatus::Missing: return {D3ReviewStatus::FileChanged, wire.error};
    case DeleteProbeStatus::Unsupported:
    case DeleteProbeStatus::PreflightFailed: return {D3ReviewStatus::Unavailable, wire.error};
    default: return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    }
}
struct D3ActionContext {
    D3TokenFacts caller{}, target{};
};
bool D3CurrentActionContext(HANDLE target, const D3Selection& selection, D3ActionContext& facts, bool elevated = false) {
    if (!D3NoThreadToken()) return false;
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
    const Handle caller(raw);
    raw = nullptr;
    if (!OpenProcessToken(target, TOKEN_QUERY, &raw)) return false;
    const Handle token(raw);
    auto& a = facts.caller;
    auto& b = facts.target;
    DWORD callerSession = 0, targetSession = 0;
    return (elevated ?
        (ObserveD3Token(token.get(), b) && D4CallerMatchesTarget(caller.get(), a, b, true) &&
         D3InteractiveToken(token.get(), b)) :
        (ObserveD3Token(caller.get(), a) && ObserveD3Token(token.get(), b) &&
         D3SameContext(a, b) && D3InteractiveToken(caller.get(), a) && D3InteractiveToken(token.get(), b))) &&
        ProcessIdToSessionId(GetCurrentProcessId(), &callerSession) && callerSession == a.session &&
        ProcessIdToSessionId(selection.process.pid, &targetSession) && targetSession == b.session;
}
// The caller's background thread retains the query object across the isolated
// read-only worker. Acquire actual termination access only after that review;
// the new reference must denote the same still-live process object.
D3ReviewResult D3ExecuteConfirmed(const std::wstring& filename, const D3Selection& selection,
    const std::wstring& image, ULONGLONG confirmedFrom, const volatile LONG* cancel, HANDLE ownedFixture
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    , bool (*beforeFinalFile)(void*) = nullptr, void* fixtureContext = nullptr
#endif
    ) {
    const auto authorized = [&] {
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        if (ownedFixture) return true;
#endif
        return kD3ForceUiAvailable && LoadPreferences().forceClose;
    };
    if (!authorized()) return {D3ReviewStatus::ActionDenied, ERROR_ACCESS_DENIED};
    if (D3Canceled(cancel) || !D3Fresh(confirmedFrom, 30000)) return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    if (!selection.generation || !selection.process.pid || selection.process.pid == GetCurrentProcessId() ||
        !selection.process.creation || !UsableIdentity(selection.file) || !D3PlainImage(image))
        return {D3ReviewStatus::Excluded, ERROR_INVALID_DATA};
    const Handle query(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, selection.process.pid));
    if (!query.valid()) return {D3ReviewStatus::Unavailable, GetLastError()};
    auto identity = D3ProcessIdentity(query.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return identity;
    auto protection = D3ProcessProtection(query.get());
    if (protection.status != D3ReviewStatus::IdentityOnly) return protection;
    D3ActionContext initial{};
    if (!D3CurrentActionContext(query.get(), selection, initial))
        return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    if (D3Image(query.get()) != image ||
        (ownedFixture && !D3SameObject(ownedFixture, query.get())))
        return {D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA};
    const auto ready = RunD3ReviewTransport(filename, selection, image, cancel);
    if (ready.status != D3ReviewStatus::ForceReady) return ready;
    if (!authorized() || D3Canceled(cancel) || !D3Fresh(confirmedFrom, 30000) ||
        !D3Fresh(ready.observedAt, kD3PreflightFreshMs))
        return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    // Reacquire actual rights under the current effective context after the
    // isolated check. A previous successful open is not carried as authority.
    D3ActionContext beforeOpen{};
    if (!D3CurrentActionContext(query.get(), selection, beforeOpen) ||
        !D3SameTokenObservation(initial.caller, beforeOpen.caller) ||
        !D3SameTokenObservation(initial.target, beforeOpen.target))
        return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    const Handle action(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                    FALSE, selection.process.pid));
    if (!action.valid()) return {D3ReviewStatus::ActionDenied, GetLastError()};
    if (!D3SameObject(query.get(), action.get()) ||
        (ownedFixture && !D3SameObject(ownedFixture, action.get())))
        return {D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA};
    identity = D3ProcessIdentity(action.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return identity;
    protection = D3ProcessProtection(action.get());
    if (protection.status != D3ReviewStatus::IdentityOnly) return protection;
    D3ActionContext final{};
    if (!D3CurrentActionContext(action.get(), selection, final) ||
        !D3SameTokenObservation(beforeOpen.caller, final.caller) ||
        !D3SameTokenObservation(beforeOpen.target, final.target))
        return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    if (D3Image(action.get()) != image) return {D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA};
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    // Test-only deterministic interleaving: the owned fixture may replace
    // its own pathname after ForceReady and after process/rights validation.
    if (ownedFixture && beforeFinalFile && !beforeFinalFile(fixtureContext))
        return {D3ReviewStatus::Unavailable, ERROR_GEN_FAILURE};
#endif
    const auto file = D3FinalFileCheck(filename, selection, confirmedFrom, ready.observedAt, cancel);
    if (file.status != D3ReviewStatus::IdentityOnly || file.error) return file;
    // The final attribute worker has no action rights. Recheck the retained
    // process and unchanged effective context after its bounded observation.
    identity = D3ProcessIdentity(action.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return identity;
    protection = D3ProcessProtection(action.get());
    if (protection.status != D3ReviewStatus::IdentityOnly) return protection;
    D3ActionContext atAction{};
    if (!D3CurrentActionContext(action.get(), selection, atAction) ||
        !D3SameTokenObservation(final.caller, atAction.caller) ||
        !D3SameTokenObservation(final.target, atAction.target))
        return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    if (D3Image(action.get()) != image) return {D3ReviewStatus::ProcessChanged, ERROR_INVALID_DATA};
    if (!authorized() || D3Canceled(cancel) || !D3Fresh(confirmedFrom, 30000) || !D3Fresh(ready.observedAt, kD3PreflightFreshMs))
        return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    // Point-in-time file/holder/role checks cannot freeze the namespace.
    // Exactly one call, to the independently acquired retained object. Never
    // retry on error; an asynchronous request alone is not observed termination.
    if (!TerminateProcess(action.get(), ERROR_CANCELLED))
        return {D3ReviewStatus::TerminationFailed, GetLastError()};
    const DWORD wait = WaitForSingleObject(action.get(), 3000);
    if (wait == WAIT_OBJECT_0) return {D3ReviewStatus::Terminated, ERROR_SUCCESS};
    return {D3ReviewStatus::TerminationUnconfirmed, wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError()};
}
D4ReviewResult RunD4PreflightTransport(const std::wstring& filename, const D4Selection& selection,
    const std::wstring& expectedImage, const volatile LONG* cancel, HANDLE retainedObject = nullptr, bool elevated = false) {
    if (D3Canceled(cancel)) return {D4ReviewStatus::Canceled, ERROR_CANCELLED};
    if (!selection.generation || !selection.process.pid || selection.process.pid == GetCurrentProcessId() ||
        !selection.process.creation || !UsableIdentity(selection.file) ||
        !D3PlainImage(expectedImage) || !RevealPathEligible(filename))
        return {D4ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    if (!D3NoThreadToken()) return {D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    const std::array request{selection.process};
    WireD4Review wire{};
    if ((retainedObject && !selection.slot) || (!retainedObject && selection.slot))
        return {D4ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    std::wstring command = elevated ?
        (retainedObject ? L" --d4-elevated-pinned-preflight-worker " : L" --d4-elevated-preflight-worker ") :
        (retainedObject ? L" --d4-pinned-preflight-worker " : L" --d4-preflight-worker ");
    command += QuoteArgument(filename) + L" " +
        EncodeIdentity(selection.file) + L" " + EncodeServiceRequest(request) + L" " +
        QuoteArgument(expectedImage);
    if (retainedObject) command += L" " + std::to_wstring(selection.slot);
    const auto transport = RunWorkerTransport(command, cancel, wire, kD3ReviewDeadlineMs,
        static_cast<ScanProgressReader*>(nullptr), retainedObject);
    if (transport.canceled) return {D4ReviewStatus::Canceled, ERROR_CANCELLED};
    if (transport.timeout) return {D4ReviewStatus::TimedOut, ERROR_TIMEOUT};
   if (transport.win32Error) return {D4ReviewStatus::Unavailable, transport.win32Error};
    if (!ValidD4Review(wire, selection)) return {D4ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    return {static_cast<D4ReviewStatus>(wire.status), wire.error, wire.observedAt, wire.slot, wire.scope};
}
D4SlotAfter ObserveD4SlotAfter(HANDLE process, uintptr_t slot, HANDLE expected) noexcept {
    HANDLE raw = nullptr;
    if (!DuplicateHandle(process, reinterpret_cast<HANDLE>(slot), GetCurrentProcess(), &raw,
                         0, FALSE, DUPLICATE_SAME_ACCESS)) {
        const DWORD error = GetLastError();
        return error == ERROR_INVALID_HANDLE ? D4SlotAfter::Absent : D4SlotAfter::Unknown;
    }
    const Handle observed(raw);
    if (!observed.valid()) return D4SlotAfter::Unknown;
    bool equal = false;
    if (!D3CompareObjects(observed.get(), expected, equal)) return D4SlotAfter::Unknown;
    return equal ? D4SlotAfter::ExpectedPresent : D4SlotAfter::DifferentObject;
}
// Local, one-shot executor. The only source-close call is the single
// DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE) below; there is no retry path.
D4CloseResult D4ExecuteConfirmed(const std::wstring& filename, const D4Selection& selection,
    const std::wstring& image, std::shared_ptr<D4RetainedObject> confirmedObject,
    bool sessionOptIn, ULONGLONG confirmedFrom, const volatile LONG* cancel, HANDLE ownedFixture, std::wstring_view origin
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    , bool (*beforeClose)(void*) = nullptr, void* fixtureContext = nullptr,
    HANDLE destinationOverride = nullptr
#endif
    ) {
    const auto refused = [](DWORD error) {
        return D4CloseResult{D4CloseStatus::Refused, error ? error : ERROR_GEN_FAILURE};
    };
    const auto canceled = [] {
        return D4CloseResult{D4CloseStatus::Canceled, ERROR_CANCELLED};
    };
    const auto accessDenied = [] {
        return D4CloseResult{D4CloseStatus::ActionAccessDeniedBeforeClose, ERROR_ACCESS_DENIED};
    };
    const bool elevated = !origin.empty();
    const auto authorized = [&] {
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        if (ownedFixture) return true;
#endif
        return kD4HandleCloseUiAvailable && sessionOptIn;
    };
    if (!authorized() || (elevated && !ValidateD4ElevationOrigin(origin)))
        return refused(ERROR_ACCESS_DENIED);
    if (D3Canceled(cancel) || !D3Fresh(confirmedFrom, 30000)) return canceled();
    if (!selection.generation || !selection.process.pid ||
        selection.process.pid == GetCurrentProcessId() || !selection.process.creation ||
        !UsableIdentity(selection.file) || !selection.slot || !D3PlainImage(image) ||
        !confirmedObject || !confirmedObject->value || confirmedObject->value == INVALID_HANDLE_VALUE)
        return refused(ERROR_INVALID_DATA);
    const D3Selection d3sel{selection.process, selection.file, selection.generation};
    const Handle query(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE,
                                   selection.process.pid));
    if (!query.valid()) {
        const DWORD error = GetLastError();
        return error == ERROR_ACCESS_DENIED ? accessDenied() : refused(error);
    }
    auto identity = D3ProcessIdentity(query.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return refused(identity.error);
    auto protection = D3ProcessProtection(query.get());
    if (protection.status != D3ReviewStatus::IdentityOnly) return refused(protection.error);
    D3ActionContext initial{};
    if (!D3CurrentActionContext(query.get(), d3sel, initial, elevated)) return refused(ERROR_ACCESS_DENIED);
    if (D3Image(query.get()) != image ||
        (ownedFixture && !D3SameObject(ownedFixture, query.get())))
        return refused(ERROR_INVALID_DATA);
    const auto preflight = RunD4PreflightTransport(filename, selection, image, cancel,
                                                   confirmedObject->value, elevated);
    if (preflight.status == D4ReviewStatus::Canceled) return canceled();
    if (preflight.status == D4ReviewStatus::ActionAccessDenied && preflight.error == ERROR_ACCESS_DENIED)
        return accessDenied();
    if (preflight.status != D4ReviewStatus::Eligible || preflight.error ||
        preflight.slot != selection.slot || !preflight.observedAt)
        return refused(preflight.error ? preflight.error : ERROR_INVALID_DATA);
    if (!authorized() || D3Canceled(cancel) || !D3Fresh(confirmedFrom, 30000) ||
        !D3Fresh(preflight.observedAt, kD3PreflightFreshMs))
        return canceled();
    const Handle duplicateAccess(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
        PROCESS_DUP_HANDLE, FALSE, selection.process.pid));
    if (!duplicateAccess.valid()) {
        const DWORD error = GetLastError();
        return error == ERROR_ACCESS_DENIED ? accessDenied() : refused(error);
    }
    if (!D3SameObject(query.get(), duplicateAccess.get()))
        return refused(ERROR_INVALID_DATA);
    D3ActionContext beforePin{};
    if (!D3CurrentActionContext(duplicateAccess.get(), d3sel, beforePin, elevated) ||
        !D3SameTokenObservation(initial.caller, beforePin.caller) ||
        !D3SameTokenObservation(initial.target, beforePin.target))
        return refused(ERROR_ACCESS_DENIED);
    identity = D3ProcessIdentity(duplicateAccess.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return refused(identity.error);
    protection = D3ProcessProtection(duplicateAccess.get());
    if (protection.status != D3ReviewStatus::IdentityOnly) return refused(protection.error);
    if (D3Image(duplicateAccess.get()) != image ||
        (ownedFixture && !D3SameObject(ownedFixture, duplicateAccess.get())))
        return refused(ERROR_INVALID_DATA);
    HANDLE rawPinned = nullptr;
    if (!DuplicateHandle(duplicateAccess.get(), reinterpret_cast<HANDLE>(selection.slot),
                         GetCurrentProcess(), &rawPinned, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return GetLastError() == ERROR_ACCESS_DENIED ? accessDenied() : refused(GetLastError());
    const Handle pinned(rawPinned);
    if (!pinned.valid() || GetFileType(pinned.get()) != FILE_TYPE_DISK)
        return refused(ERROR_NOT_SUPPORTED);
    if (!D3SameObject(pinned.get(), confirmedObject->value))
        return refused(ERROR_INVALID_DATA);
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    FILE_ID_INFO native{};
    if (!GetFileInformationByHandleEx(pinned.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)))
        return refused(GetLastError());
    if (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        return refused(ERROR_NOT_SUPPORTED);
    if (!GetFileInformationByHandleEx(pinned.get(), FileIdInfo, &native, sizeof(native)))
        return refused(GetLastError());
    const auto pinnedIdentity = IdentityValue(native);
    if (!UsableIdentity(pinnedIdentity) || !(pinnedIdentity == selection.file))
        return refused(ERROR_INVALID_DATA);
    HANDLE rawRepeated = nullptr;
    if (!DuplicateHandle(duplicateAccess.get(), reinterpret_cast<HANDLE>(selection.slot),
                         GetCurrentProcess(), &rawRepeated, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return GetLastError() == ERROR_ACCESS_DENIED ? accessDenied() : refused(GetLastError());
    const Handle repeated(rawRepeated);
    bool same = false;
    if (!repeated.valid() || !D3CompareObjects(pinned.get(), repeated.get(), same) || !same ||
        !D3SameObject(repeated.get(), confirmedObject->value))
        return refused(ERROR_INVALID_DATA);
    const auto file = D3FinalFileCheck(filename, d3sel, confirmedFrom, preflight.observedAt, cancel, elevated);
    if (file.status == D3ReviewStatus::Canceled) return canceled();
    if (file.status != D3ReviewStatus::IdentityOnly || file.error)
        return refused(file.error ? file.error : ERROR_INVALID_DATA);
    identity = D3ProcessIdentity(duplicateAccess.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly) return refused(identity.error);
    protection = D3ProcessProtection(duplicateAccess.get());
    if (protection.status != D3ReviewStatus::IdentityOnly) return refused(protection.error);
    if (elevated && !ValidateD4ElevationOrigin(origin)) return refused(ERROR_ACCESS_DENIED);
    D3ActionContext beforeCloseCtx{};
    if (!D3CurrentActionContext(duplicateAccess.get(), d3sel, beforeCloseCtx, elevated) ||
        !D3SameTokenObservation(beforePin.caller, beforeCloseCtx.caller) ||
        !D3SameTokenObservation(beforePin.target, beforeCloseCtx.target))
        return refused(ERROR_ACCESS_DENIED);
    if (D3Image(duplicateAccess.get()) != image)
        return refused(ERROR_INVALID_DATA);
    HANDLE rawFinalSlot = nullptr;
    if (!DuplicateHandle(duplicateAccess.get(), reinterpret_cast<HANDLE>(selection.slot),
                         GetCurrentProcess(), &rawFinalSlot, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return GetLastError() == ERROR_ACCESS_DENIED ? accessDenied() : refused(GetLastError());
    const Handle finalSlot(rawFinalSlot);
    same = false;
    if (!finalSlot.valid() || !D3CompareObjects(pinned.get(), finalSlot.get(), same) || !same ||
        !D3SameObject(finalSlot.get(), confirmedObject->value))
        return refused(ERROR_INVALID_DATA);
    if (!authorized() || D3Canceled(cancel) || !D3Fresh(confirmedFrom, 30000) ||
        !D3Fresh(preflight.observedAt, kD3PreflightFreshMs))
        return canceled();
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    // Test-only deterministic interleaving after final validation and before
    // the single source-close call. No production path reaches this branch.
    if (ownedFixture && beforeClose && !beforeClose(fixtureContext))
        return refused(ERROR_GEN_FAILURE);
#endif
    HANDLE destination = GetCurrentProcess();
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
    if (destinationOverride) destination = destinationOverride;
#endif
    HANDLE rawReturned = nullptr;
    SetLastError(0);
    // Consume the retained reference only at the single source-close call, after
    // every validation above has passed, so a refusal does not burn the attempt
    // and a reused object cannot drive a second close.
    if (!confirmedObject || !confirmedObject->tryConsume()) return refused(ERROR_INVALID_DATA);
    const BOOL closed = DuplicateHandle(duplicateAccess.get(), reinterpret_cast<HANDLE>(selection.slot),
        destination, &rawReturned, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    const DWORD apiError = closed ? ERROR_SUCCESS : GetLastError();
    D4CloseResult result{};
    result.sourceCloseCalls = 1;
    result.apiSuccess = closed != FALSE;
    result.apiError = apiError;
    const Handle returned(rawReturned);
    if (closed && returned.valid()) {
        bool equal = false;
        const bool compareAvailable = D3CompareObjects(pinned.get(), returned.get(), equal);
        FILE_ATTRIBUTE_TAG_INFO returnAttributes{};
        FILE_ID_INFO returnIdentity{};
        const bool regularReturned = GetFileType(returned.get()) == FILE_TYPE_DISK &&
            GetFileInformationByHandleEx(returned.get(), FileAttributeTagInfo, &returnAttributes,
                                         sizeof(returnAttributes)) &&
            !(returnAttributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
            GetFileInformationByHandleEx(returned.get(), FileIdInfo, &returnIdentity,
                                         sizeof(returnIdentity)) &&
            IdentityValue(returnIdentity) == selection.file;
        if (compareAvailable && equal && regularReturned) {
            result.status = D4CloseStatus::ClosedExpected;
            result.error = ERROR_SUCCESS;
            result.returnedExpectedObject = true;
        } else if (compareAvailable && !equal) {
            result.status = D4CloseStatus::ClosedObjectMismatch;
            result.error = ERROR_INVALID_DATA;
            result.returnedDifferentObject = true;
        } else {
            result.status = D4CloseStatus::ClosedUnconfirmed;
            result.error = ERROR_INVALID_DATA;
        }
    } else if (closed) {
        result.status = D4CloseStatus::ClosedUnconfirmed;
        result.error = ERROR_INVALID_HANDLE;
    } else {
        result.status = D4CloseStatus::RequestFailedUncertain;
        result.error = apiError ? apiError : ERROR_GEN_FAILURE;
    }
    result.slotAfter = ObserveD4SlotAfter(duplicateAccess.get(), selection.slot, pinned.get());
    return result;
}
} // namespace

D3ReviewResult RunIsolatedD4RetainedFileReview(HANDLE retained, const TargetIdentity& expected,
                                             const volatile LONG* cancel, bool elevated) {
    if (!retained || retained == INVALID_HANDLE_VALUE || !UsableIdentity(expected))
        return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    if (!D3NoThreadToken()) return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return {D3ReviewStatus::ContextUnsupported, GetLastError()};
    const Handle caller(raw);
    D3TokenFacts facts{};
    DWORD session = 0;
    if (!ObserveD4Caller(caller.get(), facts, elevated) ||
        !ProcessIdToSessionId(GetCurrentProcessId(), &session) || session != facts.session)
        return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    WireDeleteProbe wire{};
    const auto transport = RunWorkerTransport((elevated ? L" --d4-elevated-retained-file-worker " : L" --d4-retained-file-worker ") + EncodeIdentity(expected),
        cancel, wire, kD3ReviewDeadlineMs, static_cast<ScanProgressReader*>(nullptr), retained);
    if (transport.canceled) return {D3ReviewStatus::Canceled, ERROR_CANCELLED};
    if (transport.timeout) return {D3ReviewStatus::TimedOut, ERROR_TIMEOUT};
    if (transport.win32Error) return {D3ReviewStatus::Unavailable, transport.win32Error};
    raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return {D3ReviewStatus::ContextUnsupported, GetLastError()};
    const Handle currentCaller(raw);
    if (!D3NoThreadToken() || !D3TokenUnchanged(currentCaller.get(), facts))
        return {D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED};
    if (wire.magic != kD4RetainedFileMagic) return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    wire.magic = kDeleteProbeMagic;
    if (!ValidDeleteProbeWire(wire, expected)) return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    switch (static_cast<DeleteProbeStatus>(wire.status)) {
    case DeleteProbeStatus::Opened: return {D3ReviewStatus::IdentityOnly, ERROR_SUCCESS};
    case DeleteProbeStatus::Changed: return {D3ReviewStatus::FileChanged, wire.error};
    case DeleteProbeStatus::Missing:
    case DeleteProbeStatus::Unsupported:
    case DeleteProbeStatus::PreflightFailed: return {D3ReviewStatus::Unavailable, wire.error};
    default: return {D3ReviewStatus::Unavailable, ERROR_INVALID_DATA};
    }
}
D3ReviewResult RunIsolatedD3Review(const std::wstring& filename, const D3Selection& selection,
                                  const volatile LONG* cancel) {
    return RunD3ReviewTransport(filename, selection, {}, cancel);
}
D3ReviewResult RunIsolatedD3Preflight(const std::wstring& filename, const D3Selection& selection,
                                     const std::wstring& image, const volatile LONG* cancel) {
    if (image.empty()) return {D3ReviewStatus::RoleUnavailable, ERROR_INVALID_DATA};
    return RunD3ReviewTransport(filename, selection, image, cancel);
}
D4ReviewResult RunIsolatedD4Preflight(const std::wstring& filename, const D4Selection& selection,
    const std::wstring& expectedImage, const volatile LONG* cancel, std::wstring_view origin) {
    const auto refused = [](D4ReviewStage stage, D4ReviewResult result) {
        result.stage = stage;
        return result;
    };
    const bool elevated = !origin.empty();
    if (elevated && !ValidateD4ElevationOrigin(origin))
        return refused(D4ReviewStage::InitialReview, {D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED});
    const auto started = GetTickCount64();
    auto candidate = RunD4PreflightTransport(filename, selection, expectedImage, cancel, nullptr, elevated);
    if (candidate.status != D4ReviewStatus::Eligible || candidate.error) return refused(D4ReviewStage::InitialReview, candidate);
    if (!D3Fresh(started, kD3ReviewDeadlineMs) || !candidate.slot)
        return refused(D4ReviewStage::InitialReview, {D4ReviewStatus::TimedOut, ERROR_TIMEOUT});

    const D3Selection selected{selection.process, selection.file, selection.generation};
    const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
        PROCESS_DUP_HANDLE, FALSE, selection.process.pid));
    if (!process.valid()) {
        const DWORD error = GetLastError();
        return refused(D4ReviewStage::Process, {error == ERROR_ACCESS_DENIED ? D4ReviewStatus::ActionAccessDenied : D4ReviewStatus::Unavailable,
                error ? error : ERROR_GEN_FAILURE});
    }
    const auto identity = D3ProcessIdentity(process.get(), selection.process);
    if (identity.status != D3ReviewStatus::IdentityOnly)
        return refused(D4ReviewStage::Process, {D4ReviewStatus::ProcessChanged, identity.error});
    const auto protection = D3ProcessProtection(process.get());
    if (protection.status != D3ReviewStatus::IdentityOnly)
        return refused(D4ReviewStage::Process, {D4ReviewStatus::Unavailable, protection.error});
    D3ActionContext context{};
    if (!D3CurrentActionContext(process.get(), selected, context, elevated) || D3Image(process.get()) != expectedImage)
        return refused(D4ReviewStage::Process, {D4ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED});

    HANDLE raw = nullptr;
    if (!DuplicateHandle(process.get(), reinterpret_cast<HANDLE>(candidate.slot), GetCurrentProcess(),
            &raw, FILE_READ_ATTRIBUTES, FALSE, 0)) {
        const DWORD error = GetLastError();
        return refused(D4ReviewStage::Duplicate, {error == ERROR_ACCESS_DENIED ? D4ReviewStatus::ActionAccessDenied : D4ReviewStatus::Uncertain,
                error ? error : ERROR_GEN_FAILURE});
    }
    Handle pinned(raw);
    if (!pinned.valid()) return refused(D4ReviewStage::Duplicate, {D4ReviewStatus::Uncertain, ERROR_INVALID_HANDLE});
    const auto pinnedFile = RunIsolatedD4RetainedFileReview(pinned.get(), selection.file, cancel, elevated);
    if (pinnedFile.status == D3ReviewStatus::Canceled) return refused(D4ReviewStage::RetainedFile, {D4ReviewStatus::Canceled, ERROR_CANCELLED});
    if (pinnedFile.status != D3ReviewStatus::IdentityOnly || pinnedFile.error)
        return refused(D4ReviewStage::RetainedFile, {D4ReviewStatus::Uncertain, pinnedFile.error ? pinnedFile.error : ERROR_INVALID_DATA});
    if (!D3Fresh(started, kD3ReviewDeadlineMs)) return refused(D4ReviewStage::RetainedFile, {D4ReviewStatus::TimedOut, ERROR_TIMEOUT});

    // Re-enumerate the selected process while the exact local object reference
    // is retained. The unique current slot must still denote this object before
    // the user is shown the single-use confirmation.
    auto verifiedSelection = selection;
    verifiedSelection.slot = candidate.slot;
    auto verified = RunD4PreflightTransport(filename, verifiedSelection, expectedImage, cancel, pinned.get(), elevated);
    if (verified.status != D4ReviewStatus::Eligible || verified.error || verified.slot != candidate.slot)
        return refused(D4ReviewStage::Recheck, verified.status == D4ReviewStatus::Eligible ?
            D4ReviewResult{D4ReviewStatus::Uncertain, ERROR_INVALID_DATA} : verified);
    if (!D3Fresh(started, kD3ReviewDeadlineMs)) return refused(D4ReviewStage::Recheck, {D4ReviewStatus::TimedOut, ERROR_TIMEOUT});
    try {
        verified.retained = std::shared_ptr<D4RetainedObject>(new D4RetainedObject(pinned.release()));
    } catch (const std::bad_alloc&) {
        return refused(D4ReviewStage::Retain, {D4ReviewStatus::Unavailable, ERROR_NOT_ENOUGH_MEMORY});
    }
    return verified;
}
D4CloseResult RunConfirmedD4Close(const std::wstring& filename, const D4Selection& selection,
    const std::wstring& expectedImage, std::shared_ptr<D4RetainedObject> confirmedObject,
    bool sessionOptIn, ULONGLONG confirmedFrom,
    const volatile LONG* cancel, std::wstring_view origin) {
    return D4ExecuteConfirmed(filename, selection, expectedImage, std::move(confirmedObject),
                              sessionOptIn, confirmedFrom, cancel, nullptr, origin);
}
D3ReviewResult RunConfirmedD3Close(const std::wstring& filename, const D3Selection& selection,
                                  const std::wstring& image, ULONGLONG confirmedFrom, const volatile LONG* cancel) {
    return D3ExecuteConfirmed(filename, selection, image, confirmedFrom, cancel, nullptr);
}
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
bool D4ExclusionFixture(HANDLE pinned, HANDLE same, HANDLE other, const TargetIdentity& selected) noexcept {
    ULONG device = 0;
    return D4ExcludedCandidate(pinned, other, selected, device) && D4DifferentNtfsFile(pinned, other) &&
        !D4ExcludedCandidate(pinned, same, selected, device) &&
        !D4DifferentNtfsFile(pinned, same) && !D4DifferentNtfsFile(pinned, nullptr);
}
bool D4DeviceFixture(HANDLE pinned, HANDLE same, HANDLE other, HANDLE pipe) noexcept {
    ULONG device = 0;
    const auto disk = D4DeviceType(pinned);
    const auto stream = D4DeviceType(pipe);
    const bool distinct = D4DifferentInternalIndex(pinned, other);
    const bool rejected = D4NonTargetFallback(pinned, pipe, device);
    std::printf("D4 owned devices disk=%lu pipe=%lu different-index=%d excluded=%d\n",
                disk, stream, static_cast<int>(distinct), static_cast<int>(rejected));
    return disk == FILE_DEVICE_DISK && stream == FILE_DEVICE_NAMED_PIPE && rejected && device == stream &&
        distinct && !D4DifferentInternalIndex(pinned, same) &&
        !D4NonTargetFallback(pinned, same, device) && !D4NonTargetFallback(pinned, nullptr, device) &&
        !D4NonDiskDevice(disk, 0) && !D4NonDiskDevice(disk, FILE_DEVICE_UNKNOWN) &&
        !D4NonDiskDevice(0, stream) && !D4NonDiskDevice(disk, disk);
}
bool D4SameRetainedObjectForTest(HANDLE first, HANDLE second) noexcept {
    return D3SameObject(first, second);
}
D3ReviewResult RunOwnedD3CloseFixture(HANDLE owned, const std::wstring& filename,
                                    const D3Selection& selection, const std::wstring& image, const volatile LONG* cancel,
                                    ULONGLONG confirmedFrom, bool (*beforeFinalFile)(void*), void* fixtureContext) {
    if (!owned || owned == INVALID_HANDLE_VALUE || GetProcessId(owned) != selection.process.pid ||
        CreationTime(owned) != selection.process.creation || WaitForSingleObject(owned, 0) != WAIT_TIMEOUT)
        return {D3ReviewStatus::Excluded, ERROR_INVALID_DATA};
    return D3ExecuteConfirmed(filename, selection, image, confirmedFrom, cancel, owned, beforeFinalFile, fixtureContext);
}
D4CloseResult RunOwnedD4CloseFixture(HANDLE owned, const std::wstring& filename,
    const D4Selection& selection, std::shared_ptr<D4RetainedObject> confirmedObject,
    const std::wstring& expectedImage, const volatile LONG* cancel,
    ULONGLONG confirmedFrom, bool (*beforeClose)(void*), void* fixtureContext, HANDLE destinationOverride) {
    if (!owned || owned == INVALID_HANDLE_VALUE || GetProcessId(owned) != selection.process.pid ||
        CreationTime(owned) != selection.process.creation || WaitForSingleObject(owned, 0) != WAIT_TIMEOUT)
        return {D4CloseStatus::Refused, ERROR_INVALID_DATA, 0};
    return D4ExecuteConfirmed(filename, selection, expectedImage, std::move(confirmedObject),
                              true, confirmedFrom, cancel, owned, {},
                              beforeClose, fixtureContext, destinationOverride);
}
#endif

FolderResult RunIsolatedFolder(const std::wstring& folder, const volatile LONG* cancel) {
    FolderResult result{};
    if (!RevealPathEligible(folder)) {
        result.wire = FolderFailure(ERROR_INVALID_NAME);
        return result;
    }
    const auto transport = RunWorkerTransport(L" --folder-worker " + QuoteArgument(folder),
                                              cancel, result.wire, kFolderDeadlineMs);
    result.canceled = transport.canceled;
    result.timeout = transport.timeout;
    if (result.canceled || result.timeout || transport.win32Error) {
        result.wire = FolderFailure(transport.win32Error ? transport.win32Error :
            (result.timeout ? ERROR_TIMEOUT : ERROR_CANCELLED));
    } else if (!ValidFolderWire(result.wire, folder)) {
        result.wire = FolderFailure(ERROR_INVALID_DATA);
    }
    return result;
}


namespace {
constexpr size_t kGroupEvidenceLimit = 32768;

WireGroup ScanDiagnosticGroup(std::span<const std::wstring> paths, HANDLE progressPipe) {
    WireGroup wire{};
    wire.size = sizeof(wire);
    wire.count = static_cast<uint32_t>(paths.size());
    const auto started = GetTickCount64();
    const auto finish = [&] {
        wire.elapsedMs = static_cast<uint32_t>(GetTickCount64() - started);
        return wire;
    };
    const auto fail = [&](DWORD error, uint32_t status = 0) {
        wire.win32Error = error ? error : ERROR_GEN_FAILURE;
        wire.ntstatus = status;
        wire.flags |= 1;
    };
    std::array<Handle, kScanGroupSize> targets;
    size_t admitted = 0;
    for (size_t i = 0; i < paths.size(); ++i) {
        // Keep the existing individual scanner for paths outside the strict
        // verified local-file optimization (including identity fallback).
        if (CheckProbePath(paths[i])) continue;
        targets[i].reset(CreateFileW(paths[i].c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!targets[i].valid() || GetFileType(targets[i].get()) != FILE_TYPE_DISK) continue;
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        FILE_ID_INFO id{};
        if (!GetFileInformationByHandleEx(targets[i].get(), FileAttributeTagInfo,
            &attributes, sizeof(attributes)) ||
            (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !FileIdentity(targets[i].get(), id)) continue;
        const auto identity = IdentityValue(id);
        if (!UsableIdentity(identity)) continue;
        wire.rows[i].flags = 4;
        wire.rows[i].identity = identity;
        ++admitted;
    }
    WireGroupAdmission admission{};
    admission.size = sizeof(admission);
    admission.count = wire.count;
    for (size_t i = 0; i < paths.size(); ++i) {
        if (!(wire.rows[i].flags & 4u)) continue;
        admission.mask |= 1u << i;
        admission.identities[i] = wire.rows[i].identity;
    }
    if (!WriteAll(progressPipe, &admission, sizeof(admission))) throw std::exception{};
    if (!admitted) return finish();
    std::array<std::array<uint32_t, kMaxHits>, kScanGroupSize> emitted{};
    std::array<size_t, kScanGroupSize> emittedCounts{};
    const auto publish = [&](uint32_t mask, const TargetIdentity& identity, uint32_t pid, uint64_t creation) {
        if (!mask || !pid || !creation) return;
        const auto row = static_cast<size_t>(std::countr_zero(mask));
        auto& count = emittedCounts[row];
        if (count == kMaxHits) return;
        for (size_t i = 0; i < count; ++i) if (emitted[row][i] == pid) return;
        WireGroupProgress frame{};
        frame.size = sizeof(frame);
        frame.mask = mask;
        frame.identity = identity;
        frame.hit = {pid, static_cast<uint32_t>(Match::FileId), creation};
        if (!WriteAll(progressPipe, &frame, sizeof(frame))) throw std::exception{};
        emitted[row][count++] = pid;
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
        MaybeProgressFault(pid);
#endif
    };

    const Handle exemplar(CreateFileW(ModuleName().c_str(), FILE_READ_ATTRIBUTES, kAllFileShares,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!exemplar.valid()) { fail(GetLastError()); return finish(); }
    Snapshot snapshot;
    if (!TakeSnapshot(snapshot)) {
        fail(ToWin32(snapshot.status), static_cast<uint32_t>(snapshot.status));
        return finish();
    }
    ++wire.snapshots;
    const auto self = static_cast<ULONG_PTR>(GetCurrentProcessId());
    const auto exemplarValue = reinterpret_cast<ULONG_PTR>(exemplar.get());
    USHORT fileType = 0;
    for (size_t i = 0; i < snapshot.count; ++i) {
        const auto& h = snapshot.handles[i];
        if (h.pid == self && h.handle == exemplarValue) { fileType = h.typeIndex; break; }
    }
    if (!fileType) { fail(ERROR_NOT_SUPPORTED); return finish(); }

    std::vector<size_t> eligible;
    std::vector<uint32_t> pids;
    for (size_t i = 0; i < snapshot.count; ++i) {
        const auto& h = snapshot.handles[i];
        if (h.typeIndex != fileType || h.pid == self || !h.pid || h.pid > UINT32_MAX) continue;
        eligible.push_back(i);
        pids.push_back(static_cast<uint32_t>(h.pid));
    }
    wire.eligible = static_cast<uint32_t>(eligible.size());
    const auto order = FairHandleOrder(pids);
    std::unordered_map<ULONG_PTR, Process> processes;
    std::unordered_set<void*> negativeObjects;
    struct GroupEvidence { Evidence key; uint32_t mask; };
    std::vector<GroupEvidence> possible;
    for (size_t position : order) {
        if (GetTickCount64() - started >= kInternalDeadlineMs) {
            wire.flags |= 9;
            break;
        }
        const auto& h = snapshot.handles[eligible[position]];
        ++wire.examined;
        auto [it, inserted] = processes.try_emplace(h.pid);
        if (inserted) {
            const auto pid = static_cast<DWORD>(h.pid);
            it->second.duplicator.reset(OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
            it->second.identity.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
            if (it->second.identity.valid()) it->second.creation = CreationTime(it->second.identity.get());
            if (!it->second.duplicator.valid()) ++wire.inaccessible;
        }
        if (!it->second.duplicator.valid()) {
            ++wire.inaccessibleCandidates;
            wire.flags |= 1;
            continue;
        }
        if (h.object && negativeObjects.contains(h.object)) { ++wire.cachedNegative; continue; }
        HANDLE raw = nullptr;
        if (!DuplicateHandle(it->second.duplicator.get(), reinterpret_cast<HANDLE>(h.handle),
                             GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            ++wire.duplicateFailures;
            wire.flags |= 1;
            continue;
        }
        const Handle copy(raw);
        const DWORD kind = GetFileType(copy.get());
        if (kind != FILE_TYPE_DISK) {
            if (IsDefiniteNonDiskType(kind)) {
                if (h.object) negativeObjects.insert(h.object);
            } else {
                ++wire.unknownTypes;
                wire.flags |= 1;
            }
            continue;
        }
        FILE_ID_INFO candidate{};
        if (!FileIdentity(copy.get(), candidate)) {
            ++wire.skippedIds;
            wire.flags |= 1;
            continue;
        }
        const auto identity = IdentityValue(candidate);
        if (!UsableIdentity(identity)) {
            ++wire.skippedIds;
            wire.flags |= 1;
            continue;
        }
        uint32_t mask = 0;
        for (size_t i = 0; i < paths.size(); ++i)
            if ((wire.rows[i].flags & 4) && wire.rows[i].identity == identity) mask |= 1u << i;
        if (!mask) {
            if (h.object) negativeObjects.insert(h.object);
            continue;
        }
        publish(mask, identity, static_cast<uint32_t>(h.pid), it->second.creation);
        // A standard-user snapshot may redact kernel object pointers.
        // Preserve the actual File ID observation, explicitly partial;
        // the confirmation phase rechecks the redacted slot and file ID.
        if (!h.object)
            for (size_t i = 0; i < paths.size(); ++i)
                if (mask & (1u << i)) wire.rows[i].flags |= 1;
        if (possible.size() == kGroupEvidenceLimit) {
            for (size_t i = 0; i < paths.size(); ++i)
                if (mask & (1u << i)) wire.rows[i].flags |= 3;
            continue;
        }
        possible.push_back({{h.pid, h.handle, h.object, h.typeIndex,
                             Match::FileId, it->second.creation}, mask});
    }
    if (wire.examined < wire.eligible) wire.flags |= 9;
    if (possible.empty()) return finish();

    Snapshot confirm;
    if (!TakeSnapshot(confirm)) {
        fail(ToWin32(confirm.status), static_cast<uint32_t>(confirm.status));
        return finish();
    }
    ++wire.snapshots;
    // Only store keys for the bounded positive evidence, not the entire
    // second system snapshot.
    std::unordered_set<EvidenceKey, EvidenceHasher> wanted, fresh;
    for (const auto& e : possible) wanted.insert({e.key.pid, e.key.handle, e.key.object, e.key.type});
    for (size_t i = 0; i < confirm.count; ++i) {
        const auto& h = confirm.handles[i];
        if (h.typeIndex != fileType) continue;
        const EvidenceKey key{h.pid, h.handle, h.object, h.typeIndex};
        if (wanted.contains(key)) fresh.insert(key);
    }
    for (const auto& e : possible) {
        if (!fresh.contains({e.key.pid, e.key.handle, e.key.object, e.key.type})) {
            for (size_t i = 0; i < paths.size(); ++i)
                if (e.mask & (1u << i)) wire.rows[i].flags |= 1;
            continue;
        }
        if (!e.key.object) {
            // With a redacted object pointer, a matching slot alone does
            // not establish the same file. Duplicate read-only again
            // through the retained process reference and recheck identity.
            const auto it = processes.find(e.key.pid);
            HANDLE raw = nullptr;
            FILE_ID_INFO id{};
            bool verified = false;
            if (GetTickCount64() - started < kInternalDeadlineMs &&
                it != processes.end() && it->second.duplicator.valid() &&
                DuplicateHandle(it->second.duplicator.get(), reinterpret_cast<HANDLE>(e.key.handle),
                                GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                const Handle copy(raw);
                if (GetFileType(copy.get()) == FILE_TYPE_DISK && FileIdentity(copy.get(), id)) {
                    const auto identity = IdentityValue(id);
                    for (size_t i = 0; i < paths.size(); ++i)
                        if ((e.mask & (1u << i)) && wire.rows[i].identity == identity) {
                            verified = true;
                            break;
                        }
                }
            }
            if (!verified) continue; // already marked partial for the affected rows
        }
        for (size_t i = 0; i < paths.size(); ++i) {
            if (!(e.mask & (1u << i))) continue;
            auto& row = wire.rows[i];
            const auto pid = static_cast<uint32_t>(e.key.pid);
            bool already = false;
            for (uint32_t j = 0; j < row.count; ++j)
                if (row.hits[j].pid == pid && row.hits[j].creation == e.key.creation) { already = true; break; }
            if (already) continue;
            if (row.count == kMaxHits) { row.flags |= 3; continue; }
            if (!e.key.creation) row.flags |= 1;
            row.hits[row.count++] = {pid, static_cast<uint32_t>(Match::FileId), e.key.creation};
        }
    }
    return finish();
}
} // namespace

bool ValidGroupWire(const WireGroup& w, size_t count) noexcept {
    if (count < 2 || count > kScanGroupSize || w.magic != kGroupMagic ||
        w.size != sizeof(WireGroup) || w.count != count || w.snapshots > 2 ||
        (w.flags & ~9u) || ((w.flags & 8u) && !(w.flags & 1u))) return false;
    const uint64_t failures = uint64_t{w.duplicateFailures} + w.unknownTypes + w.skippedIds;
    if (w.examined > w.eligible ||
        failures + w.inaccessibleCandidates + w.cachedNegative > w.examined ||
        w.inaccessible > w.inaccessibleCandidates ||
        ((!w.inaccessible) != (!w.inaccessibleCandidates)) ||
        ((failures || w.inaccessibleCandidates || w.win32Error || w.ntstatus) && !(w.flags & 1u)) ||
        (w.examined < w.eligible && !(w.flags & 8u)) ||
        (w.ntstatus && !w.win32Error) ||
        (!w.snapshots && (w.eligible || w.examined))) return false;
    size_t admitted = 0;
    for (size_t i = 0; i < kScanGroupSize; ++i) {
        const auto& row = w.rows[i];
        if (!row.flags) {
            if (row.count || row.identity != TargetIdentity{}) return false;
            continue;
        }
        if (i >= count || (row.flags & ~7u) || !(row.flags & 4u) ||
            ((row.flags & 2u) && !(row.flags & 1u)) || !UsableIdentity(row.identity) ||
            row.count > kMaxHits || row.count > w.examined ||
            (row.count && (w.snapshots != 2 || w.win32Error || w.ntstatus))) return false;
        ++admitted;
        for (uint32_t j = 0; j < row.count; ++j) {
            const auto& hit = row.hits[j];
            if (!hit.pid || hit.match != static_cast<uint32_t>(Match::FileId) ||
                (!hit.creation && !(row.flags & 1u))) return false;
            for (uint32_t k = 0; k < j; ++k)
                if (row.hits[k].pid == hit.pid && row.hits[k].creation == hit.creation) return false;
        }
        // Aliases share the same raw observation. Never accept contradictory
        // holder sets for identical pinned identities from one inspection.
        for (size_t j = 0; j < i; ++j) {
            const auto& prior = w.rows[j];
            if (!prior.flags || prior.identity != row.identity) continue;
            if (prior.flags != row.flags || prior.count != row.count) return false;
            for (uint32_t k = 0; k < row.count; ++k)
                if (prior.hits[k].pid != row.hits[k].pid ||
                    prior.hits[k].creation != row.hits[k].creation ||
                    prior.hits[k].match != row.hits[k].match) return false;
        }
    }
    if (!admitted && (w.snapshots || w.flags || w.eligible || w.examined || w.win32Error || w.ntstatus))
        return false;
    if (admitted && !w.snapshots && !w.win32Error && !w.ntstatus) return false;
    return true;
}

int RunDiagnosticGroupWorker(std::span<const std::wstring> paths) {
    if (paths.size() < 2 || paths.size() > kScanGroupSize ||
        !std::all_of(paths.begin(), paths.end(), [](const auto& path) { return RevealPathEligible(path); }))
        return 2;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 3;
    try {
        const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        const auto wire = ScanDiagnosticGroup(paths, output);
        return WriteAll(output, &wire, sizeof(wire)) ? 0 : 4;
    } catch (...) { return 5; }
}

std::vector<ScanResult> RunIsolatedDiagnosticGroup(std::span<const std::wstring> paths,
                                                  const volatile LONG* cancel) {
    if (paths.empty() || paths.size() > kScanGroupSize) return {};
    if (paths.size() == 1) return {RunIsolatedScan(paths.front(), cancel)};
    std::vector<ScanResult> results(paths.size());
    const auto reject = [&](DWORD error) {
        for (auto& result : results) { result.win32Error = error; result.partial = true; }
    };
    if (RequireOrdinaryToken() != ERROR_SUCCESS ||
        !std::all_of(paths.begin(), paths.end(), [](const auto& path) { return RevealPathEligible(path); })) {
        reject(ERROR_NOT_SUPPORTED);
        return results;
    }
    std::wstring command = L" --group-worker";
    for (const auto& path : paths) command += L" " + QuoteArgument(path);
    auto wireStorage = std::make_unique<WireGroup>();
    auto progressStorage = std::make_unique<GroupProgressReader>(paths.size());
    auto& wire = *wireStorage;
    auto& progress = *progressStorage;
    const auto retain = [&](size_t row, ScanResult& result) {
        const auto observations = progress.provisional(row);
        const auto* identity = progress.identity(row);
        if (!identity || observations.empty()) return;
        result.provisionalIdentity = *identity;
        for (const auto& hit : observations)
            result.provisional.push_back({hit.pid, hit.creation, Match::FileId});
        result.partial = true;
    };
    const auto transport = RunWorkerTransport(command, cancel, wire, kScanDeadlineMs, &progress);
    if (transport.canceled || transport.timeout || transport.win32Error) {
        for (size_t i = 0; i < results.size(); ++i) {
            results[i] = transport;
            if (transport.win32Error != ERROR_INVALID_DATA) retain(i, results[i]);
        }
        return results;
    }
    if (!ValidGroupWire(wire, paths.size())) {
        reject(ERROR_INVALID_DATA);
        return results;
    }
    uint32_t admitted = 0;
    for (size_t i = 0; i < paths.size(); ++i) if (wire.rows[i].flags & 4u) ++admitted;
    for (size_t i = 0; i < paths.size(); ++i) {
        const auto& row = wire.rows[i];
        auto& result = results[i];
        if (!row.flags) {
            result = RunIsolatedScan(paths[i], cancel);
            continue;
        }
        result.win32Error = wire.win32Error;
        result.ntstatus = wire.ntstatus;
        DecodeScanFlags(result, wire.flags | row.flags);
        result.targetVolume = row.identity.volume;
        result.targetFileId = row.identity.fileId;
        result.inaccessible = wire.inaccessible;
        result.inaccessibleHandleCandidates = wire.inaccessibleCandidates;
        result.eligibleHandles = wire.eligible;
        result.examinedHandles = wire.examined;
        result.cachedNegativeHandles = wire.cachedNegative;
        result.duplicateFailures = wire.duplicateFailures;
        result.unknownFileTypes = wire.unknownTypes;
        result.skippedPathQueries = wire.skippedIds;
        result.uninspectable = wire.duplicateFailures + wire.unknownTypes + wire.skippedIds;
        result.elapsedMs = wire.elapsedMs;
        result.workersUsed = wire.snapshots ? 1u : 0u;
        result.groupTargetCount = admitted;
        result.groupSnapshotCount = wire.snapshots;
        if (result.timeout || result.win32Error || result.ntstatus) retain(i, result);
        for (uint32_t j = 0; j < row.count; ++j) {
            const auto& hit = row.hits[j];
            result.hits.push_back({hit.pid, hit.creation, Match::FileId, {}});
        }
        try { PopulateProcessNames(result, cancel); }
        catch (const std::bad_alloc&) { result.partial = true; }
    }
    return results;
}

ScanResult RunIsolatedScan(const std::wstring& filename, const volatile LONG* cancel, bool noDebug) {
    auto wireStorage = std::make_unique<WireResult>();
    auto progressStorage = std::make_unique<ScanProgressReader>();
    auto& wire = *wireStorage;
    auto& progress = *progressStorage;
    auto result = RunWorkerTransport((noDebug ? L" --scan-worker-no-debug " : L" --scan-worker ") + QuoteArgument(filename), cancel, wire,
                                     kScanDeadlineMs, &progress);
    const auto retain = [&] {
        for (const auto& hit : progress.provisional())
            result.provisional.push_back({hit.pid, hit.creation, static_cast<Match>(hit.match)});
        if (!result.provisional.empty()) result.partial = true;
    };
    if (result.canceled || result.timeout || result.win32Error) {
        if (result.win32Error != ERROR_INVALID_DATA) retain();
        return result;
    }
    if (!ValidWire(wire) || (noDebug && wire.debugPrivilegeStatus !=
        static_cast<uint32_t>(DebugPrivilegeStatus::DisabledForAction)) ||
        (!noDebug && wire.debugPrivilegeStatus == static_cast<uint32_t>(DebugPrivilegeStatus::DisabledForAction))) {
        result.win32Error = ERROR_INVALID_DATA; result.partial = true; return result;
    }
    result.win32Error = wire.win32Error;
    result.ntstatus = wire.ntstatus;
    DecodeScanFlags(result, wire.flags);
    result.targetVolume = wire.targetVolume;
    result.targetFileId = wire.targetFileId;
    result.inaccessible = wire.inaccessible;
    result.inaccessibleProcesses.reserve(wire.inaccessibleDetailsCount);
    for (uint32_t i = 0; i < wire.inaccessibleDetailsCount; ++i) {
        const auto& entry = wire.inaccessibleDetails[i];
        result.inaccessibleProcesses.push_back({entry.pid, entry.win32Error, entry.creation, {}});
    }
    result.uninspectable = wire.uninspectable;
    result.eligibleHandles = wire.eligibleHandles;
    result.examinedHandles = wire.examinedHandles;
    result.cachedNegativeHandles = wire.cachedNegativeHandles;
    result.skippedPathQueries = wire.skippedPathQueries;
    result.inaccessibleHandleCandidates = wire.inaccessibleHandleCandidates;
    result.duplicateFailures = wire.duplicateFailures;
    result.unknownFileTypes = wire.unknownFileTypes;
    result.unavailablePaths = wire.unavailablePaths;
    result.elapsedMs = wire.elapsedMs;
    result.debugPrivilegeStatus = static_cast<DebugPrivilegeStatus>(wire.debugPrivilegeStatus);
    result.debugPrivilegeError = wire.debugPrivilegeError;
    result.workersUsed = wire.workersUsed;
    result.slowestOperationMs = wire.slowestOperationMs;
    result.slowestOperationPid = wire.slowestOperationPid;
    result.slowestOperationStage = static_cast<ScanStage>(wire.slowestOperationStage);
    if (result.timeout || result.win32Error || result.ntstatus) retain();
    for (uint32_t i = 0; i < wire.count; ++i) {
        const auto& h = wire.hits[i];
        result.hits.push_back({h.pid, h.creation, static_cast<Match>(h.match), {}});
    }
    try {
        PopulateProcessNames(result, cancel);
    } catch (const std::bad_alloc&) {
        result.partial = true; // optional metadata may be incomplete
    }
    return result;
}

namespace {
void PopulateMappingNames(ScanResult& result, ULONGLONG deadline, const volatile LONG* cancel) {
    if (result.mapping.error || !result.mapping.count || result.mapping.flags & (MappingCanceled | MappingTimedOut))
        return;
    const auto now = GetTickCount64();
    if (deadline <= now || deadline - now < 300 ||
        (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0))) return;
    std::vector<ServiceIdentity> request;
    request.reserve(result.mapping.count);
    for (uint32_t i = 0; i < result.mapping.count; ++i) {
        const auto& row = result.mapping.hits[i];
        request.push_back({row.pid, row.creation});
    }
    const auto encoded = EncodeServiceRequest(request);
    if (encoded.empty()) return;
    const auto beforeLaunch = GetTickCount64();
    if (deadline <= beforeLaunch || deadline - beforeLaunch < 300) return;
    const auto budget = static_cast<DWORD>((std::min)(1000ULL, deadline - beforeLaunch));
    WireServiceResult wire{};
    const auto transport = RunWorkerTransport(L" --mapping-names-worker " + QuoteArgument(encoded),
        cancel, wire, budget);
    if (transport.canceled || transport.timeout || transport.win32Error ||
        GetTickCount64() >= deadline || !ValidMappingNamesWire(wire, request)) return;
    std::vector<std::wstring> names(request.size());
    uint32_t offset = 0;
    for (size_t i = 0; i < request.size(); ++i) {
        const auto length = wire.entries[i].length;
        if (length == kServiceUnavailable) continue;
        names[i].assign(wire.text + offset, length);
        offset += length;
    }
    if (GetTickCount64() < deadline &&
        !(cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)))
        result.mappingNames = std::move(names);
}
}

ScanResult RunExtendedDiagnosticScan(const std::wstring& filename, const volatile LONG* cancel) {
    const auto started = GetTickCount64();
    auto result = RunIsolatedScan(filename, cancel);
    result.mappingRequested = true;
    if (result.canceled || (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0))) {
        result.mapping = MappingFailure(ERROR_CANCELLED, MappingCanceled);
        return result;
    }
    if (result.timeout || GetTickCount64() - started >= kScanDeadlineMs) {
        result.mapping = MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
        return result;
    }
    const TargetIdentity expected{result.targetVolume, result.targetFileId};
    if (result.win32Error || result.ntstatus || !result.targetIdentityAvailable || !UsableIdentity(expected)) {
        result.mapping = MappingFailure(ERROR_INVALID_DATA);
        return result;
    }
    const auto now = GetTickCount64();
    const auto elapsed = now - started;
    if (elapsed >= kScanDeadlineMs) {
        result.mapping = MappingFailure(ERROR_TIMEOUT, MappingTimedOut);
        return result;
    }
    const auto budget = (std::min)(ULONGLONG{kMappingSweepBudgetMs}, ULONGLONG{kScanDeadlineMs} - elapsed);
    try {
        result.mapping = RunMappingTransport(filename, expected, 0, now + budget, cancel);
    } catch (const std::bad_alloc&) {
        result.mapping = MappingFailure(ERROR_NOT_ENOUGH_MEMORY);
    } catch (...) {
        result.mapping = MappingFailure(ERROR_GEN_FAILURE);
    }
    try { PopulateMappingNames(result, now + budget, cancel); }
    catch (...) {} // optional metadata never discards mapped-path evidence
    result.mappingElapsedMs = static_cast<uint32_t>((std::min)(
        GetTickCount64() - now, ULONGLONG{UINT32_MAX}));
    return result;
}
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
int PrivateIpcMutationTests() {
    const D3Selection expected{{42, 123}, {1, {1}}, 1};
    WireD3Review review = D3Reply(D3ReviewStatus::HolderObserved, ERROR_SUCCESS, &expected);
    review.observedAt = 1;
    review.scope.flags = 1;
    review.scope.candidates = 3;
    review.scope.matches = 1;
    review.scope.sameObjectMatches = 1;
    RecordScopedAttributeFailure(review.scope, ERROR_ACCESS_DENIED, 0);
    RecordScopedAttributeFailure(review.scope, ERROR_ACCESS_DENIED, FILE_READ_ATTRIBUTES);
    bool ok = ValidD3Review(review, expected, false) &&
        qa::Mutations(review, [&](const WireD3Review& w) {
            if (!ValidD3Review(w, expected, false)) return true;
            if (w.error) return w.file == TargetIdentity{} && !w.pid && !w.creation && !w.observedAt;
            return w.file == expected.file && w.pid == expected.process.pid &&
                w.creation == expected.process.creation && w.observedAt &&
                ValidScopedHolderObservation(w.scope,
                    w.status == static_cast<uint32_t>(D3ReviewStatus::HolderObserved));
        }, 0x4c445236u);
    auto force = D3Reply(D3ReviewStatus::ForceReady, ERROR_SUCCESS, &expected);
    force.observedAt = 1;
    ok = ok && ValidD3Review(force, expected, true) &&
        qa::Mutations(force, [&](const WireD3Review& w) {
            if (!ValidD3Review(w, expected, true)) return true;
            if (w.error) return w.file == TargetIdentity{} && !w.pid && !w.creation && !w.observedAt;
            return w.file == expected.file && w.pid == expected.process.pid &&
                w.creation == expected.process.creation && w.scope == ScopedHolderObservation{};
        }, 0x464f5243u);
    const D4Selection selected{expected.process, expected.file, 1, 0};
    auto selectedUncertain = review.scope;
    selectedUncertain.sameObjectMatches = 0;
    selectedUncertain.objectRecheckFailed = 1;
    auto denied = D4Reply(D4ReviewStatus::Uncertain, ERROR_INVALID_DATA, nullptr, 0, &selectedUncertain);
    ok = ok && ValidD4Review(denied, selected);
    denied.scope.unknownDevice = FILE_DEVICE_DISK;
    ok = ok && !ValidD4Review(denied, selected);
    denied.scope.unknownDevice = 0;
    denied.scope.firstTypeError = ERROR_ACCESS_DENIED;
    ok = ok && !ValidD4Review(denied, selected);
    denied.scope.firstTypeError = 0;
    denied.scope.firstIdentityError = ERROR_INVALID_DATA;
    ok = ok && !ValidD4Review(denied, selected);
    denied.scope.firstIdentityError = 0;
    denied.slot = 4;
    ok = ok && !ValidD4Review(denied, selected);
    denied.slot = 0;
    ++denied.scope.uncertain;
    ok = ok && !ValidD4Review(denied, selected);
    const auto eligible = D4Reply(D4ReviewStatus::Eligible, ERROR_SUCCESS, &selected, 4, &review.scope);
    ok = ok && ValidD4Review(eligible, selected);
    auto inconsistent = eligible;
    inconsistent.scope = selectedUncertain;
    ok = ok && !ValidD4Review(inconsistent, selected);
    inconsistent = eligible;
    inconsistent.scope.flags = 3;
    inconsistent.scope.candidates = kScopedReviewCandidateLimit;
    ok = ok && !ValidD4Review(inconsistent, selected);
    inconsistent = eligible;
    ++inconsistent.scope.invalidRecords;
    ++inconsistent.scope.uncertain;
    ++inconsistent.scope.candidates;
    ok = ok && !ValidD4Review(inconsistent, selected);
    inconsistent = eligible;
    ++inconsistent.scope.matches;
    ++inconsistent.scope.sameObjectMatches;
    ++inconsistent.scope.candidates;
    ok = ok && !ValidD4Review(inconsistent, selected);
    auto bound = selected;
    bound.slot = 8;
    ok = ok && !ValidD4Review(eligible, bound);
    ScopedHolderObservation partial{};
    partial.flags = 1;
    partial.candidates = 59;
    partial.matches = partial.sameObjectMatches = 1;
    partial.unknownTypes = 4;
    partial.unknownDevice = FILE_DEVICE_UNKNOWN;
    partial.identityFailures = 2;
    partial.firstIdentityError = ERROR_INVALID_PARAMETER;
    partial.identityDevice = FILE_DEVICE_DISK;
    partial.attributeDevice = FILE_DEVICE_DISK_FILE_SYSTEM;
    partial.uncertain = 6;
    RecordScopedAttributeFailure(partial, ERROR_ACCESS_DENIED, 0);
    const auto partialReply = D4Reply(D4ReviewStatus::Eligible, ERROR_SUCCESS, &selected, 4, &partial);
    ok = ok && ValidD4Review(partialReply, selected) && partialReply.scope.uncertain == 7;
    const auto wrongScope = D4Reply(D4ReviewStatus::Uncertain, ERROR_INVALID_DATA, nullptr, 0, &partial);
    ok = ok && !ValidD4Review(wrongScope, selected);
    qa::Random rng{0x4c504944u};
    const auto encoded = EncodeIdentity(expected.file);
    for (size_t i = 0; i < 2048; ++i) {
        auto value = encoded;
        qa::Mutate(std::as_writable_bytes(std::span{value.data(), value.size()}), rng, i);
        if (i % 3 == 0) value.resize(rng.index(value.size() + 1));
        TargetIdentity id = expected.file;
        if (ParseIdentity(value, id)) {
            if (!UsableIdentity(id) || EncodeIdentity(id) != value) ok = false;
        } else if (id != TargetIdentity{}) ok = false;
        auto number = std::wstring(L"18446744073709551615");
        qa::Mutate(std::as_writable_bytes(std::span{number.data(), number.size()}), rng, i);
        if (i % 3 == 0) number.resize(rng.index(number.size() + 1));
        uint64_t parsed = 0;
        if (MappingDecimal(number, parsed) && (!parsed || std::to_wstring(parsed) != number)) ok = false;
    }
    std::printf("%s: deterministic IPC mutations D3 review/force and identity/decimal requests\n",
        ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
#endif
} // namespace lockpeek
