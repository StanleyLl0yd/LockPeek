#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/scanner.h"
#include "../src/mapping_scan.h"
#include "../src/mapping_wire.h"
#include "../src/version.h"
#include "../src/settings.h"
#include "../src/placement.h"
#include "../src/wait_observation.h"
#include "../src/diagnostics.h"
#include "../src/diagnostic_cli.h"
#include "../src/batch_ui.h"
#include "../src/folder_diagnostics.h"
#include "../src/completion_slot.h"
#include "../src/app.h"
#include "../src/integration_lock.h"
#include "../src/shell_integration.h"
#include <windows.h>
#include <commctrl.h>
#include <sddl.h>
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif
#include <psapi.h>
#include <tlhelp32.h>
#include <processsnapshot.h>
#include <winsvc.h>
#include <thread>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <memory>
#include <cwchar>
#include <string>
#include <vector>

int ScanProgressContractTests();
int MappingCoverageContractTests();
int IpcMutationTests();
int M4CReadOnlyEvidenceTests();
int M4CScopedEvidenceTests(bool requireOrdinary);
int M4CScopedChild(wchar_t** argv);
int M4DOwnedChild(wchar_t** argv);
int M4DOwnedClosureTests();
int M4COwnedHolderEvidenceTests(const std::wstring& path, HANDLE process, DWORD pid,
                                const lockpeek::ScanResult& scan);

namespace {
int failures = 0;
void Check(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}
void DescribeScan(const char* stage, const lockpeek::ScanResult& r) {
    std::printf("SCAN DIAGNOSTIC %s: win32=%lu ntstatus=0x%08X timeout=%d canceled=%d partial=%d id=%d hits=%zu inaccessible=%u uninspectable=%u\n",
                stage, static_cast<unsigned long>(r.win32Error), r.ntstatus,
                r.timeout ? 1 : 0, r.canceled ? 1 : 0, r.partial ? 1 : 0,
                r.targetIdentityAvailable ? 1 : 0, r.hits.size(),
                r.inaccessible, r.uninspectable);
    std::fflush(stdout);
}
class Handle {
    HANDLE h_ = nullptr;
public:
    Handle() noexcept : h_(nullptr) {}
    explicit Handle(HANDLE h) : h_(h) {}
    ~Handle() { if (h_ && h_ != INVALID_HANDLE_VALUE) CloseHandle(h_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h_(other.h_) { other.h_ = nullptr; }
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            if (h_ && h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
            h_ = other.h_;
            other.h_ = nullptr;
        }
        return *this;
    }
    HANDLE get() const { return h_; }
    bool good() const { return h_ && h_ != INVALID_HANDLE_VALUE; }
};
std::wstring Self() {
    std::wstring s(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, s.data(), static_cast<DWORD>(s.size()));
    if (!n || n >= s.size()) return {};
    s.resize(n);
    return s;
}
struct Child {
    HANDLE p = nullptr;
    HANDLE t = nullptr;
    DWORD pid = 0;
    ~Child() {
        if (p) {
            if (WaitForSingleObject(p, 10000) != WAIT_OBJECT_0) {
                Check(false, "owned test child did not exit within cleanup deadline");
                // Only the retained object handle from our CreateProcess.
                const bool requested = TerminateProcess(p, 10) != FALSE;
                const bool exited = WaitForSingleObject(p, 5000) == WAIT_OBJECT_0;
                Check(requested || exited, "owned test child cleanup request or prior exit");
                Check(exited, "owned test child cleanup observed exit");
            }
            CloseHandle(p);
        }
        if (t) CloseHandle(t);
    }
    Child() = default;
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
};
bool LaunchHold(const std::wstring& filename, const std::wstring& ready, const std::wstring& stop,
                Child& child, bool shareDelete = false, const std::wstring& ownedExecutable = {}) {
    const auto exe = ownedExecutable.empty() ? Self() : ownedExecutable;
    std::wstring command = lockpeek::QuoteArgument(exe) + L" --hold " +
                           lockpeek::QuoteArgument(filename) + L" " +
                           lockpeek::QuoteArgument(ready) + L" " + lockpeek::QuoteArgument(stop) +
                           (shareDelete ? L" --allow-delete" : L"");
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) return false;
    child.p = pi.hProcess;
    child.t = pi.hThread;
    child.pid = pi.dwProcessId;
    return true;
}
int HoldFile(const wchar_t* filename, const wchar_t* ready, const wchar_t* stop, bool shareDelete) {
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE |
                          (shareDelete ? FILE_SHARE_DELETE : 0u);
    Handle file(CreateFileW(filename, GENERIC_READ, sharing,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.good()) return 3;
    Handle readyEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, ready));
    Handle stopEvent(OpenEventW(SYNCHRONIZE, FALSE, stop));
    if (!readyEvent.good() || !stopEvent.good()) return 4;
    if (!SetEvent(readyEvent.get())) return 5;
    // Several sequential isolated scans can each consume their watchdog.
    // Keep an independent finite lifetime in case the test parent disappears.
    return WaitForSingleObject(stopEvent.get(), 300000) == WAIT_OBJECT_0 ? 0 : 5;
}
int D4HoldWithDirectory(const wchar_t* ready, const wchar_t* stop) {
    constexpr std::wstring_view suffix = L"-d4.exe";
    auto filename = Self();
    if (!filename.ends_with(suffix)) return 3;
    filename.resize(filename.size() - suffix.size());
    wchar_t temp[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, temp);
    if (!length || length >= MAX_PATH) return 3;
    const auto path = std::wstring(temp) + L"LockPeek-D4-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    if (!CreateDirectoryW(path.c_str(), nullptr)) return 3;
    int result = 3;
    {
        const Handle folder(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        FILE_ATTRIBUTE_TAG_INFO info{};
        if (folder.good() && GetFileInformationByHandleEx(folder.get(), FileAttributeTagInfo, &info, sizeof(info)) &&
            (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        {
            result = HoldFile(filename.c_str(), ready, stop, false);
            FILE_ATTRIBUTE_TAG_INFO after{};
            if (!GetFileInformationByHandleEx(folder.get(), FileAttributeTagInfo, &after, sizeof(after)) ||
                !(after.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) result = 3;
        }
    }
    return RemoveDirectoryW(path.c_str()) ? result : 3;
}
int HoldMappedFile(const wchar_t* filename, const wchar_t* ready, const wchar_t* stop) {
    void* view = nullptr;
    {
        const Handle file(CreateFileW(filename, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file.good()) return 3;
        const Handle mapping(CreateFileMappingW(file.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (!mapping.good()) return 4;
        view = MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 0);
        if (!view) return 5;
    }
    struct Unmap { void* view; ~Unmap() { UnmapViewOfFile(view); } } unmap{view};
    // Only the project-built fixture embedded in this test executable is loaded.
    const std::wstring dllPath = std::wstring(filename) + L"-fixture.dll";
    struct FixtureModule {
        const std::wstring& path;
        HMODULE module = nullptr;
        bool owned = false;
        ~FixtureModule() {
            if (module) FreeLibrary(module);
            if (owned) DeleteFileW(path.c_str());
        }
    } fixture{dllPath};
    const auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(501), RT_RCDATA);
    const auto bytes = resource ? SizeofResource(nullptr, resource) : 0;
    const auto loaded = resource ? LoadResource(nullptr, resource) : nullptr;
    const auto data = loaded ? LockResource(loaded) : nullptr;
    if (!data || !bytes || bytes > 1048576) return 8;
    {
        const Handle file(CreateFileW(dllPath.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file.good()) return 9;
        fixture.owned = true;
        DWORD written = 0;
        if (!WriteFile(file.get(), data, bytes, &written, nullptr) || written != bytes) return 10;
    }
    {
        const Handle pinned(CreateFileW(dllPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!pinned.good()) return 11;
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        LARGE_INTEGER size{};
        if (!GetFileInformationByHandleEx(pinned.get(), FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
            (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
            !GetFileSizeEx(pinned.get(), &size) || size.QuadPart != bytes) return 12;
        std::vector<std::byte> actual(bytes);
        DWORD read = 0;
        if (!ReadFile(pinned.get(), actual.data(), bytes, &read, nullptr) ||
            read != bytes || std::memcmp(actual.data(), data, bytes) != 0) return 13;
        fixture.module = LoadLibraryExW(dllPath.c_str(), nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!fixture.module || !GetProcAddress(fixture.module, "LockPeekMappingFixtureMarker")) return 14;
    }
    const Handle readyEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, ready));
    const Handle stopEvent(OpenEventW(SYNCHRONIZE, FALSE, stop));
    if (!readyEvent.good() || !stopEvent.good() || !SetEvent(readyEvent.get())) return 6;
    return WaitForSingleObject(stopEvent.get(), 120000) == WAIT_OBJECT_0 ? 0 : 7;
}

int D4HoldSameTwo(const wchar_t* filename, const wchar_t* ready, const wchar_t* stop) {
    const DWORD shares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const Handle first(CreateFileW(filename, GENERIC_READ, shares, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    const Handle second(CreateFileW(filename, GENERIC_READ, shares, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    const Handle readyEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, ready));
    const Handle stopEvent(OpenEventW(SYNCHRONIZE, FALSE, stop));
    if (!first.good() || !second.good() || !readyEvent.good() || !stopEvent.good() ||
        !SetEvent(readyEvent.get())) return 3;
    return WaitForSingleObject(stopEvent.get(), 300000) == WAIT_OBJECT_0 ? 0 : 4;
}

int D4HoldNonFile(const wchar_t* ready, const wchar_t* stop) {
    const Handle readyEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, ready));
    const Handle stopEvent(OpenEventW(SYNCHRONIZE, FALSE, stop));
    if (!readyEvent.good() || !stopEvent.good() || !SetEvent(readyEvent.get())) return 3;
    return WaitForSingleObject(stopEvent.get(), 300000) == WAIT_OBJECT_0 ? 0 : 4;
}

int D4HoldSwitch(const wchar_t* mode, const wchar_t* target, const wchar_t* other,
                 const wchar_t* ready, const wchar_t* switchName, const wchar_t* released,
                 const wchar_t* stop) {
    const DWORD shares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    struct Raw {
        HANDLE value = nullptr;
        ~Raw() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    };
    Raw targetFile{CreateFileW(target, GENERIC_READ, shares, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    const Handle readyEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, ready));
    const Handle switchEvent(OpenEventW(SYNCHRONIZE, FALSE, switchName));
    const Handle releasedEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, released));
    const Handle stopEvent(OpenEventW(SYNCHRONIZE, FALSE, stop));
    if (!targetFile.value || targetFile.value == INVALID_HANDLE_VALUE ||
        !readyEvent.good() || !switchEvent.good() ||
        !releasedEvent.good() || !stopEvent.good() || !SetEvent(readyEvent.get())) return 3;
    if (WaitForSingleObject(switchEvent.get(), 30000) != WAIT_OBJECT_0) return 4;
    const bool same = lstrcmpW(mode, L"same") == 0;
    const wchar_t* reopenPath = same ? target : other;
    Raw seed{CreateFileW(reopenPath, GENERIC_READ, shares, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (!seed.value || seed.value == INVALID_HANDLE_VALUE) return 6;
    const auto oldSlot = reinterpret_cast<uintptr_t>(targetFile.value);
    Raw replacement;
    {
        // Preallocate before releasing the slot; only its numeric identity survives closure.
        std::vector<Raw> occupied(4096);
        const HANDLE original = targetFile.value;
        targetFile.value = nullptr;
        if (!CloseHandle(original)) return 5;
        // Direct local duplicates avoid transient allocations inside file-open APIs.
        const HANDLE self = GetCurrentProcess();
        for (auto& filler : occupied) {
            HANDLE raw = nullptr;
            if (!DuplicateHandle(self, seed.value, self, &raw, 0, FALSE, DUPLICATE_SAME_ACCESS) ||
                !raw || raw == INVALID_HANDLE_VALUE) return 6;
            if (reinterpret_cast<uintptr_t>(raw) == oldSlot) { replacement.value = raw; break; }
            filler.value = raw;
        }
        for (auto& filler : occupied) {
            if (!filler.value) break;
            if (!CloseHandle(filler.value)) return 7;
            filler.value = nullptr;
        }
    }
    if (!CloseHandle(seed.value)) return 7;
    seed.value = nullptr;
    // All filler references are gone; only the exact replacement may remain.
    if (reinterpret_cast<uintptr_t>(replacement.value) != oldSlot) return 9;
    if (!SetEvent(releasedEvent.get())) return 8;
    const DWORD waited = WaitForSingleObject(stopEvent.get(), 30000);
    return waited == WAIT_OBJECT_0 ? 0 : 10;
}

void OwnedMappedPathTests() {
    using namespace lockpeek;
    const Handle process(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId()));
    if (!process.good()) { Check(false, "open owned process for mapping metadata only"); return; }
    wchar_t directory[MAX_PATH + 1]{}, temporary[MAX_PATH + 1]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpm", 0, temporary)) {
        Check(false, "create owned mapping fixture"); return;
    }
    struct Cleanup {
        const wchar_t* path;
        void* view = nullptr;
        std::wstring alias, moved;
        bool originalOwned = true;
        ~Cleanup() {
            if (view) Check(UnmapViewOfFile(view) != FALSE, "unmap owned data view");
            if (!alias.empty()) Check(DeleteFileW(alias.c_str()) != FALSE, "remove owned mapping hardlink");
            if (!moved.empty()) Check(DeleteFileW(moved.c_str()) != FALSE, "remove renamed mapping fixture");
            if (originalOwned) Check(DeleteFileW(path) != FALSE, "remove owned mapping fixture");
        }
    } cleanup{temporary};
    NativeMappingPaths target;
    FILE_ID_INFO originalId{};
    bool originalIdentityKnown = false;
    {
        const Handle file(CreateFileW(temporary, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        LARGE_INTEGER size{}; size.QuadPart = 4096;
        if (!file.good() || !SetFilePointerEx(file.get(), size, nullptr, FILE_BEGIN) ||
            !SetEndOfFile(file.get())) {
            Check(false, "size own mapping file"); return;
        }
        target = NativeMappingTargetPath(file.get());
        originalIdentityKnown = GetFileInformationByHandleEx(file.get(), FileIdInfo,
            &originalId, sizeof(originalId)) != FALSE;
        const Handle mapping(CreateFileMappingW(file.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (!mapping.good()) { Check(false, "create own read-only mapping"); return; }
        cleanup.view = MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 0);
        if (!cleanup.view) { Check(false, "retain own read-only view"); return; }
    }
    // Both owned source handles are closed; only the view remains.
    Check(!target.empty(), "capture owned file native path before closing handles");
    MEMORY_BASIC_INFORMATION direct{};
    const SIZE_T queryBytes = VirtualQueryEx(process.get(), cleanup.view, &direct, sizeof(direct));
    const DWORD queryError = queryBytes == sizeof(direct) ? ERROR_SUCCESS : GetLastError();
    std::wstring mappedName(32768, L'\0');
    const DWORD mappedLength = K32GetMappedFileNameW(process.get(), cleanup.view, mappedName.data(),
        static_cast<DWORD>(mappedName.size()));
    const DWORD mappedError = mappedLength ? ERROR_SUCCESS : GetLastError();
    if (!mappedLength || mappedLength >= mappedName.size()) mappedName.clear();
    else mappedName.resize(mappedLength);
    const auto sameIgnoringCase = [&](const std::wstring& candidate) {
        return !candidate.empty() && !mappedName.empty() &&
            CompareStringOrdinal(candidate.data(), static_cast<int>(candidate.size()),
                mappedName.data(), static_cast<int>(mappedName.size()), TRUE) == CSTR_EQUAL;
    };
    std::printf("MAPPING OWNED DIRECT query=%d queryError=%lu state=0x%lX type=0x%lX mappedError=%lu normalizedLength=%zu openedLength=%zu mappedLength=%zu normalizedExact=%d normalizedIgnoreCase=%d openedExact=%d openedIgnoreCase=%d\n",
        queryBytes == sizeof(direct), static_cast<unsigned long>(queryError),
        static_cast<unsigned long>(direct.State), static_cast<unsigned long>(direct.Type),
        static_cast<unsigned long>(mappedError), target.normalized.size(), target.opened.size(), mappedName.size(),
        !mappedName.empty() && target.normalized == mappedName, sameIgnoringCase(target.normalized),
        !mappedName.empty() && target.opened == mappedName, sameIgnoringCase(target.opened));
    Check(queryBytes == sizeof(direct) && direct.Type == MEM_MAPPED && target.matches(mappedName),
          "owned view reports mapped memory and a native path after handle closure");
    const auto data = ObserveMappedPath(process.get(), target, 65536, 5000);
    Check(data.dataMatches > 0 && !data.imageMatches && !data.error && !data.canceled,
          "actual retained data view detected after original handles close");
    std::printf("MAPPING OWNED data regions=%u candidates=%u image=%u data=%u uncertain=%u error=%lu limited=%d timedOut=%d\n",
        data.regions, data.candidates, data.imageMatches, data.dataMatches, data.uncertain,
        static_cast<unsigned long>(data.error), data.limited, data.timedOut);
    NativeMappingPaths imagePath;
    {
        const Handle image(CreateFileW(Self().c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (image.good()) imagePath = NativeMappingTargetPath(image.get());
    }
    const auto image = ObserveMappedPath(process.get(), imagePath, 65536, 5000);
    Check(data.nameQueries + data.reusedNames == data.candidates &&
          image.nameQueries + image.reusedNames == image.candidates &&
          data.uncertain <= data.nameQueries && image.uncertain <= image.nameQueries,
          "actual mapping observations account for name queries and reused results");
    std::printf("MAPPING NAME COST data queries=%u reused=%u image queries=%u reused=%u\n",
        data.nameQueries, data.reusedNames, image.nameQueries, image.reusedNames);
    Check(image.imageMatches > 0 && !image.error && !image.canceled,
          "actual running owned executable image detected by native mapped path");
    volatile LONG canceled = 1;
    const auto stopped = ObserveMappedPath(process.get(), target, 65536, 5000, &canceled);
    Check(stopped.canceled && !stopped.regions && !stopped.imageMatches && !stopped.dataMatches,
          "mapping observation honors preexisting cancellation");
    const auto limited = ObserveMappedPath(process.get(), target, 1, 5000);
    Check(limited.regions == 1 && limited.limited && !limited.error,
          "mapping observation respects region cap");
    Check(ObserveMappedPath(process.get(), {}, 1, 5000).error == ERROR_INVALID_PARAMETER,
          "mapping observation refuses missing native target");
    const NativeMappingPaths aliases{L"\\Device\\Volume\\Normalized", L"\\Device\\Volume\\Opened"};
    Check(aliases.matches(aliases.normalized) && aliases.matches(aliases.opened) &&
          !aliases.matches(L"\\Device\\Volume\\opened") && !aliases.matches(L"") &&
          !aliases.matches(L"\\Device\\Volume\\Opened2"),
          "mapping matches either exact path form without case folding or prefix matches");
    Check(ObserveMappedPath(process.get(), {aliases.normalized, L"invalid"}, 1, 5000).error ==
          ERROR_INVALID_PARAMETER, "mapping rejects invalid alternate path");
    const auto sameId = [](const FILE_ID_INFO& x, const FILE_ID_INFO& y) {
        return x.VolumeSerialNumber == y.VolumeSerialNumber &&
            std::memcmp(x.FileId.Identifier, y.FileId.Identifier, sizeof(x.FileId.Identifier)) == 0;
    };
    const auto observeCurrentName = [&]() {
        std::wstring name(32768, L'\0');
        const auto count = K32GetMappedFileNameW(process.get(), cleanup.view, name.data(),
            static_cast<DWORD>(name.size()));
        if (!count || count >= name.size()) return std::wstring{};
        name.resize(count);
        return name;
    };
    const auto checkExactPathObservation = [&](const NativeMappingPaths& paths, const char* message) {
        const auto before = observeCurrentName();
        const auto seen = ObserveMappedPath(process.get(), paths, 65536, 5000);
        const auto after = observeCurrentName();
        Check(paths.valid() && !before.empty() && before == after &&
            !seen.error && !seen.limited && !seen.timedOut && !seen.canceled &&
            !seen.imageMatches && ((seen.dataMatches > 0) == paths.matches(before)), message);
        return seen.dataMatches;
    };
    Check(originalIdentityKnown, "owned mapping fixture has a File ID for alias comparison");
    TargetIdentity expected{};
    expected.volume = originalId.VolumeSerialNumber;
    std::memcpy(expected.fileId.data(), originalId.FileId.Identifier, expected.fileId.size());
    const auto pid = static_cast<uint32_t>(GetCurrentProcessId());
    const std::unique_ptr<MappingSweep> isolatedStorage(new MappingSweep(RunIsolatedMappingTest(temporary, expected, pid,
        GetTickCount64() + kMappingSweepBudgetMs)));
    const auto& isolated = *isolatedStorage;
    Check(ValidMappingSweep(isolated) && !isolated.error && isolated.count == 1 &&
          isolated.hits[0].pid == pid && isolated.hits[0].creation &&
          isolated.hits[0].dataRegions > 0 && !isolated.hits[0].imageRegions,
          "actual isolated mapping worker observes owned retained data without source handles");
    auto wrong = expected;
    wrong.fileId[0] ^= 1;
    const std::unique_ptr<MappingSweep> changedStorage(new MappingSweep(RunIsolatedMappingTest(temporary, wrong, pid,
        GetTickCount64() + kMappingSweepBudgetMs)));
    const auto& changed = *changedStorage;
    Check(changed.error && !changed.count && ValidMappingSweep(changed),
          "isolated mapping worker rejects mismatched requested File ID");
    volatile LONG canceledWorker = 1;
    const std::unique_ptr<MappingSweep> canceledReplyStorage(new MappingSweep(RunIsolatedMappingTest(temporary, expected, pid,
        GetTickCount64() + kMappingSweepBudgetMs, &canceledWorker)));
    const auto& canceledReply = *canceledReplyStorage;
    Check(canceledReply.error == ERROR_CANCELLED && canceledReply.flags == MappingCanceled &&
          !canceledReply.count, "isolated mapping transport refuses preexisting cancellation");
    const std::unique_ptr<MappingSweep> expiredStorage(new MappingSweep(RunIsolatedMappingTest(temporary, expected, pid, GetTickCount64())));
    const auto& expired = *expiredStorage;
    Check(expired.error == ERROR_TIMEOUT && expired.flags == MappingTimedOut && !expired.count,
          "isolated mapping transport refuses exhausted enclosing deadline");
    constexpr wchar_t mappingFault[] = L"LOCKPEEK_TEST_MAPPING_FAULT";
    struct ClearMappingFault { ~ClearMappingFault() { SetEnvironmentVariableW(L"LOCKPEEK_TEST_MAPPING_FAULT", nullptr); } } clearMappingFault;
    for (const auto* fault : {L"short", L"oversized", L"malformed", L"empty", L"foreign", L"abnormal", L"hang"}) {
        if (!SetEnvironmentVariableW(mappingFault, fault)) {
            Check(false, "set owned mapping transport fault fixture"); break;
        }
        const std::unique_ptr<MappingSweep> replyStorage(new MappingSweep(RunIsolatedMappingTest(temporary, expected, pid,
            GetTickCount64() + (std::wstring_view(fault) == L"hang" ? 1000 : kMappingSweepBudgetMs))));
        const auto& reply = *replyStorage;
        const auto mode = std::wstring_view(fault);
        Check(ValidMappingSweep(reply) && !reply.count &&
              (mode == L"hang" ? reply.error == ERROR_TIMEOUT && reply.flags == MappingTimedOut :
               mode == L"abnormal" ? reply.error == ERROR_GEN_FAILURE : reply.error == ERROR_INVALID_DATA),
              "isolated mapping transport rejects owned fault without retaining rows");
    }
    SetEnvironmentVariableW(mappingFault, nullptr);
    const auto aliasPath = std::wstring(temporary) + L"-alias";
    if (CreateHardLinkW(aliasPath.c_str(), temporary, nullptr)) {
        cleanup.alias = aliasPath;
        NativeMappingPaths aliasTarget;
        FILE_ID_INFO aliasId{};
        bool aliasIdentityKnown = false;
        {
            const Handle alias(CreateFileW(aliasPath.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (alias.good()) {
                aliasIdentityKnown = GetFileInformationByHandleEx(alias.get(), FileIdInfo,
                    &aliasId, sizeof(aliasId)) != FALSE;
                aliasTarget = NativeMappingTargetPath(alias.get());
            }
        }
        Check(originalIdentityKnown && aliasIdentityKnown && sameId(originalId, aliasId),
              "actual hardlink aliases the same owned mapped file identity");
        const auto aliasMatches = checkExactPathObservation(aliasTarget,
            "actual hardlink mapping result follows exact observed path, not File ID equality");
        std::printf("MAPPING OWNED HARDLINK matches=%u\n", aliasMatches);
    } else {
        Check(false, "create actual owned hardlink mapping control");
    }
    const auto movedPath = std::wstring(temporary) + L"-old";
    if (MoveFileExW(temporary, movedPath.c_str(), 0)) {
        cleanup.moved = movedPath;
        cleanup.originalOwned = false;
        NativeMappingPaths replacementTarget;
        FILE_ID_INFO replacementId{};
        bool replacementIdentityKnown = false;
        {
            const Handle replacement(CreateFileW(temporary, FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (replacement.good()) {
                cleanup.originalOwned = true;
                replacementIdentityKnown = GetFileInformationByHandleEx(replacement.get(), FileIdInfo,
                    &replacementId, sizeof(replacementId)) != FALSE;
                replacementTarget = NativeMappingTargetPath(replacement.get());
            }
        }
        Check(originalIdentityKnown && replacementIdentityKnown && !sameId(originalId, replacementId),
              "actual replacement pathname refers to a different File ID while old view remains");
        const auto replacementMatches = checkExactPathObservation(replacementTarget,
            "replacement mapping result remains exact path evidence, not identity proof");
        std::printf("MAPPING OWNED REPLACEMENT matches=%u\n", replacementMatches);
    } else {
        std::printf("MAPPING OWNED REPLACEMENT NOT RUN: retained-view rename refused error=%lu\n",
            static_cast<unsigned long>(GetLastError()));
    }
}
void OwnedRemoteMappingTests(bool requireOrdinary) {
    using namespace lockpeek;
    if (QueryTokenMode().mode != TokenMode::Ordinary) {
        std::puts("MAPPING OWNED REMOTE NOT RUN: ordinary context required");
        if (requireOrdinary) Check(false, "ordinary mapping acceptance requires ordinary context");
        return;
    }
    wchar_t directory[MAX_PATH + 1]{}, temporary[MAX_PATH + 1]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpr", 0, temporary)) {
        Check(false, "create owned remote mapping fixture"); return;
    }
    struct Cleanup {
        std::wstring data, exe, control;
        ~Cleanup() {
            if (!control.empty()) Check(DeleteFileW(control.c_str()) != FALSE, "remove owned mapping control");
            if (!exe.empty()) Check(DeleteFileW(exe.c_str()) != FALSE, "remove owned mapping executable");
            Check(DeleteFileW(data.c_str()) != FALSE, "remove owned remote mapping data");
        }
    } files{temporary, {}, {}};
    NativeMappingPaths target;
    {
        const Handle data(CreateFileW(files.data.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        LARGE_INTEGER size{}; size.QuadPart = 4096;
        if (!data.good() || !SetFilePointerEx(data.get(), size, nullptr, FILE_BEGIN) ||
            !SetEndOfFile(data.get())) {
            Check(false, "size own remote mapping file"); return;
        }
        target = NativeMappingTargetPath(data.get());
    }
    const auto exe = files.data + L"-mapping.exe";
    if (!CopyFileW(Self().c_str(), exe.c_str(), TRUE)) {
        Check(false, "copy owned remote mapping executable"); return;
    }
    files.exe = exe;
    const auto controlPath = files.data + L"-control";
    NativeMappingPaths negative;
    {
        const Handle control(CreateFileW(controlPath.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!control.good()) { Check(false, "create own unmapped control"); return; }
        files.control = controlPath;
        negative = NativeMappingTargetPath(control.get());
    }
    NativeMappingPaths imagePath;
    {
        const Handle image(CreateFileW(files.exe.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (image.good()) imagePath = NativeMappingTargetPath(image.get());
    }
    const auto overlaps = [](const NativeMappingPaths& x, const NativeMappingPaths& y) {
        return x.matches(y.normalized) || x.matches(y.opened);
    };
    if (target.empty() || negative.empty() || imagePath.empty() ||
        overlaps(target, negative) || overlaps(target, imagePath) || overlaps(negative, imagePath)) {
        Check(false, "capture distinct owned mapping paths"); return;
    }
    const auto prefix = std::wstring(L"Local\\LockPeek-Mapping-") + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const auto readyName = prefix + L"-ready", stopName = prefix + L"-stop";
    const Handle ready(CreateEventW(nullptr, TRUE, FALSE, readyName.c_str()));
    const Handle stop(CreateEventW(nullptr, TRUE, FALSE, stopName.c_str()));
    if (!ready.good() || !stop.good()) { Check(false, "create owned mapping events"); return; }
    Child child;
    struct Release { HANDLE event; ~Release() { SetEvent(event); } } release{stop.get()};
    std::wstring command = QuoteArgument(files.exe) + L" --hold-mapping " +
        QuoteArgument(files.data) + L" " + QuoteArgument(readyName) + L" " + QuoteArgument(stopName);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(files.exe.c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        Check(false, "launch owned mapping child"); return;
    }
    child.p = pi.hProcess; child.t = pi.hThread; child.pid = pi.dwProcessId;
    if (WaitForSingleObject(ready.get(), 10000) != WAIT_OBJECT_0) {
        Check(false, "owned child ready after closing file and mapping handles"); return;
    }
    HANDLE raw = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), child.p, GetCurrentProcess(), &raw,
        PROCESS_QUERY_INFORMATION, FALSE, 0)) {
        Check(false, "derive query-only reference to retained owned child"); return;
    }
    const Handle query(raw);
    NativeMappingPaths dllNative;
    {
        const auto dllPath = files.data + L"-fixture.dll";
        const Handle dll(CreateFileW(dllPath.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (dll.good()) dllNative = NativeMappingTargetPath(dll.get());
    }
    if (dllNative.empty() || overlaps(dllNative, target) || overlaps(dllNative, imagePath) ||
        overlaps(dllNative, negative)) {
        Check(false, "capture distinct project-built loaded DLL path"); return;
    }
    const auto data = ObserveMappedPath(query.get(), target, 65536, 5000);
    const auto image = ObserveMappedPath(query.get(), imagePath, 65536, 5000);
    const auto dll = ObserveMappedPath(query.get(), dllNative, 65536, 5000);
    const auto absent = ObserveMappedPath(query.get(), negative, 65536, 5000);
    const uint32_t pids[]{static_cast<uint32_t>(child.pid)};
    const std::unique_ptr<MappingSweep> coverageStorage(new MappingSweep(ObserveMappingProcessList(target, pids, 5000)));
    const auto& coverage = *coverageStorage;
    FILETIME created{}, exited{}, kernel{}, user{};
    ULARGE_INTEGER identity{};
    if (GetProcessTimes(child.p, &created, &exited, &kernel, &user)) {
        identity.LowPart = created.dwLowDateTime;
        identity.HighPart = created.dwHighDateTime;
    }
    Check(ValidMappingSweep(coverage) && coverage.count == 1 && identity.QuadPart &&
          coverage.hits[0].pid == child.pid && coverage.hits[0].creation == identity.QuadPart &&
          coverage.hits[0].dataRegions > 0 && !coverage.hits[0].imageRegions,
          "bounded process-list mapping observation attributes retained owned child identity");
    Check(data.dataMatches > 0 && !data.imageMatches && !data.error && !data.canceled,
          "actual ordinary remote retained data view detected without source handles");
    Check(image.imageMatches > 0 && !image.error && !image.canceled,
          "actual ordinary remote owned executable image detected");
    Check(dll.imageMatches > 0 && !dll.dataMatches && !dll.error && !dll.canceled,
          "actual ordinary remote project-built loaded DLL detected");
    Check(!absent.imageMatches && !absent.dataMatches && !absent.error && !absent.canceled &&
          !absent.timedOut && !absent.limited,
          "distinct unmapped control has no observed match in owned child");
    const auto observeIsolated = [&](const std::wstring& path) {
        TargetIdentity expected{};
        {
            const Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            FILE_ID_INFO info{};
            if (!file.good() || !GetFileInformationByHandleEx(file.get(), FileIdInfo,
                &info, sizeof(info))) {
                MappingSweep unavailable{};
                unavailable.error = ERROR_INVALID_DATA;
                return unavailable;
            }
            expected.volume = info.VolumeSerialNumber;
            std::memcpy(expected.fileId.data(), info.FileId.Identifier, expected.fileId.size());
        }
        return RunIsolatedMappingTest(path, expected, static_cast<uint32_t>(child.pid),
            GetTickCount64() + kMappingSweepBudgetMs);
    };
    const std::unique_ptr<MappingSweep> isolatedDataStorage(new MappingSweep(observeIsolated(files.data)));
    const auto& isolatedData = *isolatedDataStorage;
    const std::unique_ptr<MappingSweep> isolatedImageStorage(new MappingSweep(observeIsolated(files.exe)));
    const auto& isolatedImage = *isolatedImageStorage;
    const std::unique_ptr<MappingSweep> isolatedDllStorage(new MappingSweep(observeIsolated(files.data + L"-fixture.dll")));
    const auto& isolatedDll = *isolatedDllStorage;
    const std::unique_ptr<MappingSweep> isolatedControlStorage(new MappingSweep(observeIsolated(files.control)));
    const auto& isolatedControl = *isolatedControlStorage;
    const auto observedChild = [&](const MappingSweep& reply, bool imageExpected) {
        return ValidMappingSweep(reply) && !reply.error && reply.count == 1 &&
            reply.hits[0].pid == child.pid && reply.hits[0].creation == identity.QuadPart &&
            (imageExpected ? reply.hits[0].imageRegions && !reply.hits[0].dataRegions :
                             reply.hits[0].dataRegions && !reply.hits[0].imageRegions);
    };
    Check(identity.QuadPart && observedChild(isolatedData, false),
          "ordinary isolated mapping worker detects owned retained data view");
    Check(identity.QuadPart && observedChild(isolatedImage, true),
          "ordinary isolated mapping worker detects owned executable image");
    Check(identity.QuadPart && observedChild(isolatedDll, true),
          "ordinary isolated mapping worker detects owned loaded DLL image");
    Check(ValidMappingSweep(isolatedControl) && !isolatedControl.error &&
          isolatedControl.requested == 1 && isolatedControl.inspected == 1 &&
          !isolatedControl.count && !isolatedControl.flags,
          "ordinary isolated mapping worker finds no observed match for distinct control");
    const std::unique_ptr<ScanResult> extendedStorage(new ScanResult(RunExtendedDiagnosticScan(files.data, nullptr)));
    const auto& extended = *extendedStorage;
    const auto& mapped = extended.mapping;
    bool foundChild = false;
    for (uint32_t i = 0; i < mapped.count; ++i) {
        const auto& row = mapped.hits[i];
        if (row.pid == child.pid && row.creation == identity.QuadPart && row.dataRegions && !row.imageRegions)
            foundChild = true;
    }
    const auto json = DiagnosticJsonLine(0, files.data, extended);
    Check(extended.mappingRequested && ValidMappingSweep(mapped) && !mapped.error && foundChild &&
          json.find("\"mapping_observation\":{") != std::string::npos &&
          json.find("\"action_authority\":false") != std::string::npos &&
          MappingReport(extended, true).find(L"not action targets") != std::wstring::npos,
          "ordinary full snapshot extended scan reports actual owned mapped data separately");
    bool named = false;
    const auto slash = files.exe.find_last_of(L"\\/");
    const auto expectedName = files.exe.substr(slash == std::wstring::npos ? 0 : slash + 1);
    for (uint32_t i = 0; i < mapped.count; ++i)
        if (mapped.hits[i].pid == child.pid && MappingProcessName(extended, i) == expectedName) named = true;
    Check(named && MappingReport(extended, true).find(expectedName) != std::wstring::npos &&
          json.find("\"process_basename\":") != std::string::npos,
          "ordinary mapped data report attributes executable basename to exact owned process identity");
    const auto nameFault = L"LOCKPEEK_TEST_MAPPING_NAMES_FAULT";
    struct ClearNameFault { const wchar_t* name; ~ClearNameFault() { SetEnvironmentVariableW(name, nullptr); } } clearNameFault{nameFault};
    const auto faultEventName = L"Local\\LockPeekMappingNamesFault-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const Handle faultStarted(CreateEventW(nullptr, TRUE, FALSE, faultEventName.c_str()));
    const bool freshFaultEvent = faultStarted.good() && GetLastError() != ERROR_ALREADY_EXISTS;
    Check(freshFaultEvent && SetEnvironmentVariableW(nameFault, faultEventName.c_str()) != FALSE,
          "set owned optional mapping name timeout fixture");
    const std::unique_ptr<ScanResult> unnamedStorage(new ScanResult(RunExtendedDiagnosticScan(files.data, nullptr)));
    const auto& unnamed = *unnamedStorage;
    SetEnvironmentVariableW(nameFault, nullptr);
    Check(freshFaultEvent && WaitForSingleObject(faultStarted.get(), 0) == WAIT_OBJECT_0,
          "actual optional mapping name worker reached owned hang fixture");
    bool retained = false;
    for (uint32_t i = 0; i < unnamed.mapping.count; ++i)
        if (unnamed.mapping.hits[i].pid == child.pid &&
            unnamed.mapping.hits[i].creation == identity.QuadPart &&
            unnamed.mapping.hits[i].dataRegions && MappingProcessName(unnamed, i).empty()) retained = true;
    Check(!unnamed.mapping.error && retained,
          "optional mapping name timeout retains actual owned mapped-path evidence");
    bool childInHandleRows = false;
    for (const auto& hit : extended.hits) if (hit.pid == child.pid) childInHandleRows = true;
    Check(!childInHandleRows, "mapping-only child is never synthesized into handle/action rows");
    if (requireOrdinary && foundChild)
        Check(RunUiMappingRegression(GetModuleHandleW(nullptr), files.data, child.p, Check) == 0,
              "ordinary actual native mapping regression completed");
    Check(WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT, "mapping observations leave owned child running");
    std::printf("MAPPING OWNED REMOTE data=%u image=%u control=%u uncertain=%u/%u/%u limited=%d/%d/%d timedOut=%d/%d/%d\n",
        data.dataMatches, image.imageMatches, absent.imageMatches + absent.dataMatches,
        data.uncertain, image.uncertain, absent.uncertain, data.limited, image.limited, absent.limited,
        data.timedOut, image.timedOut, absent.timedOut);
    std::printf("MAPPING OWNED DLL image=%u data=%u uncertain=%u error=%lu limited=%d timedOut=%d\n",
        dll.imageMatches, dll.dataMatches, dll.uncertain, static_cast<unsigned long>(dll.error),
        dll.limited, dll.timedOut);
    SetEvent(stop.get());
    DWORD code = 0;
    Check(WaitForSingleObject(child.p, 10000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.p, &code) && code == 0, "owned mapping child exits cooperatively");
    const auto dllPath = files.data + L"-fixture.dll";
    Check(GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES &&
          GetLastError() == ERROR_FILE_NOT_FOUND, "owned loaded DLL fixture removed on child exit");
}

void CheckHolderExit(const Child& child) {
    if (!child.p) return;
    DWORD code = 0;
    Check(WaitForSingleObject(child.p, 10000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.p, &code) && code == 0,
        "owned file holder exits cooperatively with success");
}
// A failed restore leaves the original spelling unowned. Do not let a
// later fixture cleanup or diagnostic use that spelling as its own file.
bool RestoreMovedFixture(std::wstring& original, const std::wstring& saved) {
    if (MoveFileW(saved.c_str(), original.c_str())) return true;
    original.clear();
    return false;
}
void FixtureRestorationTests() {
    wchar_t directory[MAX_PATH]{}, first[MAX_PATH]{}, second[MAX_PATH]{};
    const auto length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpt", 0, first)) {
        Check(false, "create owned restoration destination control"); return;
    }
    const bool created = GetTempFileNameW(directory, L"lpt", 0, second) != 0;
    if (!created) {
        Check(false, "create owned restoration source control");
        Check(DeleteFileW(first) != FALSE, "remove own destination control");
        return;
    }
    std::wstring original = first;
    const bool restored = RestoreMovedFixture(original, second);
    Check(!restored && original.empty() &&
          GetFileAttributesW(first) != INVALID_FILE_ATTRIBUTES &&
          GetFileAttributesW(second) != INVALID_FILE_ATTRIBUTES,
          "failed fixture restore clears cleanup authority without replacing either owned control");
    Check(DeleteFileW(first) != FALSE, "remove own restoration destination control");
    Check(DeleteFileW(second) != FALSE, "remove own restoration source control");
}
// This test has no external PID/path input. The only possible action target
// is a new, synchronized disposable child launched from our own copied runner.
void D3OwnedExecutionFixture(bool requireOrdinary, bool replacementCase) {
    using namespace lockpeek;
    if (QueryTokenMode().mode != TokenMode::Ordinary) {
        std::puts("D3 EXECUTION NOT RUN: ordinary context required");
        if (requireOrdinary) Check(false, "D3 ordinary acceptance requires ordinary context");
        return;
    }
    wchar_t directory[MAX_PATH + 1]{}, temporary[MAX_PATH + 1]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpd", 0, temporary)) {
        Check(false, "create own D3 disposable fixture"); return;
    }
    struct Cleanup {
        std::wstring data, exe;
        ~Cleanup() {
            if (!exe.empty()) Check(DeleteFileW(exe.c_str()) != FALSE, "remove own D3 executable copy");
            if (!data.empty()) Check(DeleteFileW(data.c_str()) != FALSE, "remove own D3 file");
        }
    } files{temporary, {}};
    wchar_t longPath[MAX_PATH]{};
    const DWORD longLength = GetLongPathNameW(files.data.c_str(), longPath, MAX_PATH);
    if (longLength && longLength < MAX_PATH) files.data = longPath;
    const auto exe = files.data + L"-holder.exe";
    if (!CopyFileW(Self().c_str(), exe.c_str(), TRUE)) {
        Check(false, "copy owned D3 fixture executable"); return;
    }
    files.exe = exe;
    TargetIdentity fileId{};
    {
        const Handle data(CreateFileW(files.data.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        FILE_ID_INFO native{};
        if (!data.good() || !GetFileInformationByHandleEx(data.get(), FileIdInfo, &native, sizeof(native))) {
            Check(false, "capture own D3 file identity"); return;
        }
        fileId.volume = native.VolumeSerialNumber;
        std::memcpy(fileId.fileId.data(), native.FileId.Identifier, fileId.fileId.size());
    }
    const auto prefix = std::wstring(L"Local\\LockPeek-D3-") + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const auto readyName = prefix + L"-ready", stopName = prefix + L"-stop";
    const Handle ready(CreateEventW(nullptr, TRUE, FALSE, readyName.c_str()));
    const Handle stop(CreateEventW(nullptr, TRUE, FALSE, stopName.c_str()));
    if (!ready.good() || !stop.good()) { Check(false, "create owned D3 fixture events"); return; }
    Child child;
    struct Release { HANDLE event; ~Release() { SetEvent(event); } } release{stop.get()};
    if (!LaunchHold(files.data, readyName, stopName, child, replacementCase, files.exe) ||
        WaitForSingleObject(ready.get(), 10000) != WAIT_OBJECT_0) {
        Check(false, "launch owned D3 disposable holder"); return;
    }
    FILETIME creation{}, exit{}, kernel{}, user{};
    std::wstring image(32768, L'\0');
    DWORD imageLength = static_cast<DWORD>(image.size());
    if (!GetProcessTimes(child.p, &creation, &exit, &kernel, &user) ||
        !QueryFullProcessImageNameW(child.p, 0, image.data(), &imageLength) || !imageLength ||
        imageLength >= image.size()) {
        Check(false, "capture owned D3 process identity"); return;
    }
    image.resize(imageLength);
    ULARGE_INTEGER created{};
    created.LowPart = creation.dwLowDateTime;
    created.HighPart = creation.dwHighDateTime;
    const D3Selection selection{{child.pid, created.QuadPart}, fileId, 1};
    const auto scoped = RunIsolatedD3Review(files.data, selection, nullptr);
    if (scoped.status == D3ReviewStatus::ContextUnsupported && !requireOrdinary) {
        std::puts("SCOPED REVIEW NOT RUN: independent ordinary context unavailable");
    } else {
        Check(scoped.status == D3ReviewStatus::HolderObserved && !scoped.error &&
              ValidScopedHolderObservation(scoped.scope, true) && scoped.scope.matches >= 1 &&
              scoped.scope.sameObjectMatches >= 1 &&
              WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
              "actual ordinary selected-process read-only review counts owned matching records");
    }
    std::printf("SCOPED OBJECT RECHECK verified=%u unconfirmed=%u\n",
        scoped.scope.sameObjectMatches, scoped.scope.objectRecheckFailed);
    std::printf("SCOPED REVIEW candidates=%u matches=%u uncertain=%u flags=%u invalid=%u duplicate=%u type=%u attributes=%u unsupported=%u identity=%u attributeError=%u mixedAttributeErrors=%u deniedSnapshotNoRead=%u deniedSnapshotRead=%u\n",
        scoped.scope.candidates, scoped.scope.matches, scoped.scope.uncertain, scoped.scope.flags,
        scoped.scope.invalidRecords, scoped.scope.duplicateFailures, scoped.scope.unknownTypes,
        scoped.scope.attributeFailures, scoped.scope.unsupportedObjects, scoped.scope.identityFailures,
        scoped.scope.firstAttributeError, scoped.scope.mixedAttributeErrors,
        scoped.scope.attributeDeniedSnapshotNoRead, scoped.scope.attributeDeniedSnapshotRead);
    if (!replacementCase && scoped.status == D3ReviewStatus::HolderObserved) {
        const auto controlPath = files.data + L"-review-control";
        struct ReviewControlCleanup {
            const std::wstring& path;
            bool owned = false;
            ~ReviewControlCleanup() {
                if (owned) Check(DeleteFileW(path.c_str()) != FALSE, "remove own review control");
            }
        } controlCleanup{controlPath};
        const Handle control(CreateFileW(controlPath.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        controlCleanup.owned = control.good();
        FILE_ID_INFO native{};
        const bool controlReady = control.good() &&
            GetFileInformationByHandleEx(control.get(), FileIdInfo, &native, sizeof(native));
        Check(controlReady, "create independent owned review control");
        if (controlReady) {
            auto negative = selection;
            negative.file.volume = native.VolumeSerialNumber;
            std::memcpy(negative.file.fileId.data(), native.FileId.Identifier, negative.file.fileId.size());
            Check(negative.file != selection.file, "owned review control has distinct File ID");
            const auto absent = RunIsolatedD3Review(controlPath, negative, nullptr);
            Check(absent.status == D3ReviewStatus::HolderNotObserved && !absent.error &&
                  ValidScopedHolderObservation(absent.scope, false) &&
                  WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                  "actual ordinary negative scoped review retains valid counts and owned holder");
            auto changed = selection;
            changed.file = negative.file;
            const auto refused = RunIsolatedD3Review(files.data, changed, nullptr);
            Check(refused.status == D3ReviewStatus::FileChanged && refused.scope == ScopedHolderObservation{} &&
                  WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                  "actual changed-file scoped review refuses and returns no counts");
        }
    }
    const auto preflight = RunIsolatedD3Preflight(files.data, selection, image, nullptr);
    std::printf("D3 owned execution preflight status=%u error=%lu\n",
                static_cast<unsigned>(preflight.status), preflight.error);
    if (preflight.status == D3ReviewStatus::ContextUnsupported && !requireOrdinary) {
        std::puts("D3 EXECUTION NOT RUN: independent ordinary context unavailable");
        return;
    }
    Check(preflight.status == D3ReviewStatus::ForceReady && preflight.scope == ScopedHolderObservation{},
          "D3 actual owned technical preflight remains separate from scoped diagnostic counts");
    if (preflight.status != D3ReviewStatus::ForceReady) return;
    if (replacementCase) {
        struct Replacement {
            std::wstring path, saved;
            bool attempted = false, moved = false, created = false;
        } change{files.data, files.data + L"-original"};
        const auto replaceAtBoundary = [](void* context) -> bool {
            auto& fixture = *static_cast<Replacement*>(context);
            fixture.attempted = true;
            fixture.moved = MoveFileW(fixture.path.c_str(), fixture.saved.c_str()) != FALSE;
            if (!fixture.moved) return false;
            const Handle replacement(CreateFileW(fixture.path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            fixture.created = replacement.good();
            return fixture.created;
        };
        const auto refused = RunOwnedD3CloseFixture(child.p, files.data, selection, image, nullptr,
            GetTickCount64(), replaceAtBoundary, &change);
        Check(change.attempted && change.moved && change.created,
              "D3 replace actual owned pathname after final preflight");
        Check(refused.status == D3ReviewStatus::FileChanged && WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
              "D3 final file check refuses replaced pathname after successful holder/rights review");
        // Restore only the files created/moved by this fixture.
        if (change.created) Check(DeleteFileW(change.path.c_str()) != FALSE, "remove own D3 replacement");
        if (change.moved) {
            // Release our fixture before restoration, including on a failed
            // refusal assertion. Never modify a non-fixture destination.
            SetEvent(stop.get());
            CheckHolderExit(child);
            const bool restored = RestoreMovedFixture(files.data, change.saved);
            Check(restored, "restore own D3 original pathname");
            if (!restored) Check(DeleteFileW(change.saved.c_str()) != FALSE, "clean up moved owned original");
        }
        return;
    }
    volatile LONG canceled = 1;
    Check(RunOwnedD3CloseFixture(child.p, files.data, selection, image, &canceled).status == D3ReviewStatus::Canceled &&
          WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT, "D3 canceled actual request leaves holder alive");
    const auto now = GetTickCount64();
    const auto expired = now > 30001 ? now - 30001 : 0;
    Check(RunOwnedD3CloseFixture(child.p, files.data, selection, image, nullptr, expired).status == D3ReviewStatus::Canceled &&
          WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT, "D3 expired or invalid actual confirmation refuses");
    auto staleProcess = selection;
    ++staleProcess.process.creation;
    Check(RunOwnedD3CloseFixture(child.p, files.data, staleProcess, image, nullptr).status == D3ReviewStatus::Excluded &&
          WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT, "D3 stale owned process identity refuses");
    auto stale = selection;
    ++stale.file.volume;
    Check(RunOwnedD3CloseFixture(child.p, files.data, stale, image, nullptr).status == D3ReviewStatus::FileChanged &&
          WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT, "D3 changed file refuses actual request");
    // A real unrelated file with its own valid ID is not a holder observation.
    const std::wstring other = files.data + L"-not-held";
    bool createdOther = false;
    {
        const Handle data(CreateFileW(other.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        createdOther = data.good();
        FILE_ID_INFO native{};
        const bool captured = createdOther && GetFileInformationByHandleEx(data.get(), FileIdInfo, &native, sizeof(native));
        Check(captured, "create independent owned non-held file identity");
        if (captured) {
            auto unrelated = selection;
            unrelated.file.volume = native.VolumeSerialNumber;
            std::memcpy(unrelated.file.fileId.data(), native.FileId.Identifier, unrelated.file.fileId.size());
            const auto noHolder = RunOwnedD3CloseFixture(child.p, other, unrelated, image, nullptr);
            Check(noHolder.status == D3ReviewStatus::HolderNotObserved &&
                  WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                  "D3 actual executor refuses absent positive selected holder");
        }
    }
    if (createdOther) Check(DeleteFileW(other.c_str()) != FALSE, "remove independent owned non-held file");
    else return; // a pre-existing path is not ours to delete
    const auto outcome = RunOwnedD3CloseFixture(child.p, files.data, selection, image, nullptr);
    DWORD code = 0;
    const bool exited = WaitForSingleObject(child.p, 0) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.p, &code) && code == ERROR_CANCELLED;
    Check(outcome.status == D3ReviewStatus::Terminated && exited,
          "D3 single owned process termination observed on retained reference");
    if (exited) {
        const auto probe = RunIsolatedDeleteProbe(files.data, fileId, nullptr);
        Check(probe.status == DeleteProbeStatus::Opened, "D3 owned file release verified independently");
        const auto scan = RunIsolatedScan(files.data, nullptr);
        bool selectedStillObserved = false;
        for (const auto& hit : scan.hits)
            if (hit.pid == selection.process.pid && hit.creation == selection.process.creation)
                selectedStillObserved = true;
        Check(!scan.win32Error && !scan.ntstatus && !scan.timeout && !scan.canceled &&
              scan.targetIdentityAvailable && scan.targetVolume == fileId.volume &&
              scan.targetFileId == fileId.fileId && !selectedStillObserved,
              "D3 rescan of exact owned file no longer observes terminated instance");
    }
}
void D3OwnedExecutionTests(bool requireOrdinary) {
    if (lockpeek::QueryTokenMode().mode != lockpeek::TokenMode::Ordinary) {
        std::puts("D3 EXECUTION NOT RUN: ordinary context required");
        if (requireOrdinary) Check(false, "D3 ordinary acceptance requires ordinary context");
        return;
    }
    const int before = failures;
    D3OwnedExecutionFixture(requireOrdinary, true);
    if (failures == before) D3OwnedExecutionFixture(requireOrdinary, false);
}
struct D4FixtureEvents {
    Handle ready, switchEvent, released, stop;
};
bool D4MakeEvents(const std::wstring& prefix, D4FixtureEvents& events) {
    const auto make = [](const std::wstring& name) {
        return Handle(CreateEventW(nullptr, TRUE, FALSE, name.c_str()));
    };
    events.ready = make(prefix + L"-ready");
    events.switchEvent = make(prefix + L"-switch");
    events.released = make(prefix + L"-released");
    events.stop = make(prefix + L"-stop");
    return events.ready.good() && events.switchEvent.good() && events.released.good() && events.stop.good();
}
bool D4Launch(const std::wstring& exe, const std::wstring& arguments, Child& child,
              PSECURITY_DESCRIPTOR processDescriptor = nullptr) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    SECURITY_ATTRIBUTES sa{sizeof(sa), processDescriptor, FALSE};
    std::wstring command = lockpeek::QuoteArgument(exe) + L" " + arguments;
    const BOOL launched = CreateProcessW(exe.c_str(), command.data(),
        processDescriptor ? &sa : nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, nullptr, &si, &pi);
    if (!launched) return false;
    child.p = pi.hProcess;
    child.t = pi.hThread;
    child.pid = pi.dwProcessId;
    return true;
}
bool D4CaptureSelection(Child& child, const std::wstring& path, lockpeek::D4Selection& selection,
                        std::wstring& image) {
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(child.p, &creation, &exit, &kernel, &user)) return false;
    image.assign(32768, L'\0');
    DWORD length = static_cast<DWORD>(image.size());
    if (!QueryFullProcessImageNameW(child.p, 0, image.data(), &length) ||
        !length || length >= image.size()) return false;
    image.resize(length);
    const Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    FILE_ID_INFO native{};
    if (!file.good() || !GetFileInformationByHandleEx(file.get(), FileIdInfo, &native, sizeof(native)))
        return false;
    ULARGE_INTEGER stamp{};
    stamp.LowPart = creation.dwLowDateTime;
    stamp.HighPart = creation.dwHighDateTime;
    selection.process = {child.pid, stamp.QuadPart};
    selection.file = {native.VolumeSerialNumber, {}};
    std::memcpy(selection.file.fileId.data(), native.FileId.Identifier, selection.file.fileId.size());
    selection.generation = 1;
    selection.slot = 0;
    return true;
}
bool D4StopChild(Child& child, const Handle& stop) {
    if (!child.p) return true;
    if (!SetEvent(stop.get())) return false;
    const DWORD waited = WaitForSingleObject(child.p, 10000);
    DWORD code = 0;
    const bool exited = waited == WAIT_OBJECT_0 && GetExitCodeProcess(child.p, &code);
    if (!exited || code != 0)
        std::printf("D4 FIXTURE EXIT wait=%lu observed=%d code=%lu\n",
            static_cast<unsigned long>(waited), exited, static_cast<unsigned long>(code));
    return exited && code == 0;
}
bool D4TargetIdentity(const std::wstring& path, lockpeek::TargetIdentity& identity) {
    const Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    FILE_ID_INFO native{};
    if (!file.good() || !GetFileInformationByHandleEx(file.get(), FileIdInfo, &native, sizeof(native)))
        return false;
    identity = {native.VolumeSerialNumber, {}};
    std::memcpy(identity.fileId.data(), native.FileId.Identifier, identity.fileId.size());
    return true;
}
void D4OwnedExecutionTests(bool requireOrdinary) {
    using namespace lockpeek;
    if (QueryTokenMode().mode != TokenMode::Ordinary) {
        std::puts("D4 OWNED EXECUTION NOT RUN: ordinary non-elevated context required");
        if (requireOrdinary) Check(false, "D4 ordinary acceptance requires ordinary context");
        return;
    }
    wchar_t directory[MAX_PATH]{}, rawData[MAX_PATH]{}, rawControl[MAX_PATH]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpd", 0, rawData) ||
        !GetTempFileNameW(directory, L"lpd", 0, rawControl)) {
        Check(false, "create owned D4 disposable files"); return;
    }
    struct D4Cleanup {
        std::wstring data, control, exe;
        ~D4Cleanup() {
            if (!exe.empty()) Check(DeleteFileW(exe.c_str()) != FALSE, "remove owned D4 executable copy");
            if (!control.empty()) Check(DeleteFileW(control.c_str()) != FALSE, "remove owned D4 control file");
            if (!data.empty()) Check(DeleteFileW(data.c_str()) != FALSE, "remove owned D4 data file");
        }
    } files{rawData, rawControl, {}};
    const std::wstring exe = files.data + L"-d4.exe";
    if (!CopyFileW(Self().c_str(), exe.c_str(), TRUE)) {
        Check(false, "copy owned D4 fixture executable"); return;
    }
    files.exe = exe;
    TargetIdentity expected{}, controlId{};
    if (!D4TargetIdentity(files.data, expected) || !D4TargetIdentity(files.control, controlId) ||
        expected == controlId) {
        Check(false, "capture owned D4 file identity"); return;
    }
    {
        const auto openFixture = [](const std::wstring& path) {
            return CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
                FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        };
        const Handle pinned(openFixture(files.data)), same(openFixture(files.data)), other(openFixture(files.control));
        wchar_t fs[32]{};
        if (pinned.good() && GetVolumeInformationByHandleW(pinned.get(), nullptr, 0, nullptr, nullptr,
                nullptr, fs, static_cast<DWORD>(std::size(fs))) && std::wstring_view(fs) == L"NTFS") {
            Check(same.good() && other.good() && D4ExclusionFixture(pinned.get(), same.get(), other.get(), expected),
                  "D4 NTFS exclusions distinguish a control file from a second open of the target");
            HANDLE input = nullptr, output = nullptr;
            const bool created = CreatePipe(&input, &output, nullptr, 0) != FALSE;
            const Handle reader(input), writer(output);
            const auto limited = [](HANDLE source) {
                HANDLE copy = nullptr;
                return DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &copy, 0, FALSE, 0)
                    ? copy : nullptr;
            };
            const Handle targetCopy(limited(same.get())), controlCopy(limited(other.get()));
            Check(created && reader.good() && writer.good() && targetCopy.good() && controlCopy.good() &&
                  D4DeviceFixture(pinned.get(), targetCopy.get(), controlCopy.get(), reader.get()),
                  "D4 excludes a pipe and distinguishes restricted NTFS handles without accepting an unknown device");
        } else if (requireOrdinary) Check(false, "D4 hosted qualification requires disposable NTFS files");
    }
    int index = 0;
    const auto prefix = [&] {
        return std::wstring(L"Local\\LockPeekD4-") + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++index);
    };
    // Success path, default-off, cancellation, expiry, stale and wrong-file refusals.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        Check(D4MakeEvents(eventsPrefix, ev), "create owned D4 success fixture events");
        Child child;
        const bool launched = D4Launch(exe, L"--d4-hold-directory " +
            QuoteArgument(eventsPrefix + L"-ready") + L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 single-handle child");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 single-handle child signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 single-handle selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            Check(preflight.status == D4ReviewStatus::Eligible && !preflight.error && preflight.slot &&
                  ValidScopedHolderObservation(preflight.scope, true) && preflight.scope.matches == 1 &&
                  preflight.scope.sameObjectMatches == 1 && !preflight.scope.objectRecheckFailed,
                  "D4 owned preflight identifies one exact regular-file handle");
            std::printf("D4 OWNED preflight status=%u slot=%llX matches=%u uncertain=%u error=%lu fileType=%u candidates=%u invalid=%u dup=%u unk=%u attr=%u unsupp=%u idFail=%u recheckFail=%u sameObj=%u\n",
                static_cast<unsigned>(preflight.status), static_cast<unsigned long long>(preflight.slot),
                preflight.scope.matches, preflight.scope.uncertain, static_cast<unsigned long>(preflight.error),
                preflight.scope.fileType, preflight.scope.candidates, preflight.scope.invalidRecords, preflight.scope.duplicateFailures,
                preflight.scope.unknownTypes, preflight.scope.attributeFailures, preflight.scope.unsupportedObjects,
                preflight.scope.identityFailures, preflight.scope.objectRecheckFailed, preflight.scope.sameObjectMatches);
            if (preflight.status == D4ReviewStatus::Eligible) {
                auto selected = base;
                selected.slot = preflight.slot;
                const auto alive = [&] { return WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT; };
                const auto off = RunConfirmedD4Close(files.data, selected, image, preflight.retained,
                    false, GetTickCount64(), nullptr);
                Check(off.status == D4CloseStatus::Refused && off.error == ERROR_ACCESS_DENIED &&
                      off.sourceCloseCalls == 0 && alive(),
                      "D4 default-off session refuses without source-close call");
                volatile LONG canceled = 1;
                const auto killed = RunConfirmedD4Close(files.data, selected, image, preflight.retained,
                    true, GetTickCount64(), &canceled);
                Check(killed.status == D4CloseStatus::Canceled && killed.sourceCloseCalls == 0 && alive(),
                      "D4 cancellation refuses without source-close call");
                const auto now = GetTickCount64();
                const auto expired = now > 30001 ? now - 30001 : 0;
                const auto staleConfirmation = RunConfirmedD4Close(files.data, selected, image,
                    preflight.retained, true, expired, nullptr);
                Check(staleConfirmation.status == D4CloseStatus::Canceled &&
                      staleConfirmation.sourceCloseCalls == 0 && alive(),
                      "D4 expired or invalid confirmation refuses without source-close call");
                auto changedProcess = selected;
                ++changedProcess.process.creation;
                const auto processRefusal = RunConfirmedD4Close(files.data, changedProcess, image,
                    preflight.retained, true, now, nullptr);
                Check(processRefusal.status == D4CloseStatus::Refused &&
                      processRefusal.sourceCloseCalls == 0 && alive(),
                      "D4 stale owned process identity refuses without source-close call");
                auto changedSlot = selected;
                changedSlot.slot += 4;
                const auto slotRefusal = RunConfirmedD4Close(files.data, changedSlot, image,
                    preflight.retained, true, now, nullptr);
                Check(slotRefusal.status == D4CloseStatus::Refused &&
                      slotRefusal.sourceCloseCalls == 0 && alive(),
                      "D4 mismatched or stale slot refuses without source-close call");
                auto wrongFile = selected;
                wrongFile.file = controlId;
                const auto fileRefusal = RunConfirmedD4Close(files.data, wrongFile, image,
                    preflight.retained, true, now, nullptr);
                Check(fileRefusal.status == D4CloseStatus::Refused &&
                      fileRefusal.sourceCloseCalls == 0 && alive(),
                      "D4 wrong-file selection refuses without source-close call");
                const auto result = RunConfirmedD4Close(files.data, selected, image,
                    preflight.retained, true, now, nullptr);
                Check(result.status == D4CloseStatus::ClosedExpected && result.error == ERROR_SUCCESS &&
                      result.sourceCloseCalls == 1 && result.apiSuccess && result.returnedExpectedObject &&
                      alive(), "D4 single owned source-close reports API success and expected object");
                Check(result.slotAfter == D4SlotAfter::Absent,
                      "D4 owned source slot observed absent after source closure");
                const auto after = RunIsolatedD4Preflight(files.data, base, image, nullptr);
                Check(after.status == D4ReviewStatus::NoHandle && alive(),
                      "D4 fresh preflight observes no remaining matching owned handle");
                Check(D4StopChild(child, ev.stop), "D4 owned child remains alive after close and exits cooperatively");
                const auto scan = RunIsolatedScan(files.data, nullptr);
                bool selectedObserved = false;
                for (const auto& hit : scan.hits)
                    if (hit.pid == selected.process.pid && hit.creation == selected.process.creation)
                        selectedObserved = true;
                Check(!scan.win32Error && !scan.ntstatus && !scan.timeout && !scan.canceled &&
                      scan.targetIdentityAvailable && scan.targetVolume == expected.volume &&
                      scan.targetFileId == expected.fileId && !selectedObserved,
                      "D4 exact-file rescan observes no match for the closed owned handle");
            }
        } else {
            Check(false, "capture owned D4 process/file selection");
        }
        if (child.p) { SetEvent(ev.stop.get()); WaitForSingleObject(child.p, 10000); }
    }
    // Non-file and ambiguous two-handle fixtures: zero calls.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        D4MakeEvents(eventsPrefix, ev);
        Child child;
        const bool launched = D4Launch(exe, L"--d4-hold-none " +
            QuoteArgument(eventsPrefix + L"-ready") + L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 non-file fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 non-file fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 non-file selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            Check(preflight.status == D4ReviewStatus::NoHandle && !preflight.slot,
                  "D4 owned non-file-only process has no matching regular-file handle");
            auto selected = base;
            selected.slot = 4;
            const auto refused = RunConfirmedD4Close(files.data, selected, image, nullptr, true, GetTickCount64(), nullptr);
            Check(refused.status == D4CloseStatus::Refused && refused.sourceCloseCalls == 0,
                  "D4 non-file target refuses without source-close call");
        }
        Check(D4StopChild(child, ev.stop), "D4 non-file owned child exits cooperatively");
    }
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        D4MakeEvents(eventsPrefix, ev);
        Child child;
        const bool launched = D4Launch(exe, L"--d4-hold-two " + QuoteArgument(files.data) + L" " +
            QuoteArgument(eventsPrefix + L"-ready") + L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 ambiguous two-handle fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 ambiguous fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 ambiguous selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            Check(preflight.status == D4ReviewStatus::AmbiguousHandles && preflight.scope.matches == 2 &&
                  preflight.stage == D4ReviewStage::InitialReview &&
                  !preflight.slot && !preflight.observedAt && !preflight.retained,
                  "D4 same File ID with distinct objects is ambiguous and refused");
            auto selected = base;
            selected.slot = 4;
            const auto refused = RunConfirmedD4Close(files.data, selected, image, nullptr, true, GetTickCount64(), nullptr);
            Check(refused.status == D4CloseStatus::Refused && refused.sourceCloseCalls == 0 &&
                  WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                  "D4 ambiguous selected objects refuse without source-close call");
        }
        Check(D4StopChild(child, ev.stop), "D4 two-handle owned child exits cooperatively");
    }
    // Role exclusion: child uses the same executable image as the review worker.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        D4MakeEvents(eventsPrefix, ev);
        Child child;
        const bool launched = D4Launch(Self(), L"--hold " + QuoteArgument(files.data) + L" " +
            QuoteArgument(eventsPrefix + L"-ready") + L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 role-exclusion fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 role-exclusion fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 role-exclusion selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            Check(preflight.status == D4ReviewStatus::Excluded,
                  "D4 own-image role exclusion refuses the owned copied process");
            auto selected = base;
            selected.slot = 4;
            const auto refused = RunConfirmedD4Close(files.data, selected, image, nullptr, true, GetTickCount64(), nullptr);
            Check(refused.status == D4CloseStatus::Refused && refused.sourceCloseCalls == 0 &&
                  WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                  "D4 role refusal issues no source-close call");
        }
        Check(D4StopChild(child, ev.stop), "D4 role-refused owned child exits cooperatively");
    }
    // Access-denied fixture offers only fresh diagnostic UAC and issues no call.
    {
        HANDLE tokenRaw = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tokenRaw)) {
            const Handle token(tokenRaw);
            alignas(TOKEN_USER) std::array<std::byte, 512> userBytes{};
            DWORD used = 0;
            LPWSTR sidString = nullptr;
            if (GetTokenInformation(token.get(), TokenUser, userBytes.data(),
                    static_cast<DWORD>(userBytes.size()), &used) && used >= sizeof(TOKEN_USER)) {
                TOKEN_USER user{};
                std::memcpy(&user, userBytes.data(), sizeof(user));
                if (ConvertSidToStringSidW(user.User.Sid, &sidString)) {
                    const std::wstring allow = std::wstring(L"(A;;GA;;;") + sidString + L")";
                    const std::wstring denied = L"D:P(D;;0x0040;;;WD)" + allow;
                    LocalFree(sidString);
                    PSECURITY_DESCRIPTOR descriptor = nullptr;
                    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(denied.c_str(),
                            SDDL_REVISION_1, &descriptor, nullptr)) {
                        const auto eventsPrefix = prefix();
                        D4FixtureEvents ev{};
                        D4MakeEvents(eventsPrefix, ev);
                        Child child;
                        const bool launched = D4Launch(exe, L"--hold " + QuoteArgument(files.data) + L" " +
                            QuoteArgument(eventsPrefix + L"-ready") + L" " + QuoteArgument(eventsPrefix + L"-stop"),
                            child, descriptor);
                        Check(launched, "launch owned D4 access-denied fixture");
                        LocalFree(descriptor);
                        D4Selection base{};
                        std::wstring image;
                        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
                        Check(ready, "owned D4 access-denied fixture signals ready");
                        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
                        Check(captured, "capture owned D4 access-denied selection");
                        if (captured) {
                            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
                            Check(preflight.status == D4ReviewStatus::ActionAccessDenied &&
                                  D4ActionElevationOffer(preflight) &&
                                  WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                                  "D4 insufficient duplicate rights offers explicit fresh UAC without replay");
                            auto selected = base;
                            selected.slot = 4;
                            const auto refused = RunConfirmedD4Close(files.data, selected, image, nullptr, true,
                                GetTickCount64(), nullptr);
                            Check(refused.status == D4CloseStatus::Refused && refused.sourceCloseCalls == 0,
                                  "D4 access-denied candidate refuses without source-close call");
                        }
                        Check(D4StopChild(child, ev.stop), "D4 access-denied owned child exits cooperatively");
                    }
                }
            }
        }
    }
    // API failure with no retry; classify actual source-slot side effect.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        D4MakeEvents(eventsPrefix, ev);
        Child child;
        const bool launched = D4Launch(exe, L"--hold " + QuoteArgument(files.data) + L" " +
            QuoteArgument(eventsPrefix + L"-ready") + L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 API-failure fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 API-failure fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 API-failure selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            if (preflight.status == D4ReviewStatus::Eligible) {
                auto selected = base;
                selected.slot = preflight.slot;
                const Handle nonProcess(CreateEventW(nullptr, TRUE, FALSE, nullptr));
                const auto failed = RunOwnedD4CloseFixture(child.p, files.data, selected, preflight.retained, image, nullptr,
                    GetTickCount64(), nullptr, nullptr, nonProcess.get());
                std::printf("D4 OWNED API FAILURE status=%u error=%lu calls=%u api=%d slotAfter=%u\n",
                    static_cast<unsigned>(failed.status), failed.error, failed.sourceCloseCalls,
                    failed.apiSuccess ? 1 : 0, static_cast<unsigned>(failed.slotAfter));
                Check(failed.sourceCloseCalls == 1 && !failed.apiSuccess &&
                      failed.status == D4CloseStatus::RequestFailedUncertain &&
                      WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                      "D4 API failure is reported as uncertain with exactly one call and no retry");
                Check(failed.slotAfter != D4SlotAfter::NotObserved,
                      "D4 API failure observes actual source slot state instead of assuming no side effect");
                if (failed.slotAfter == D4SlotAfter::Absent) {
                    const auto again = RunConfirmedD4Close(files.data, selected, image, preflight.retained, true,
                        GetTickCount64(), nullptr);
                    Check(again.status == D4CloseStatus::Refused && again.sourceCloseCalls == 0,
                          "D4 failure after side effect is never retried automatically");
                }
            } else {
                Check(false, "D4 API failure fixture requires eligible owned handle");
            }
        }
        Check(D4StopChild(child, ev.stop), "D4 API-failure owned child remains alive and exits cooperatively");
    }
    // Same File ID, exact reused slot, different object before the second
    // preflight: the confirmation must remain pinned to the original object.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        Check(D4MakeEvents(eventsPrefix, ev), "create same-file preconfirmation fixture events");
        Child child;
        const bool launched = D4Launch(exe, L"--d4-hold-switch same " + QuoteArgument(files.data) + L" " +
            QuoteArgument(files.data) + L" " + QuoteArgument(eventsPrefix + L"-ready") + L" " +
            QuoteArgument(eventsPrefix + L"-switch") + L" " + QuoteArgument(eventsPrefix + L"-released") + L" " +
            QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch same-file preconfirmation switch fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "same-file preconfirmation fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture same-file preconfirmation selection");
        if (captured) {
            const auto original = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            Check(original.status == D4ReviewStatus::Eligible && original.retained && original.slot,
                  "same-file preconfirmation original handle is eligible and retained");
            if (original.status == D4ReviewStatus::Eligible && original.retained && original.slot) {
                Check(SetEvent(ev.switchEvent.get()) &&
                      WaitForSingleObject(ev.released.get(), 10000) == WAIT_OBJECT_0,
                      "owned fixture closes and reopens the same File ID into the exact prior slot");
                const auto replacement = RunIsolatedD4Preflight(files.data, base, image, nullptr);
                std::printf("D4 SAME-FILE SWITCH originalSlot=%llX replacementSlot=%llX status=%u error=%lu\n",
                    static_cast<unsigned long long>(original.slot),
                    static_cast<unsigned long long>(replacement.slot),
                    static_cast<unsigned>(replacement.status), static_cast<unsigned long>(replacement.error));
                Check(replacement.status == D4ReviewStatus::Eligible && replacement.retained &&
                      replacement.slot == original.slot &&
                      !D4SameRetainedObjectForTest(original.retained->value, replacement.retained->value),
                      "fixture proves same File ID and reused slot now refer to a different kernel object");
                auto selected = base;
                selected.slot = original.slot;
                const auto refused = RunConfirmedD4Close(files.data, selected, image, original.retained,
                    true, GetTickCount64(), nullptr);
                Check(refused.status == D4CloseStatus::Refused && refused.sourceCloseCalls == 0 &&
                      WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                      "same-File-ID slot replacement before confirmation refuses with zero source-close calls");
            }
        }
        Check(D4StopChild(child, ev.stop), "same-file preconfirmation fixture exits cooperatively");
    }
    // Same File ID/different object replaced at action boundary is reported, not hidden.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        D4MakeEvents(eventsPrefix, ev);
        Child child;
        const bool launched = D4Launch(exe, L"--d4-hold-switch same " + QuoteArgument(files.data) + L" " +
            QuoteArgument(files.data) + L" " + QuoteArgument(eventsPrefix + L"-ready") + L" " +
            QuoteArgument(eventsPrefix + L"-switch") + L" " + QuoteArgument(eventsPrefix + L"-released") +
            L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 same-File-ID boundary fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 same-File-ID boundary fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 same-File-ID boundary selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            if (preflight.status == D4ReviewStatus::Eligible) {
                auto selected = base;
                selected.slot = preflight.slot;
                struct Boundary { HANDLE switchEvent, released; };
                Boundary boundary{ev.switchEvent.get(), ev.released.get()};
                const auto replaceAtBoundary = [](void* context) -> bool {
                    auto& b = *static_cast<Boundary*>(context);
                    return SetEvent(b.switchEvent) &&
                        WaitForSingleObject(b.released, 10000) == WAIT_OBJECT_0;
                };
                const auto mismatch = RunOwnedD4CloseFixture(child.p, files.data, selected, preflight.retained, image, nullptr,
                    GetTickCount64(), replaceAtBoundary, &boundary);
                std::printf("D4 OWNED BOUNDARY status=%u api=%d different=%d calls=%u slotAfter=%u\n",
                    static_cast<unsigned>(mismatch.status), mismatch.apiSuccess ? 1 : 0,
                    mismatch.returnedDifferentObject ? 1 : 0, mismatch.sourceCloseCalls,
                    static_cast<unsigned>(mismatch.slotAfter));
                Check(mismatch.sourceCloseCalls == 1 && mismatch.status == D4CloseStatus::ClosedObjectMismatch &&
                      mismatch.returnedDifferentObject && mismatch.apiSuccess &&
                      WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                      "D4 boundary slot replacement with same File ID reports wrong object without retry");
            } else {
                Check(false, "D4 boundary fixture requires eligible owned handle");
            }
        }
        Check(D4StopChild(child, ev.stop), "D4 boundary owned child exits cooperatively");
    }
    // Stale slot reused by a different owned file between preflight and confirmation.
    {
        const auto eventsPrefix = prefix();
        D4FixtureEvents ev{};
        D4MakeEvents(eventsPrefix, ev);
        Child child;
        const bool launched = D4Launch(exe, L"--d4-hold-switch different " + QuoteArgument(files.data) + L" " +
            QuoteArgument(files.control) + L" " + QuoteArgument(eventsPrefix + L"-ready") + L" " +
            QuoteArgument(eventsPrefix + L"-switch") + L" " + QuoteArgument(eventsPrefix + L"-released") +
            L" " + QuoteArgument(eventsPrefix + L"-stop"), child);
        Check(launched, "launch owned D4 different-file slot-reuse fixture");
        const bool ready = launched && WaitForSingleObject(ev.ready.get(), 10000) == WAIT_OBJECT_0;
        Check(ready, "owned D4 different-file fixture signals ready");
        D4Selection base{};
        std::wstring image;
        const bool captured = ready && D4CaptureSelection(child, files.data, base, image);
        Check(captured, "capture owned D4 different-file selection");
        if (captured) {
            const auto preflight = RunIsolatedD4Preflight(files.data, base, image, nullptr);
            if (preflight.status == D4ReviewStatus::Eligible) {
                Check(SetEvent(ev.switchEvent.get()) &&
                      WaitForSingleObject(ev.released.get(), 10000) == WAIT_OBJECT_0,
                      "D4 owned child replaces selected file slot with a different owned file");
                const auto replacement = RunIsolatedD4Preflight(files.data, base, image, nullptr);
                Check(replacement.status == D4ReviewStatus::NoHandle,
                      "different-file slot switch is observed before stale confirmation is refused");
                auto selected = base;
                selected.slot = preflight.slot;
                // Pass the original retained object so the backend must detect that
                // the slot now holds a different kernel object/file, rather than
                // refusing trivially for the absence of a reference.
                const auto refused = RunConfirmedD4Close(files.data, selected, image, preflight.retained, true,
                    GetTickCount64(), nullptr);
                Check(refused.status == D4CloseStatus::Refused && refused.sourceCloseCalls == 0 &&
                      WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT,
                      "D4 stale or reused slot for a different file refuses without source-close call");
            } else Check(false, "D4 different-file switch fixture requires eligible handle");
        }
        Check(D4StopChild(child, ev.stop), "D4 reused-slot owned child exits cooperatively");
    }
}
void ServiceWireTests() {
    using namespace lockpeek;
    const std::array<ServiceIdentity, 2> request{{{42, 0x123456789abcdef0ULL}, {43, 7}}};
    const auto encoded = EncodeServiceRequest(request);
    std::vector<ServiceIdentity> decoded;
    Check(DecodeServiceRequest(encoded, decoded) &&
          decoded.size() == request.size() && decoded[0] == request[0] && decoded[1] == request[1],
          "SCM request round trips exact process identities");
    Check(!DecodeServiceRequest(L"", decoded) && decoded.empty(), "reject empty SCM request");
    Check(!DecodeServiceRequest(encoded + L"0", decoded), "reject malformed SCM request length");
    Check(!DecodeServiceRequest(encoded.substr(0, 24) + encoded.substr(0, 24), decoded),
          "reject repeated SCM request PID");
    Check(!DecodeServiceRequest(std::wstring(24, L'0'), decoded), "reject zero SCM identity");
    auto malformed = encoded;
    malformed[0] = L'g';
    Check(!DecodeServiceRequest(malformed, decoded), "reject invalid SCM request hex");
    Check(!DecodeServiceRequest(std::wstring(24 * (kMaxHits + 1), L'1'), decoded),
          "reject oversized SCM request");
    WireServiceResult wire{};
    wire.size = sizeof(wire);
    wire.count = static_cast<uint32_t>(request.size());
    wire.entries[0] = {request[0].pid, kServiceUnavailable, request[0].creation};
    wire.entries[1] = {request[1].pid, 0, request[1].creation};
    Check(ValidServiceWire(wire, request), "accept unavailable and empty optional SCM records");
    const std::wstring names = L"Служба A, Service B";
    wire.entries[0].length = static_cast<uint32_t>(names.size());
    wire.used = wire.entries[0].length;
    std::memcpy(wire.text, names.data(), names.size() * sizeof(wchar_t));
    Check(ValidServiceWire(wire, request), "accept bounded Unicode multiple service names");
    ++wire.entries[0].creation;
    Check(!ValidServiceWire(wire, request), "reject mismatched SCM creation identity");
    --wire.entries[0].creation;
    wire.entries[1].pid = wire.entries[0].pid;
    Check(!ValidServiceWire(wire, request), "reject mismatched SCM PID");
    wire.entries[1].pid = request[1].pid;
    ++wire.used;
    Check(!ValidServiceWire(wire, request), "reject trailing unaccounted SCM text");
    --wire.used;
    wire.text[0] = L'\n';
    Check(!ValidServiceWire(wire, request), "reject SCM report control characters");
    wire.text[0] = static_cast<wchar_t>(0xd800);
    Check(!ValidServiceWire(wire, request), "reject unpaired UTF-16 surrogate");
    wire.text[0] = L'A';
    wire.entries[0].length = kServiceTextCapacity + 1;
    Check(!ValidServiceWire(wire, request), "reject SCM text overflow");
    wire.entries[0].length = kServiceTextCapacity;
    wire.used = kServiceTextCapacity;
    for (auto& c : wire.text) c = L'A';
    Check(ValidServiceWire(wire, request), "accept exactly full bounded SCM text");
    ++wire.count;
    Check(!ValidServiceWire(wire, request), "reject SCM reply count mismatch");
    --wire.count;
    --wire.size;
    Check(!ValidServiceWire(wire, request), "reject SCM reply size mismatch");
}

void FolderWireTests() {
    using namespace lockpeek;
    const std::wstring folder = L"C:\\Data";
    auto validStorage = std::make_unique<WireFolder>();
    auto& valid = *validStorage;
    valid.size = sizeof(valid);
    valid.volume = 1;
    valid.count = 1;
    valid.visited = 3;
    valid.subdirectories = 1;
    valid.skipped = 1;
    valid.entries[0].fileId[0] = 9;
    wcscpy_s(valid.entries[0].name, L"file.txt");
    Check(ValidFolderWire(valid, folder), "folder worker accepts bounded direct child and counts");
    auto badStorage = std::make_unique<WireFolder>(valid);
    auto& bad = *badStorage;
    wcscpy_s(bad.entries[0].name, L"..\\file.txt");
    Check(!ValidFolderWire(bad, folder), "folder worker rejects escaping child path");
    bad = valid;
    bad.entries[0].fileId = {};
    Check(!ValidFolderWire(bad, folder), "folder worker rejects unknown child identity");
    bad = valid;
    bad.count = kFolderMaxFiles + 1;
    Check(!ValidFolderWire(bad, folder), "folder worker rejects excess count");
    bad = valid;
    bad.visited = 2;
    Check(!ValidFolderWire(bad, folder), "folder worker rejects inconsistent enumeration counts");
    bad = valid;
    bad.entries[1] = valid.entries[0];
    ++bad.count; ++bad.visited;
    Check(!ValidFolderWire(bad, folder), "folder worker rejects duplicate child name");
    bad = valid;
    bad.flags = 1;
    Check(!ValidFolderWire(bad, folder), "folder worker rejects invented limit crossing");
    auto observedStorage = std::make_unique<ScanResult>();
    auto& observed = *observedStorage;
    observed.targetIdentityAvailable = true;
    observed.targetVolume = valid.volume;
    observed.targetFileId = valid.entries[0].fileId;
    observed.hits.push_back({42, 1, Match::FileId, {}});
    ReconcileFolderObservation(observed, valid, 0);
    Check(observed.hits.size() == 1 && observed.targetIdentityAvailable && !observed.win32Error,
          "folder identity reconciliation keeps matching evidence");
    observed.targetFileId[0] = 8;
    observed.timeout = true;
    ReconcileFolderObservation(observed, valid, 0);
    Check(observed.hits.empty() && !observed.targetIdentityAvailable && observed.timeout && observed.partial,
          "folder identity reconciliation removes mismatched evidence even on timeout");
    observed.provisional.push_back({42, 1, Match::FileId});
    observed.provisionalIdentity = TargetIdentity{valid.volume, valid.entries[0].fileId};
    ReconcileFolderObservation(observed, valid, 0);
    Check(observed.provisional.size() == 1 && !observed.targetIdentityAvailable &&
          observed.hits.empty() && observed.timeout && observed.partial,
          "folder keeps only historical evidence bound to its enumerated identity");
    observed.provisionalIdentity->fileId[0] = 8;
    ReconcileFolderObservation(observed, valid, 0);
    Check(observed.provisional.empty() && !observed.provisionalIdentity,
          "folder removes historical evidence for a different file identity");
}

void BatchSelectionTests() {
    using namespace lockpeek;
    constexpr wchar_t single[] = L"C:\\Data\\one.txt\0";
    constexpr wchar_t multiple[] = L"C:\\Data\0one.txt\0два файла.txt\0";
    constexpr wchar_t invalid[] = L"C:\\Data\0..\\escape.txt\0two.txt\0";
    constexpr wchar_t noEnd[]{L'C',L':',L'\\',L'a',L'\0'};
    Check(DecodeFileSelection(single) == std::vector<std::wstring>{L"C:\\Data\\one.txt"},
          "batch picker preserves single absolute filename");
    Check(DecodeFileSelection(multiple) == std::vector<std::wstring>{L"C:\\Data\\one.txt",L"C:\\Data\\два файла.txt"},
          "batch picker expands two native leaf names");
    Check(DecodeFileSelection(invalid).empty() && DecodeFileSelection(noEnd).empty(),
          "batch picker rejects escaped or unterminated selections");
}

void DiagnosticGroupWireTests() {
    using namespace lockpeek;
    WireGroup wire{};
    wire.size = sizeof(wire);
    wire.count = 2;
    wire.snapshots = 2;
    wire.eligible = wire.examined = 1;
    wire.rows[0].flags = wire.rows[1].flags = 4;
    wire.rows[0].identity.fileId[0] = 1;
    wire.rows[1].identity.fileId[0] = 2;
    wire.rows[0].count = 1;
    wire.rows[0].hits[0] = {42, static_cast<uint32_t>(Match::FileId), 1};
    Check(ValidGroupWire(wire, 2), "group wire admits bounded verified rows with independent holder evidence");
    Check(!ValidGroupWire(wire, 1) && !ValidGroupWire(wire, 3), "group wire requires exact input count");
    auto bad = wire;
    bad.rows[0].hits[0].match = static_cast<uint32_t>(Match::Path);
    Check(!ValidGroupWire(bad, 2), "group wire rejects heuristic holder attribution");
    bad = wire; bad.snapshots = 1;
    Check(!ValidGroupWire(bad, 2), "group wire rejects holders without fresh confirmation");
    bad = wire; bad.rows[1].identity = {};
    Check(!ValidGroupWire(bad, 2), "group wire rejects missing identity");
    bad = wire; bad.rows[0].count = 2; bad.rows[0].hits[1] = bad.rows[0].hits[0];
    Check(!ValidGroupWire(bad, 2), "group wire rejects duplicate holder evidence");
    bad = wire; bad.rows[2] = wire.rows[1];
    Check(!ValidGroupWire(bad, 2), "group wire rejects unrequested row");
    bad = wire; bad.skippedIds = 1;
    Check(!ValidGroupWire(bad, 2), "group wire refuses inconsistent uncertainty counters");
    bad = wire; bad.rows[1] = {};
    Check(ValidGroupWire(bad, 2), "group wire admits explicit individual fallback without evidence");
    bad = wire; bad.rows[1].identity = bad.rows[0].identity;
    Check(!ValidGroupWire(bad, 2), "group wire rejects contradictory observations of a hard-link identity");
    bad.rows[1] = bad.rows[0];
    Check(ValidGroupWire(bad, 2), "group wire admits identical alias observations");
    bad = wire; bad.eligible = bad.examined = 0;
    Check(!ValidGroupWire(bad, 2), "group wire rejects holders without examined handles");
}

void DiagnosticCliTests() {
    using namespace lockpeek;
    const std::vector<std::wstring> paths{L"C:\\file.txt", L"C:\\два файла.txt"};
    Check(ValidDiagnosticPaths(paths), "diagnostic CLI accepts bounded explicit local path spellings");
    Check(!ValidDiagnosticPaths({}), "diagnostic CLI rejects empty input");
    Check(!ValidDiagnosticPaths(std::vector<std::wstring>(kDiagnosticMaxFiles + 1, paths[0])),
          "diagnostic CLI rejects too many paths");
    for (const auto* invalid : {L"--force", L"relative.txt", L"\\\\server\\share\\a",
                                L"C:\\a:stream", L"C:\\CON.txt", L"C:\\..\\a"}) {
        const std::vector<std::wstring> one{invalid};
        Check(!ValidDiagnosticPaths(one), "diagnostic CLI rejects unsupported or option-like path");
    }
    ScanResult observed{};
    observed.targetIdentityAvailable = true;
    observed.targetVolume = UINT64_MAX;
    observed.targetFileId[0] = 0xab;
    observed.hits.push_back({42, UINT64_MAX, Match::FileId, L"C:\\a\"b.exe"});
    const auto json = DiagnosticJsonLine(1, L"C:\\тест.txt", observed, 0);
    Check(DiagnosticComplete(observed) && json.find("\"schema\":1") != std::string::npos &&
        json.find("\"volume\":\"18446744073709551615\"") != std::string::npos &&
        json.find("\"creation\":\"18446744073709551615\"") != std::string::npos &&
        json.find("\"file_id\":\"ab000000000000000000000000000000\"") != std::string::npos &&
        json.find("\"duplicate_of\":0") != std::string::npos &&
        json.find("\\u0442\\u0435\\u0441\\u0442") != std::string::npos &&
        json.find("a\\\"b.exe") != std::string::npos &&
        json.find("\"holders_omitted_due_to_interruption\":false") != std::string::npos &&
        json.find("\"pid\":42") != std::string::npos &&
        json.find("\"lock_release_guaranteed\":false") != std::string::npos,
        "diagnostic CLI JSON preserves identity precision, escapes text and reports uncertainty");
    ScanResult mappingOnly{};
    mappingOnly.targetIdentityAvailable = true;
    mappingOnly.targetFileId[0] = 1;
    mappingOnly.mappingRequested = true;
    auto& mapped = mappingOnly.mapping;
    mapped.requested = mapped.visited = mapped.inspected = 1;
    mapped.regions = mapped.candidates = mapped.nameQueries = 1;
    mapped.matchedProcesses = mapped.count = 1;
    mapped.hits[0] = {UINT64_MAX, 77, 0, 1};
    mappingOnly.mappingElapsedMs = 321;
    const auto mappedJson = DiagnosticJsonLine(0, paths[0], mappingOnly);
    Check(ValidMappingSweep(mapped) &&
          mappedJson.find("\"mapping_observation\":{") != std::string::npos &&
          mappedJson.find("\"observations\":[{\"pid\":77,\"creation\":\"18446744073709551615\",\"image_regions\":0,\"data_regions\":1,\"process_basename\":null}]") != std::string::npos &&
          mappedJson.find("\"holders\":[]") != std::string::npos &&
          mappedJson.find("\"elapsed_ms\":321") != std::string::npos &&
          MappingReport(mappingOnly, true).find(L"321 ms") != std::wstring::npos &&
          MappingReasons(mappingOnly, true).empty() && VisibleMappingCount(mappingOnly) == 1 &&
          !D3SelectionFor(mappingOnly, 0, 1, 0) &&
          MappingReport(mappingOnly, true).find(L"not action targets") != std::wstring::npos &&
          MappingReport(mappingOnly, false).find(L"эвристика; без действий") != std::wstring::npos,
          "mapping-only evidence remains separate in bilingual report, CLI and action admission");
    mappingOnly.canceled = true;
    Check(VisibleMappingCount(mappingOnly) == 0 &&
          DiagnosticJsonLine(0, paths[0], mappingOnly).find("\"observations\":[]") != std::string::npos &&
          MappingReport(mappingOnly, true).find(L"PID 77") == std::wstring::npos,
          "interrupted extended result suppresses mapped rows");
    ScanResult mappingUnavailable{};
    mappingUnavailable.mappingRequested = true;
    mappingUnavailable.mapping.flags = MappingTimedOut | MappingSnapshotIncomplete;
    mappingUnavailable.mapping.error = ERROR_TIMEOUT;
    Check(MappingReasons(mappingUnavailable, true).find(L"time limit reached") != std::wstring::npos &&
          MappingReasons(mappingUnavailable, true).find(L"process list incomplete") != std::wstring::npos &&
          MappingReport(mappingUnavailable, false).find(L"не запускалась") != std::wstring::npos &&
          DiagnosticJsonLine(0, paths[0], mappingUnavailable).find("\"elapsed_ms\":null") != std::string::npos,
          "mapping phase reports explicit incomplete reasons and absent timing");
    observed.inaccessible = 1;
    Check(!DiagnosticComplete(observed) && DiagnosticJsonLine(0, paths[0], observed).find(
        "\"status\":\"incomplete\"") != std::string::npos, "diagnostic CLI reports incomplete evidence");
    observed.canceled = true;
    const auto canceledJson = DiagnosticJsonLine(0, paths[0], observed);
    Check(canceledJson.find("\"status\":\"canceled\"") != std::string::npos &&
          canceledJson.find("\"holders_omitted_due_to_interruption\":true") != std::string::npos &&
          canceledJson.find("\"holders\":[]") != std::string::npos &&
          canceledJson.find("\"pid\":") == std::string::npos,
          "diagnostic CLI reports cancellation without publishing interrupted holders");
    observed.timeout = true;
    const auto bothJson = DiagnosticJsonLine(0, paths[0], observed);
    Check(bothJson.find("\"status\":\"timeout\"") != std::string::npos &&
          bothJson.find("\"canceled\":true") != std::string::npos &&
          bothJson.find("\"holders_omitted_due_to_interruption\":true") != std::string::npos &&
          bothJson.find("\"holders\":[]") != std::string::npos,
          "diagnostic CLI retains both interruption flags without publishing holders");
    observed.canceled = false;
    const auto timeoutJson = DiagnosticJsonLine(0, paths[0], observed);
    Check(timeoutJson.find("\"status\":\"timeout\"") != std::string::npos &&
          timeoutJson.find("\"holders_omitted_due_to_interruption\":true") != std::string::npos &&
          timeoutJson.find("\"holders\":[]") != std::string::npos,
          "diagnostic CLI reports standalone timeout without publishing interrupted holders");
    observed.hits.clear();
    observed.provisional.push_back({99, UINT64_MAX, Match::FileId});
    const auto retainedJson = DiagnosticJsonLine(0, paths[0], observed);
    Check(retainedJson.find("\"provisional_observations\":[{\"pid\":99,\"creation\":\"18446744073709551615\",\"initial_match\":\"file_id\",\"confirmed\":false}]") != std::string::npos &&
          retainedJson.find("\"holders\":[]") != std::string::npos &&
          ProvisionalReport(observed, true).find(L"historical; not action targets") != std::wstring::npos &&
          ProvisionalReport(observed, false).find(L"исторические; без действий") != std::wstring::npos,
          "interrupted CLI and bilingual report separate historical initial observations");
    Check(!NoMatchingHandlesObserved(observed) && !DiagnosticComplete(observed),
          "historical observations cannot establish complete absence");
    Check(retainedJson.find("\"provisional_target_identity\":null") != std::string::npos,
          "single-file history does not invent a pinned group identity");
    observed.targetIdentityAvailable = false;
    observed.provisionalIdentity = TargetIdentity{42, {1}};
    const auto groupHistoryJson = DiagnosticJsonLine(0, paths[0], observed);
    Check(groupHistoryJson.find("\"target_identity_known\":false") != std::string::npos &&
          groupHistoryJson.find("\"provisional_target_identity\":{\"volume\":\"42\",\"file_id\":\"01000000000000000000000000000000\"}") != std::string::npos &&
          groupHistoryJson.find("\"holders\":[]") != std::string::npos &&
          ProvisionalReport(observed, true).find(L"initial file identity, not the current path") != std::wstring::npos &&
          ProvisionalReport(observed, false).find(L"а не с текущим путём") != std::wstring::npos,
          "group historical identity remains separate from current identity and holders");
    Check(ProvisionalReport(observed, true).find(L"Initial volume: 42 | File ID: 01000000000000000000000000000000") != std::wstring::npos,
          "copied historical report includes exact pinned group file identity");
    observed.provisional.clear();
    observed.provisionalIdentity.reset();
    observed = {};
    observed.win32Error = ERROR_GEN_FAILURE;
    observed.hits.push_back({42, 1, Match::FileId});
    const auto failedJson = DiagnosticJsonLine(0, paths[0], observed);
    Check(DiagnosticHoldersOmitted(observed) &&
          failedJson.find("\"holders_omitted_due_to_scan_error\":true") != std::string::npos &&
          failedJson.find("\"holders_omitted_due_to_interruption\":false") != std::string::npos &&
          failedJson.find("\"holders\":[]") != std::string::npos &&
          failedJson.find("\"pid\":42") == std::string::npos &&
          BatchHolderSummary(observed, false, true).find(L"unavailable after scan error") != std::wstring::npos &&
          BatchHolderSummary(observed, false, false).find(L"из-за ошибки проверки") != std::wstring::npos,
          "failed scan does not publish holder counts or stale rows");
    observed.win32Error = ERROR_SUCCESS;
    observed.ntstatus = 0xc0000001u;
    Check(DiagnosticHoldersOmitted(observed) &&
          DiagnosticJsonLine(0, paths[0], observed).find("\"holders\":[]") != std::string::npos,
          "NTSTATUS-only failure suppresses holders");
    observed = {};
    observed.partial = true;
    Check(!DiagnosticHoldersOmitted(observed) &&
          BatchHolderSummary(observed, false, true).find(L"No confirmed matching handles") != std::wstring::npos &&
          BatchHolderSummary(observed, false, false).find(L"не подтверждены") != std::wstring::npos,
          "incomplete empty observation is not reported as zero holders");
    observed.hits.push_back({42, 1, Match::FileId});
    Check(BatchHolderSummary(observed, false, true).find(L"Observed holders: 1") != std::wstring::npos &&
          DiagnosticJsonLine(0, paths[0], observed).find("\"pid\":42") != std::string::npos,
          "nonfatal partial scan retains positive holder evidence");
    Check(!DiagnosticComplete(ScanResult{}), "diagnostic CLI requires verified identity");
    Check(ParseDiagnosticWaitMs(L"1") == 1000 && ParseDiagnosticWaitMs(L"120") == 120000,
          "bounded wait accepts explicit finite duration");
    for (const auto* invalid : {L"", L"0", L"121", L"1000", L"-1", L"+1", L"1.0", L"1s", L" 1"})
        Check(!ParseDiagnosticWaitMs(invalid), "bounded wait rejects invalid duration");
    observed = {};
    observed.targetIdentityAvailable = true;
    observed.targetVolume = 42;
    observed.targetFileId[0] = 1;
    const TargetIdentity pinned{42, observed.targetFileId};
    Check(EvaluateDiagnosticWait(nullptr, observed) == DiagnosticWaitObservation::NoMatches,
          "bounded wait initial absence is an observation");
    observed.hits.push_back({42, 1, Match::FileId});
    Check(EvaluateDiagnosticWait(&pinned, observed) == DiagnosticWaitObservation::Continue,
          "bounded wait continues while matching holders observed");
    observed.hits.clear();
    observed.inaccessible = 1;
    Check(EvaluateDiagnosticWait(&pinned, observed) == DiagnosticWaitObservation::NoMatches &&
          !DiagnosticComplete(observed), "bounded wait preserves incomplete absence");
    observed.targetFileId[0] = 2;
    Check(EvaluateDiagnosticWait(&pinned, observed) == DiagnosticWaitObservation::Changed,
          "bounded wait refuses replacement identity");
    observed.targetFileId[0] = 1;
    observed.targetIdentityAvailable = false;
    Check(EvaluateDiagnosticWait(&pinned, observed) == DiagnosticWaitObservation::Unavailable,
          "bounded wait refuses unverified identity");
    observed.targetIdentityAvailable = true;
    observed.truncated = true;
    Check(EvaluateDiagnosticWait(&pinned, observed) == DiagnosticWaitObservation::Unavailable,
          "bounded wait refuses truncated absence");
    observed.truncated = false;
    observed.canceled = true;
    Check(EvaluateDiagnosticWait(&pinned, observed) == DiagnosticWaitObservation::Unavailable,
          "bounded wait refuses canceled observation");
}

void UnitTests() {
    FixtureRestorationTests();
    DiagnosticCliTests();
    DiagnosticGroupWireTests();
    BatchSelectionTests();
    FolderWireTests();
    ServiceWireTests();
    {
        const lockpeek::IntegrationLock owner;
        Check(owner.error() == ERROR_SUCCESS, "acquire current-user integration mutex");
        DWORD competing = ERROR_GEN_FAILURE;
        std::thread contender([&] {
            const lockpeek::IntegrationLock lock;
            competing = lock.error();
        });
        contender.join();
        Check(competing == ERROR_BUSY, "concurrent integration writer fails without waiting");
    }
    {
        const lockpeek::IntegrationLock next;
        Check(next.error() == ERROR_SUCCESS, "integration mutex released for next writer");
    }
    {
        using namespace lockpeek;
        Check(ClassifyTokenElevation(true, sizeof(TOKEN_ELEVATION), 0) == TokenMode::Ordinary,
              "verified ordinary token");
        Check(ClassifyTokenElevation(true, sizeof(TOKEN_ELEVATION), 1) == TokenMode::Elevated,
              "verified elevated token");
        Check(ClassifyTokenElevation(false, sizeof(TOKEN_ELEVATION), 0) == TokenMode::Unknown,
              "failed query is not ordinary");
        Check(ClassifyTokenElevation(true, sizeof(TOKEN_ELEVATION) - 1, 0) == TokenMode::Unknown,
              "truncated token reply is not ordinary");
        Check(ClassifyTokenElevation(true, sizeof(TOKEN_ELEVATION) + 1, 0) == TokenMode::Unknown,
              "oversized token reply is not ordinary");
    }
    {
        using namespace lockpeek;
        CompletionSlot<ScanResult> slot;
        auto selectedStorage = std::make_unique<ScanResult>();
        auto& selected = *selectedStorage;
        selected.targetVolume = 42;
        uint32_t error = 0;
        Check(!slot.Take(1, false, selected, error), "no completion before publication");
        auto previousStorage = std::make_unique<ScanResult>();
        auto& previous = *previousStorage;
        previous.targetVolume = 17;
        slot.Publish(1, std::move(previous));
        Check(!slot.Take(2, false, selected, error) && selected.targetVolume == 42,
              "wrong generation cannot consume scan");
        Check(slot.Take(1, true, selected, error) && selected.targetVolume == 42 && !error,
              "superseded scan does not change current selection");
        Check(!slot.Take(1, false, selected, error), "duplicate wakeup cannot consume twice");
        slot.PublishFailure(2, ERROR_NOT_ENOUGH_MEMORY);
        Check(slot.Take(2, false, selected, error) && error == ERROR_NOT_ENOUGH_MEMORY,
              "scalar error completion needs no result allocation");
        Check(!slot.Take(2, false, selected, error), "error completion is one shot");
        auto nextStorage = std::make_unique<ScanResult>();
        auto& next = *nextStorage;
        next.targetVolume = 33;
        slot.Publish(3, std::move(next));
        Check(slot.Take(3, false, selected, error) && !error && selected.targetVolume == 33,
              "next generation completes after failure");
    }
    {
        using namespace lockpeek;
        auto diagnosticStorage = std::make_unique<ScanResult>();
        auto& diagnostic = *diagnosticStorage;
        Check(!DiagnosticIncomplete(diagnostic) && DiagnosticReasons(diagnostic, true).empty(),
            "empty diagnostic has no recorded incompleteness indicators");
        for (int reason = 0; reason < 9; ++reason) {
            diagnostic = {};
            switch (reason) {
            case 0: diagnostic.partial = true; break;
            case 1: diagnostic.truncated = true; break;
            case 2: diagnostic.timeout = true; break;
            case 3: diagnostic.canceled = true; break;
            case 4: diagnostic.win32Error = ERROR_ACCESS_DENIED; break;
            case 5: diagnostic.ntstatus = 0xC0000001u; break;
            case 6: diagnostic.inaccessible = 1; break;
            case 7: diagnostic.uninspectable = 1; break;
            case 8: diagnostic.skippedPathQueries = 1; break;
            }
            Check(DiagnosticIncomplete(diagnostic) && !DiagnosticReasons(diagnostic, true).empty() &&
                !DiagnosticReasons(diagnostic, false).empty(), "every diagnostic uncertainty indicator is reported");
        }
        auto d3Storage = std::make_unique<ScanResult>();
        auto& d3 = *d3Storage;
        d3.targetIdentityAvailable = true;
        d3.targetVolume = 1;
        d3.targetFileId[0] = 2;
        d3.partial = true;
        d3.hits.push_back({42, 123, Match::FileId, L"C:\\test\\application.exe", {}});
        Check(ValidScopedHolderObservation({3, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              ValidScopedHolderObservation({0, 0, 0, 1}, false) &&
              ValidScopedHolderObservation({kScopedReviewCandidateLimit, 1, 1, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, true) &&
              ValidScopedHolderObservation({8, 1, 6, 1, 1, 1, 1, 1, 1, 1, ERROR_ACCESS_DENIED, 0, 1, 0, 1, 0, 0, 0, ERROR_INVALID_DATA}, true) &&
              !ValidScopedHolderObservation({8, 1, 6, 1, 1, 1, 1, 1, 1, 1, ERROR_ACCESS_DENIED, 0, 1, 0, 1, 0}, true) &&
              ValidScopedHolderObservation({3, 1, 2, 1, 0, 0, 0, 2, 0, 0, ERROR_ACCESS_DENIED, 1, 1, 0, 0, 1}, true) &&
              !ValidScopedHolderObservation({3, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 0, 1, 0, 0, 0, 0, 0, 0, ERROR_ACCESS_DENIED, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 1, 1, 0, 0, 0, 1, 0, 0, ERROR_ACCESS_DENIED, 1, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 1, 1, 0xffffffffu, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, true) &&
              !ValidScopedHolderObservation({3, 0, 0, 1}, true) &&
              !ValidScopedHolderObservation({3, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}, false),
              "scoped observation validates counts, matching status, flags and bounds");
        const D3ReviewResult sampled{D3ReviewStatus::HolderObserved, ERROR_SUCCESS, 1, {3, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0}};
        Check(D3ReviewDescription(sampled, true).find(L"matching File ID: 1; uncertain: 1") != std::wstring::npos &&
              D3ReviewDescription(sampled, false).find(L"совпадения File ID: 1; непроверенные: 1") != std::wstring::npos &&
              D3ReviewDescription(sampled, true).find(L"duplication failures 1") != std::wstring::npos &&
              D3ReviewDescription(sampled, false).find(L"ошибки дублирования 1") != std::wstring::npos &&
              D3ReviewDescription(sampled, true).find(L"not proof of complete coverage or safe handle closure") != std::wstring::npos,
              "localized read-only details preserve scoped uncertainty and disclaim action authority");
        ScopedHolderObservation accessSample{};
        accessSample.flags = 1;
        accessSample.candidates = 4;
        accessSample.matches = 1;
        accessSample.sameObjectMatches = 1;
        RecordScopedAttributeFailure(accessSample, ERROR_ACCESS_DENIED, FILE_WRITE_DATA);
        RecordScopedAttributeFailure(accessSample, ERROR_ACCESS_DENIED, FILE_READ_ATTRIBUTES);
        RecordScopedAttributeFailure(accessSample, ERROR_INVALID_HANDLE, 0);
        Check(ValidScopedHolderObservation(accessSample, true) &&
              accessSample.uncertain == 3 && accessSample.attributeFailures == 3 &&
              accessSample.attributeDeniedSnapshotNoRead == 1 &&
              accessSample.attributeDeniedSnapshotRead == 1,
              "attribute denial distinguishes snapshot access without removing uncertainty");
        auto invalidObject = accessSample;
        invalidObject.sameObjectMatches = 0;
        Check(!ValidScopedHolderObservation(invalidObject, true), "object recheck counts must cover every match");
        invalidObject.sameObjectMatches = 0xffffffffu;
        invalidObject.objectRecheckFailed = 2;
        Check(!ValidScopedHolderObservation(invalidObject, true), "object recheck count overflow refuses");
        auto invalidAccess = accessSample;
        invalidAccess.attributeDeniedSnapshotNoRead = 0xffffffffu;
        Check(!ValidScopedHolderObservation(invalidAccess, true),
              "attribute denial refuses overflowing subset");
        invalidAccess = accessSample;
        ++invalidAccess.attributeDeniedSnapshotRead;
        Check(!ValidScopedHolderObservation(invalidAccess, true),
              "mixed errors cannot all be access denials");
        const D3ReviewResult attributeSample{D3ReviewStatus::HolderObserved, ERROR_SUCCESS, 1,
            {8, 1, 2, 1, 0, 0, 0, 2, 0, 0, ERROR_ACCESS_DENIED, 1, 1, 0, 1, 0}};
        const auto attributeEnglish = D3ReviewDescription(attributeSample, true);
        const auto attributeRussian = D3ReviewDescription(attributeSample, false);
        Check(attributeEnglish.find(L"attribute failures 2 (first Win32 error: 5; multiple error codes)") != std::wstring::npos &&
              attributeRussian.find(L"ошибки атрибутов 2 (первая ошибка Win32: 5; разные коды ошибок)") != std::wstring::npos &&
              attributeEnglish.find(L"without/with read-attributes right in snapshot 1/0 (snapshot only)") != std::wstring::npos &&
              attributeRussian.find(L"в снимке 1/0 (только снимок)") != std::wstring::npos &&
              attributeEnglish.find(L"invalid records") == std::wstring::npos &&
              attributeEnglish.find(L"duplication failures") == std::wstring::npos &&
              attributeEnglish.find(L"identity failures") == std::wstring::npos &&
              attributeEnglish.find(L"not proof of complete coverage or safe handle closure") != std::wstring::npos,
              "localized attribute error details show actual nonzero categories and mixed-error warning");
        const auto handleEnglish = D3ReviewDescription(attributeSample, true, true);
        const auto handleRussian = D3ReviewDescription(attributeSample, false, true);
        Check(handleEnglish.find(L"Closing a foreign handle is a separate expert action with slot-reuse risk and is never performed by this review.") != std::wstring::npos &&
              handleEnglish.find(L"No handle or process was closed") != std::wstring::npos &&
              handleRussian.find(L"Закрытие чужого дескриптора — отдельное экспертное действие с риском повторного использования слота; эта проверка его не выполняет") != std::wstring::npos &&
              handleEnglish.find(L"Same kernel object on repeat slot observation: 1; not confirmed on repeat: 0") != std::wstring::npos &&
              handleRussian.find(L"Тот же объект ядра при повторной проверке дескриптора: 1; повторно не подтверждено: 0") != std::wstring::npos &&
              handleEnglish.find(L"Forced termination can lose data") == std::wstring::npos &&
              handleEnglish.find(L"Elevation does not itself change the access granted to an existing handle.") != std::wstring::npos &&
              handleRussian.find(L"Повышение полномочий само по себе не изменяет права уже открытого дескриптора.") != std::wstring::npos,
              "D4 read-only description distinguishes handle observation, existing access and D3 action");
        for (const auto status : {D3ReviewStatus::Excluded, D3ReviewStatus::ContextUnsupported,
                                 D3ReviewStatus::RoleUnavailable, D3ReviewStatus::ActionDenied}) {
            const D3ReviewResult refused{status, ERROR_ACCESS_DENIED};
            const auto refusedEn = D3ReviewDescription(refused, true, true);
            const auto refusedRu = D3ReviewDescription(refused, false, true);
            Check(refusedEn.find(L"Leave this process running.") != std::wstring::npos &&
                  refusedRu.find(L"Оставьте этот процесс запущенным.") != std::wstring::npos &&
                  refusedEn.find(L"close it normally") == std::wstring::npos &&
                  refusedRu.find(L"штатно закройте") == std::wstring::npos,
                  "D4 excluded or unsupported process review never suggests closure");
        }
        Check(D3ReviewDescription({D3ReviewStatus::Unavailable, ERROR_ACCESS_DENIED}, true, true)
                  .find(L"Scan the file again before considering any action.") != std::wstring::npos &&
              handleEnglish.find(L"If you recognize an ordinary application") != std::wstring::npos,
              "D4 normal closure advice requires a positive observation and recognized ordinary application");
        Check(D4DiagnosticElevationOffer({D3ReviewStatus::Unavailable, ERROR_ACCESS_DENIED}) &&
              !D4DiagnosticElevationOffer({D3ReviewStatus::Excluded, ERROR_ACCESS_DENIED}) &&
              !D4DiagnosticElevationOffer({D3ReviewStatus::ContextUnsupported, ERROR_ACCESS_DENIED}) &&
              !D4DiagnosticElevationOffer({D3ReviewStatus::FileChanged, ERROR_ACCESS_DENIED}) &&
              !D4DiagnosticElevationOffer({D3ReviewStatus::Unavailable, ERROR_GEN_FAILURE}) &&
              !D4DiagnosticElevationOffer(attributeSample),
              "D4 elevation offer only for explicit read-only access denial, not exclusions or scope gaps");
        auto singleError = attributeSample;
        singleError.scope.mixedAttributeErrors = 0;
        singleError.scope.attributeDeniedSnapshotRead = 1;
        Check(D3ReviewDescription(singleError, true).find(L"multiple error codes") == std::wstring::npos,
              "single recorded attribute error code does not imply mixed errors");
        const auto selection = D3SelectionFor(d3, 0, 7, 99);
        Check(selection && selection->process.pid == 42 && selection->generation == 7,
              "D3 partial report permits read-only review of one selected File ID hit, not action");
        Check(!D3SelectionFor(d3, 0, 7, 42) && !D3SelectionFor(d3, 1, 7, 99),
              "D3 refuses self and invalid selection");
        Check(D3SelectionFor(d3, 0, 8, 99) != selection, "D3 selection is generation bound");
        const auto partialReview = D4ReviewSelectionFor(d3, 0, 7, 99, true);
        Check(partialReview && selection && partialReview->process == selection->process &&
              partialReview->file == selection->file && partialReview->generation == selection->generation &&
              DiagnosticIncomplete(d3),
              "D4 partial global report admits verified read-only input without clearing uncertainty");
        auto d4Storage = std::make_unique<ScanResult>(d3);
        auto& d4 = *d4Storage;
        d4.partial = false;
        const auto d4Review = D4ReviewSelectionFor(d4, 0, 7, 99, true);
        Check(d4Review && selection && d4Review->process == selection->process &&
              d4Review->file == selection->file && d4Review->generation == 7,
              "D4 complete ordinary selection supplies read-only review input only");
        const auto d4Action = D4ActionSelectionFor(d4, 0, 7, 99, true, true);
        Check(d4Action && d4Review && d4Action->process == d4Review->process &&
              d4Action->file == d4Review->file && d4Action->generation == d4Review->generation &&
              !d4Action->slot &&
              !D4ActionSelectionFor(d4, 0, 7, 99, true, false) &&
              !D4ActionSelectionFor(d4, 0, 7, 99, false, true),
              "D4 action needs a separate ordinary session opt-in and starts without a slot");
        Check(!ValidateD4ElevationOrigin({}) && !ValidateD4ElevationOrigin(L"invalid") &&
              !ValidateD4ElevationOrigin(D4ElevationOrigin()),
              "D4 elevation origin rejects missing, malformed and self process identities");
        {
            auto elevatedStorage = std::make_unique<ScanResult>(d4);
            auto& elevated = *elevatedStorage;
            elevated.debugPrivilegeStatus = DebugPrivilegeStatus::DisabledForAction;
            Check(D4ActionSelectionFor(elevated, 0, 7, 99, true, true, true) &&
                  !D4ActionSelectionFor(elevated, 0, 7, 99, true, true) &&
                  !D4ActionSelectionFor(elevated, 0, 7, 99, false, true, true) &&
                  !D4ActionSelectionFor(elevated, 0, 7, 99, true, false, true) &&
                  !D4ActionSelectionFor(d4, 0, 7, 99, true, true, true),
                  "D4 elevated selection requires separately verified context, opt-in and non-debug scan provenance");
            elevated.debugPrivilegeStatus = DebugPrivilegeStatus::Enabled;
            Check(!D4ActionSelectionFor(elevated, 0, 7, 99, true, true, true),
                  "D4 rejects elevated debug scan evidence");
            elevated.debugPrivilegeStatus = DebugPrivilegeStatus::DisabledForAction;
            elevated.debugPrivilegeError = ERROR_ACCESS_DENIED;
            Check(!D4ActionSelectionFor(elevated, 0, 7, 99, true, true, true),
                  "D4 rejects unverified disabled privilege evidence");
        }
        {
            auto incompleteStorage = std::make_unique<ScanResult>(d4);
            auto& incomplete = *incompleteStorage;
            incomplete.partial = true;
            incomplete.inaccessible = 1;
            const auto selectedOnly = D4ActionSelectionFor(incomplete, 0, 7, 99, true, true);
            Check(DiagnosticIncomplete(incomplete) && selectedOnly && !selectedOnly->slot,
                  "D4 preserves global partial state while requiring fresh selected-process preflight");
        }
        for (const auto flag : {&ScanResult::truncated, &ScanResult::timeout, &ScanResult::canceled}) {
            auto refusedStorage = std::make_unique<ScanResult>(d4);
            auto& refused = *refusedStorage;
            refused.*flag = true;
            Check(!D4ActionSelectionFor(refused, 0, 7, 99, true, true),
                  "D4 action refuses truncated, timed-out or canceled source selection");
        }
        {
            auto provisionalStorage = std::make_unique<ScanResult>(d4);
            auto& provisional = *provisionalStorage;
            provisional.provisional.push_back({42, 123, Match::FileId});
            Check(!D4ActionSelectionFor(provisional, 0, 7, 99, true, true),
                  "D4 action refuses provisional-only evidence");
        }
        if (d4Action) {
            auto observed = *d4Action;
            observed.slot = 0x1234;
            const std::optional<D4Selection> current = *d4Action;
            auto wrong = *d4Action;
            ++wrong.process.creation;
            Check(D4ConfirmationCurrent(observed, current, 100, 30100, true) &&
                  !D4ConfirmationCurrent(observed, std::optional<D4Selection>{wrong}, 100, 101, true) &&
                  !D4ConfirmationCurrent(observed, current, 100, 30101, true) &&
                  !D4ConfirmationCurrent(observed, current, 100, 99, true) &&
                  !D4ConfirmationCurrent(observed, current, 100, 101, false),
                  "D4 confirmation binds the observed slot, current selection, expiry and session opt-in");
        }
        {
            D4ReviewResult refusal{D4ReviewStatus::Uncertain, ERROR_INVALID_DATA};
            refusal.stage = D4ReviewStage::InitialReview;
            auto& sample = refusal.scope;
            sample.flags = 1;
            sample.candidates = 59;
            sample.matches = sample.sameObjectMatches = 1;
            sample.unknownTypes = 7;
            sample.identityFailures = 2;
            sample.firstTypeError = ERROR_SUCCESS;
            sample.firstIdentityError = ERROR_INVALID_PARAMETER;
            sample.attributeDevice = 7;
            sample.identityDevice = 7;
            sample.uncertain = 9;
            RecordScopedAttributeFailure(sample, ERROR_ACCESS_DENIED, 0);
            sample.sameObjectMatches = 0;
            sample.objectRecheckFailed = 1;
            const auto ru = D4ReviewDescription(refusal, false);
            const auto en = D4ReviewDescription(refusal, true);
            Check(ValidScopedHolderObservation(sample, true) && !D4ActionElevationOffer(refusal) &&
                  ru.find(L"D4.1") != std::wstring::npos && en.find(L"D4.1") != std::wstring::npos &&
                  ru.find(L"непроверенные: 10") != std::wstring::npos &&
                  ru.find(L"ошибки атрибутов 1") != std::wstring::npos &&
                  en.find(L"unknown types 7") != std::wstring::npos &&
                  en.find(L"GetFileType Win32: 0") != std::wstring::npos &&
                  ru.find(L"первая ошибка File ID: 87") != std::wstring::npos &&
                  ru.find(L"0/7/7") != std::wstring::npos &&
                  en.find(L"identity failures 2") != std::wstring::npos,
                  "D4 refusal explains scoped uncertainty without offering action or elevation");
            auto eligible = refusal;
            eligible.status = D4ReviewStatus::Eligible;
            eligible.error = ERROR_SUCCESS;
            eligible.slot = 0x1234;
            eligible.scope.sameObjectMatches = 1;
            eligible.scope.objectRecheckFailed = 0;
            Check(D4ScopedSelectionReady(eligible.scope) &&
                  D4ReviewDescription(eligible, false).find(L"неопределённых других кандидатов: 10") != std::wstring::npos &&
                  D4ReviewDescription(eligible, true).find(L"uncertain other candidates: 10") != std::wstring::npos &&
                  !D4ScopedSelectionReady(refusal.scope),
                  "D4 admits verified single slot with reported other uncertainty, not selected-object uncertainty");
        }
        Check(D4ActionElevationOffer({D4ReviewStatus::ActionAccessDenied, ERROR_ACCESS_DENIED}) &&
              !D4ActionElevationOffer({D4ReviewStatus::AccessDenied, ERROR_ACCESS_DENIED}) &&
              !D4ActionElevationOffer({D4ReviewStatus::Excluded, ERROR_ACCESS_DENIED}) &&
              !D4ActionElevationOffer({D4ReviewStatus::ActionAccessDenied, ERROR_GEN_FAILURE}) &&
              !D4ActionElevationOffer({D4ReviewStatus::ActionAccessDenied, ERROR_ACCESS_DENIED,
                  GetTickCount64(), 7, {1, 1, 0, 1}}),
              "D4 offers fresh diagnostic UAC only for an unambiguous access-denied preflight");
        auto wrongProcess = d4Review, wrongFile = d4Review;
        if (wrongProcess) ++wrongProcess->process.creation;
        if (wrongFile) ++wrongFile->file.volume;
        Check(selection && D4DiagnosticElevationCurrent(*selection, d4Review) &&
              !D4DiagnosticElevationCurrent(*selection, wrongProcess) &&
              !D4DiagnosticElevationCurrent(*selection, wrongFile) &&
              !D4DiagnosticElevationCurrent(*selection, D4ReviewSelectionFor(d4, 0, 8, 99, true)) &&
              !D4DiagnosticElevationCurrent(*selection, D4ReviewSelectionFor(d4, 0, 7, 99, false)) &&
              !D4DiagnosticElevationCurrent(*selection, std::nullopt),
              "D4 diagnostic elevation requires the same current eligible selection");
        Check(!D4ReviewSelectionFor(d4, 0, 7, 99, false) &&
              !D4ReviewSelectionFor(d4, 0, 7, 42, true) &&
              !D4ReviewSelectionFor(d4, 1, 7, 99, true) &&
              !D4ReviewSelectionFor(d4, 0, 0, 99, true) &&
              D4ReviewSelectionFor(d4, 0, 8, 99, true) != d4Review,
              "D4 rejects unsupported context, own process, invalid row and missing generation");
        for (const auto counter : {&ScanResult::inaccessible, &ScanResult::uninspectable,
                                   &ScanResult::skippedPathQueries}) {
            auto incompleteStorage = std::make_unique<ScanResult>(d4);
            auto& incomplete = *incompleteStorage;
            incomplete.*counter = 1;
            Check(DiagnosticIncomplete(incomplete) &&
                  D4ReviewSelectionFor(incomplete, 0, 7, 99, true) == d4Review,
                  "D4 global counter-only uncertainty does not deny exact read-only selection");
        }
        for (const auto counter : {&ScanResult::ntstatus, &ScanResult::debugPrivilegeError}) {
            auto failedStorage = std::make_unique<ScanResult>(d4);
            auto& failed = *failedStorage;
            failed.*counter = 1;
            Check(!D4ReviewSelectionFor(failed, 0, 7, 99, true),
                  "D4 refuses scan or debug-context error");
        }
        auto failedD4Storage = std::make_unique<ScanResult>(d4);
        auto& failedD4 = *failedD4Storage;
        failedD4.win32Error = ERROR_ACCESS_DENIED;
        Check(!D4ReviewSelectionFor(failedD4, 0, 7, 99, true), "D4 rejects scan error");
        for (const auto flag : {&ScanResult::truncated, &ScanResult::timeout,
                                &ScanResult::canceled}) {
            auto incompleteStorage = std::make_unique<ScanResult>(d4);
            auto& incomplete = *incompleteStorage;
            incomplete.*flag = true;
            Check(!D4ReviewSelectionFor(incomplete, 0, 7, 99, true),
                  "D4 truncated or interrupted status refuses review selection");
        }
        for (const auto status : {DebugPrivilegeStatus::Enabled, DebugPrivilegeStatus::NotAssigned,
                                  DebugPrivilegeStatus::Failed, static_cast<DebugPrivilegeStatus>(255)}) {
            auto nonordinaryStorage = std::make_unique<ScanResult>(d4);
            auto& nonordinary = *nonordinaryStorage;
            nonordinary.debugPrivilegeStatus = status;
            Check(!D4ReviewSelectionFor(nonordinary, 0, 7, 99, true),
                  "D4 rejects nonordinary or unknown recorded debug context");
        }
        {
            auto historicalStorage = std::make_unique<ScanResult>(d4);
            auto& historical = *historicalStorage;
            historical.provisional.push_back({42, 123, Match::FileId});
            Check(!D4ReviewSelectionFor(historical, 0, 7, 99, true),
                  "D4 refuses historical observations even with a positive row");
            historical.provisional.clear();
            historical.targetIdentityAvailable = false;
            Check(!D4ReviewSelectionFor(historical, 0, 7, 99, true),
                  "D4 refuses missing target identity");
        }
        d4.hits[0].match = Match::Path;
        Check(!D4ReviewSelectionFor(d4, 0, 7, 99, true), "D4 refuses heuristic match");
        d4.hits[0].match = Match::FileId;
        d4.hits[0].service = L"service";
        Check(!D4ReviewSelectionFor(d4, 0, 7, 99, true), "D4 refuses known service");
        d4.hits[0].service.clear();
        d4.hits.push_back(d4.hits.front());
        Check(!D4ReviewSelectionFor(d4, 0, 7, 99, true), "D4 refuses ambiguous selected PID");
        if (selection) {
            auto different = *selection;
            ++different.process.creation;
            Check(D3ConfirmationCurrent(*selection, *selection, 100, 30100, true) &&
                  !D3ConfirmationCurrent(*selection, different, 100, 101, true) &&
                  !D3ConfirmationCurrent(*selection, *selection, 100, 30101, true) &&
                  !D3ConfirmationCurrent(*selection, *selection, 100, 99, true) &&
                  !D3ConfirmationCurrent(*selection, *selection, 100, 101, false),
                  "D3 confirmation binds exact selection, expiry and current opt-in");
        }
        d3.hits.push_back(d3.hits.front());
        Check(!D3SelectionFor(d3, 0, 7, 99), "D3 refuses ambiguous duplicate PID");
        d3.hits.pop_back();
        d3.hits[0].service = L"service";
        Check(!D3SelectionFor(d3, 0, 7, 99), "D3 refuses reported service");
        d3.hits[0].service.clear();
        d3.hits[0].match = Match::Path;
        Check(!D3SelectionFor(d3, 0, 7, 99), "D3 refuses path-only match");
        d3.hits[0].match = Match::FileId;
        d3.canceled = true;
        Check(!D3SelectionFor(d3, 0, 7, 99), "D3 refuses canceled report");
        Check(D3ReviewDescription({D3ReviewStatus::HolderObserved, ERROR_SUCCESS}, true).find(
                  L"This observation is not permission to terminate a process") != std::wstring::npos,
              "D3 identity observation does not present action permission");
        Hit hit{42, 0, Match::Path, L"C:\\test\\program.exe", L"Test service"};
        Check(!RecordedImageAvailable(hit) &&
            ProcessDetails(hit, true).find(hit.image) == std::wstring::npos &&
            ProcessDetails(hit, false).find(hit.service) == std::wstring::npos,
            "unverified process identity does not expose attributed path or service");
        hit.creation = 123;
        const auto detail = ProcessDetails(hit, true);
        Check(RecordedImageAvailable(hit) && detail.find(hit.image) != std::wstring::npos &&
            detail.find(L"heuristic") != std::wstring::npos && detail.find(L"not a live process query") != std::wstring::npos,
            "process details preserve snapshot provenance and heuristic match");
        hit.match = Match::FileId;
        Check(ProcessDetails(hit, true).find(L"File ID") != std::wstring::npos &&
            ProcessDetails(hit, false).find(L"не доказывает") != std::wstring::npos,
            "file ID details preserve deletion-lock warning");
        for (const bool english : {false, true}) {
            const auto serviceDetail = ProcessDetails(hit, english);
            const auto closeAdvice = english ? L"save your work" : L"сохраните данные";
            const auto stopWarning = english ? L"Do not stop services" : L"Не останавливайте службы";
            const auto uncertainWarning = english ? L"Missing service information" : L"Отсутствие сведений о службах";
            const auto rescanAdvice = english ? L"Scan the file again" : L"повторите проверку файла";
            Check(serviceDetail.find(stopWarning) != std::wstring::npos &&
                  serviceDetail.find(closeAdvice) == std::wstring::npos &&
                  serviceDetail.find(uncertainWarning) != std::wstring::npos,
                "reported service receives protective advice without close recommendation");
            Hit ordinary = hit;
            ordinary.service.clear();
            for (const bool unavailable : {false, true}) {
                ordinary.serviceMetadataUnavailable = unavailable;
                const auto advice = ProcessDetails(ordinary, english);
                Check(advice.find(closeAdvice) != std::wstring::npos &&
                      advice.find(uncertainWarning) != std::wstring::npos &&
                      advice.find(rescanAdvice) != std::wstring::npos,
                    "manual close advice remains conditional with or without service metadata");
            }
            ordinary.creation = 0;
            const auto unverified = ProcessDetails(ordinary, english);
            Check(unverified.find(ordinary.image) == std::wstring::npos &&
                  unverified.find(english ? L"If unsure" : L"Если не уверены") != std::wstring::npos,
                "manual advice does not expose unverified process path");
        }
        hit.image.clear();
        Check(!RecordedImageAvailable(hit), "missing recorded image disables path copying");
        Check(RevealPathEligible(L"C:\\Program Files\\Тест, 1\\program.exe") &&
              RevealPathEligible(L"z:\\program.exe"),
            "Explorer reveal accepts ordinary absolute drive paths with Unicode and spaces");
        for (const auto* path : {L"", L"program.exe", L"C:program.exe", L"\\program.exe",
            L"\\\\server\\share\\program.exe", L"\\\\?\\C:\\program.exe", L"\\\\.\\C:\\program.exe",
            L"shell:AppsFolder", L"C:\\foo\\..\\program.exe", L"C:\\.\\program.exe",
            L"C:\\foo\\\\program.exe", L"C:\\foo\\", L"C:\\foo.\\program.exe",
            L"C:\\foo \\program.exe", L"C:\\foo\\program.exe:stream", L"C:\\a/b.exe",
            L"C:\\foo\\NUL.txt", L"C:\\foo\\con .exe", L"C:\\COM¹\\program.exe",
            L"C:\\LPT1.exe", L"C:\\foo\\program?.exe", L"C:\\foo\\bad\"name.exe"})
            Check(!RevealPathEligible(path), "Explorer reveal rejects ambiguous or non-filesystem path");
        Check(!RevealPathEligible(L"C:\\" + std::wstring(MAX_PATH, L'x')),
            "Explorer reveal rejects paths exceeding PIDL API length limit");
        const std::wstring embedded{L'C', L':', L'\\', L'a', L'\0', L'b'};
        Check(!RevealPathEligible(embedded), "Explorer reveal rejects embedded NUL");
    }
    lockpeek::WindowPlacement saved{};
    wcscpy_s(saved.monitor, L"\\\\.\\DISPLAY2");
    saved.x = 100; saved.y = 40;
    const RECT leftMonitor{-1920, -100, 0, 980};
    auto fitted = lockpeek::FitPlacement(saved, leftMonitor, 96, true);
    Check(fitted && fitted->left == -1820 && fitted->top == -60 &&
          fitted->right == -920 && fitted->bottom == 500,
          "placement restores relative offset on negative-coordinate monitor");
    fitted = lockpeek::FitPlacement(saved, RECT{0, 0, 2560, 1440}, 144, true);
    Check(fitted && fitted->left == 150 && fitted->top == 60 &&
          fitted->right - fitted->left == 1350 && fitted->bottom - fitted->top == 840,
          "placement scales logical dimensions at changed DPI");
    fitted = lockpeek::FitPlacement(saved, RECT{0, 0, 800, 600}, 192, false);
    Check(fitted && fitted->left == 0 && fitted->top == 0 &&
          fitted->right == 800 && fitted->bottom == 600,
          "removed monitor and tiny work area recover without off-screen bounds");
    fitted = lockpeek::FitPlacement(saved, RECT{0, 0, 1920, 1080}, 96, false);
    Check(fitted && fitted->left == 510 && fitted->top == 260,
          "removed monitor centers restored window on fallback work area");
    saved.x = -32768; saved.y = 32768; saved.width = 100; saved.height = 100;
    fitted = lockpeek::FitPlacement(saved, RECT{0, 0, 1920, 1080}, 96, true);
    Check(fitted && fitted->left == 0 && fitted->top == 600 &&
          fitted->right == 740 && fitted->bottom == 1080,
          "placement clamps extreme offsets and enforces minimum logical size");
    Check(!lockpeek::FitPlacement(saved, RECT{10, 0, 0, 1}, 96, true) &&
          !lockpeek::FitPlacement(saved, RECT{0, 0, 1920, 1080}, 0, true) &&
          !lockpeek::FitPlacement(saved, RECT{0, 0, 1920, 1080}, 769, true),
          "placement rejects invalid work area and DPI");
    saved.version = 2;
    Check(!lockpeek::ValidPlacement(saved), "placement rejects unknown schema");
    saved.version = 1;
    saved.width = INT32_MAX;
    Check(!lockpeek::ValidPlacement(saved), "placement rejects unbounded dimensions");
    saved.width = 900;
    for (wchar_t& c : saved.monitor) c = L'x';
    Check(!lockpeek::ValidPlacement(saved), "placement rejects unterminated monitor name");
    saved.monitor[0] = 0;
    Check(!lockpeek::ValidPlacement(saved), "placement rejects empty monitor name");

    using lockpeek::Preferences;
    using lockpeek::Language;
    using lockpeek::Theme;
    for (unsigned language = 0; language <= 2; ++language) {
        for (unsigned theme = 0; theme <= 2; ++theme) {
            const Preferences choice{static_cast<Language>(language), static_cast<Theme>(theme)};
            Check(lockpeek::DecodePreferences(lockpeek::EncodePreferences(choice)) == choice,
                  "UI preference encoding round trips");
        }
    }
    Check(lockpeek::DecodePreferences(0x40000) == Preferences{} &&
          lockpeek::DecodePreferences(0x80000) == Preferences{} &&
          lockpeek::DecodePreferences(3) == Preferences{} &&
          lockpeek::DecodePreferences(0x0300) == Preferences{}, "invalid settings fall back to Auto");
    Check(lockpeek::DecodePreferences(0x10000).waitNotifications &&
          !lockpeek::DecodePreferences(0).waitNotifications &&
          lockpeek::DecodePreferences(lockpeek::EncodePreferences({Language::Russian, Theme::Dark, true})) ==
              Preferences{Language::Russian, Theme::Dark, true},
          "notification preference is opt-in and round trips");
    Check(!Preferences{}.forceClose &&
          lockpeek::DecodePreferences(lockpeek::EncodePreferences({Language::English, Theme::Dark, true, true})) ==
              Preferences{Language::English, Theme::Dark, true, true} &&
          lockpeek::DecodeLegacyPreferences(0x20000, true) == Preferences{} &&
          lockpeek::DecodeLegacyPreferences(0x10000, true).waitNotifications &&
          lockpeek::DecodeLegacyPreferences(0x10000, false) == Preferences{},
          "D3 opt-in defaults off and legacy reserved bits cannot enable force close");
    Check(!Preferences{}.handleClose &&
          lockpeek::EncodePreferences({Language::English, Theme::Dark, false, false, true}) ==
              lockpeek::EncodePreferences({Language::English, Theme::Dark, false, false, false}) &&
          lockpeek::DecodePreferences(lockpeek::EncodePreferences(
              {Language::English, Theme::Dark, false, false, true})) ==
              Preferences{Language::English, Theme::Dark, false, false, false} &&
          lockpeek::DecodeLegacyPreferences(0x40000, true) == Preferences{} &&
          lockpeek::DecodeLegacyPreferences(0x20000, true) == Preferences{},
          "D4 session opt-in is never encoded and old or reserved formats cannot enable it");
    Check(lockpeek::UseEnglish(Language::English, false) &&
          !lockpeek::UseEnglish(Language::Russian, true) &&
          lockpeek::UseEnglish(Language::Auto, true) &&
          !lockpeek::UseEnglish(Language::Auto, false), "language override and system default");
    Check(lockpeek::UseDark(Theme::Dark, false, false) &&
          !lockpeek::UseDark(Theme::Light, true, false) &&
          lockpeek::UseDark(Theme::Auto, true, false) &&
          !lockpeek::UseDark(Theme::Dark, true, true), "theme override and high contrast precedence");

    using namespace lockpeek;
    auto wireStorage = std::make_unique<WireResult>();
    auto& wire = *wireStorage;
    wire.size = sizeof(wire);
    Check(ValidWire(wire), "empty valid IPC payload");
    {
        Check(DeleteProbeDescription({}, true) == L"Not requested" &&
              DeleteProbeDescription({}, false) == L"Не запрашивалась", "default probe not requested in both languages");
        for (uint32_t status = 1; status <= static_cast<uint32_t>(DeleteProbeStatus::Canceled); ++status) {
            const DeleteProbeResult probeResult{static_cast<DeleteProbeStatus>(status), ERROR_ACCESS_DENIED};
            Check(DeleteProbeDescription(probeResult, true).find(L"No deletion or rename guarantee") != std::wstring::npos &&
                  DeleteProbeDescription(probeResult, false).find(L"не гарантировано") != std::wstring::npos,
                  "probe presentation preserves uncertainty in both languages");
        }
        TargetIdentity expected{123, {1, 2}};
        auto selectedStorage = std::make_unique<ScanResult>();
        auto& selected = *selectedStorage;
        selected.targetIdentityAvailable = true;
        selected.targetVolume = expected.volume;
        selected.targetFileId = expected.fileId;
        Check(DeleteProbeResultCurrent(false, 7, 7, expected, selected), "accept same generation and selected file identity");
        Check(!DeleteProbeResultCurrent(true, 7, 7, expected, selected), "discard superseded selection even with same identity");
        Check(!DeleteProbeResultCurrent(false, 7, 8, expected, selected), "discard previous probe generation");
        ++selected.targetVolume;
        Check(!DeleteProbeResultCurrent(false, 7, 7, expected, selected), "discard result when selected identity changed");
        selected.targetVolume = expected.volume;
        selected.targetIdentityAvailable = false;
        Check(!DeleteProbeResultCurrent(false, 7, 7, expected, selected), "discard result when selected identity unavailable");
        WireDeleteProbe probe{};
        probe.size = sizeof(probe);
        probe.status = static_cast<uint32_t>(DeleteProbeStatus::Opened);
        probe.verified = expected;
        Check(ValidDeleteProbeWire(probe, expected), "accept identity-verified DELETE-access observation");
        ++probe.verified.volume;
        Check(!ValidDeleteProbeWire(probe, expected), "reject mismatched probe identity");
        probe.verified = {};
        probe.status = static_cast<uint32_t>(DeleteProbeStatus::SharingViolation);
        probe.error = ERROR_SHARING_VIOLATION;
        Check(ValidDeleteProbeWire(probe, expected), "accept path-only sharing failure");
        probe.verified = expected;
        Check(!ValidDeleteProbeWire(probe, expected), "reject identity attribution to failed probe");
        probe.verified = {};
        probe.error = ERROR_ACCESS_DENIED;
        Check(!ValidDeleteProbeWire(probe, expected), "reject contradictory probe status/error");
        probe.status = static_cast<uint32_t>(DeleteProbeStatus::AccessDenied);
        Check(ValidDeleteProbeWire(probe, expected), "accept distinct access denial");
        probe.status = 99;
        Check(!ValidDeleteProbeWire(probe, expected), "reject unknown probe status");
        probe.status = static_cast<uint32_t>(DeleteProbeStatus::AccessDenied);
        --probe.size;
        Check(!ValidDeleteProbeWire(probe, expected), "reject incorrect probe wire size");
        ++probe.size;
        ++probe.magic;
        Check(!ValidDeleteProbeWire(probe, expected), "reject unknown probe wire version");
    }
    wire.eligibleHandles = 2;
    wire.examinedHandles = 3;
    Check(!ValidWire(wire), "reject IPC examined handle count beyond eligible");
    wire.examinedHandles = 2;
    wire.cachedNegativeHandles = 3;
    Check(!ValidWire(wire), "reject IPC negative cache count beyond examined");
    wire.cachedNegativeHandles = 1;
    Check(ValidWire(wire), "accept consistent bounded scan diagnostic counters");
    wire.skippedPathQueries = 1;
    Check(!ValidWire(wire), "reject skipped path count without candidate uninspectable count");
    wire.uninspectable = 1;
    wire.flags = 4; // verified target File ID but not marked partial
    wire.targetFileId[0] = 1;
    Check(!ValidWire(wire), "reject skipped path candidate without explicit partial flag");
    wire.flags = 5;
    Check(ValidWire(wire), "accept verified target ID with a conservatively skipped candidate");
    wire.skippedPathQueries = 2;
    Check(!ValidWire(wire), "reject skipped path count exceeding unavailable candidates");
    wire.skippedPathQueries = 0;
    wire.uninspectable = 0;
    wire.flags = 0;
    wire.targetFileId = {};
    wire.eligibleHandles = wire.examinedHandles = wire.cachedNegativeHandles = 0;
    auto accessStorage = std::make_unique<WireResult>();
    auto& access = *accessStorage;
    access.size = sizeof(access);
    access.eligibleHandles = access.examinedHandles = access.inaccessible = 2;
    access.inaccessibleHandleCandidates = 2;
    access.flags = 1;
    access.inaccessibleDetailsCount = 2;
    access.inaccessibleDetails[0] = {123, ERROR_ACCESS_DENIED, 77};
    access.inaccessibleDetails[1] = {456, ERROR_INVALID_PARAMETER, 0};
    Check(ValidWire(access), "accept bounded unique inaccessible PIDs and Win32 errors");
    access.inaccessibleDetails[1].pid = 123;
    Check(!ValidWire(access), "reject duplicate inaccessible PID in worker response");
    access.inaccessibleDetails[1].pid = 456;
    access.inaccessibleDetails[1].win32Error = 0;
    Check(!ValidWire(access), "reject inaccessible PID with no error code");
    access.inaccessibleDetails[1].win32Error = ERROR_INVALID_PARAMETER;
    access.inaccessibleDetailsCount = 1;
    Check(!ValidWire(access), "reject silently missing inaccessible PID details");
    access.inaccessibleDetailsCount = kMaxInaccessibleDetails + 1;
    Check(!ValidWire(access), "reject excessive inaccessible diagnostic count");
    access.inaccessibleDetailsCount = 2;
    access.inaccessible = 3;
    Check(!ValidWire(access), "reject more failed PIDs than examined handles");
    access.inaccessible = 2;
    access.inaccessibleDetails[0].pid = 0;
    Check(!ValidWire(access), "reject zero PID for access failure");
    access.inaccessibleDetails[0].pid = 123;
    Check(ValidWire(access), "accept restored inaccessible diagnostic records");
    access.inaccessibleHandleCandidates = 1;
    Check(!ValidWire(access), "reject fewer inaccessible candidate records than inaccessible PIDs");
    access.inaccessibleHandleCandidates = 2;
    access.flags = 0;
    Check(!ValidWire(access), "reject unmarked process access gaps");
    access.flags = 1;
    access.duplicateFailures = access.uninspectable = 1;
    Check(!ValidWire(access), "reject double-counting inaccessible and attempted candidates");
    auto breakdownStorage = std::make_unique<WireResult>();
    auto& breakdown = *breakdownStorage;
    breakdown.size = sizeof(breakdown);
    breakdown.flags = 1;
    breakdown.eligibleHandles = breakdown.examinedHandles = 8;
    breakdown.inaccessible = breakdown.inaccessibleDetailsCount = 1;
    breakdown.inaccessibleDetails[0] = {123, ERROR_ACCESS_DENIED, 0};
    breakdown.inaccessibleHandleCandidates = 2;
    breakdown.duplicateFailures = 1;
    breakdown.unknownFileTypes = 2;
    breakdown.unavailablePaths = 1;
    breakdown.uninspectable = 4;
    breakdown.cachedNegativeHandles = 2;
    Check(ValidWire(breakdown), "accept disjoint candidate inspection failure breakdown");
    --breakdown.uninspectable;
    Check(!ValidWire(breakdown), "reject mismatched aggregate inspection failure count");
    ++breakdown.uninspectable;
    breakdown.duplicateFailures = UINT32_MAX;
    breakdown.unknownFileTypes = 2;
    breakdown.unavailablePaths = 0;
    breakdown.uninspectable = 1;
    Check(!ValidWire(breakdown), "reject overflowing breakdown arithmetic");
    breakdown.duplicateFailures = 1;
    breakdown.unavailablePaths = 1;
    breakdown.uninspectable = 4;
    breakdown.flags = 5;
    breakdown.targetFileId[0] = 1;
    Check(!ValidWire(breakdown), "reject final-path lookup failures when verified target identity forbids lookup");
    breakdown.unavailablePaths = 0;
    breakdown.skippedPathQueries = 1;
    Check(ValidWire(breakdown), "accept conservative path suppression as a disjoint failure reason");
    ++breakdown.cachedNegativeHandles;
    Check(!ValidWire(breakdown), "reject overlapping cached negative and failed candidate counts");
    Check(sizeof(WireResult) <= 8192, "worker IPC must fit pipe buffer");
    auto privilegeStorage = std::make_unique<WireResult>();
    auto& privilege = *privilegeStorage;
    privilege.size = sizeof(privilege);
    privilege.debugPrivilegeStatus = static_cast<uint32_t>(DebugPrivilegeStatus::Enabled);
    privilege.workersUsed = kElevatedScanWorkers;
    Check(ValidWire(privilege), "accept enabled privilege and bounded elevated worker count");
    privilege.debugPrivilegeError = ERROR_ACCESS_DENIED;
    Check(!ValidWire(privilege), "reject enabled privilege paired with activation error");
    privilege.debugPrivilegeError = 0;
    privilege.debugPrivilegeStatus = 42;
    Check(!ValidWire(privilege), "reject unrecognized privilege state");
    privilege.debugPrivilegeStatus = static_cast<uint32_t>(DebugPrivilegeStatus::NotAssigned);
    privilege.debugPrivilegeError = ERROR_NOT_ALL_ASSIGNED;
    Check(ValidWire(privilege), "retain explicit missing SeDebugPrivilege in elevated token");
    privilege.workersUsed = kElevatedScanWorkers + 1;
    Check(!ValidWire(privilege), "reject excessive parallel worker count");
    privilege.workersUsed = kElevatedScanWorkers;
    privilege.slowestOperationStage = 99;
    Check(!ValidWire(privilege), "reject unknown scanner stage");
    privilege.slowestOperationStage = static_cast<uint32_t>(ScanStage::FileId);
    Check(!ValidWire(privilege), "reject slowest operation without PID");
    privilege.slowestOperationPid = 1234;
    privilege.slowestOperationMs = 50;
    Check(ValidWire(privilege), "accept bounded slowest operation timing diagnostic");
    privilege.slowestOperationStage = 0;
    Check(!ValidWire(privilege), "reject inconsistent timing without stage");
    auto cappedStorage = std::make_unique<WireResult>();
    auto& capped = *cappedStorage;
    capped.size = sizeof(capped);
    capped.eligibleHandles = capped.examinedHandles = capped.inaccessible = kMaxInaccessibleDetails + 1;
    capped.inaccessibleHandleCandidates = capped.inaccessible;
    capped.flags = 1;
    capped.inaccessibleDetailsCount = kMaxInaccessibleDetails;
    for (uint32_t i = 0; i < kMaxInaccessibleDetails; ++i) {
        capped.inaccessibleDetails[i] = {1000 + i, ERROR_ACCESS_DENIED, 0};
    }
    Check(ValidWire(capped), "accept capped diagnostic list with explicitly omitted PIDs");
    --capped.inaccessibleDetailsCount;
    Check(!ValidWire(capped), "reject incomplete diagnostic list below the permitted cap");
    wire.size = 0;
    Check(!ValidWire(wire), "reject mismatched IPC payload size");
    wire.size = sizeof(wire);
    wire.count = kMaxHits + 1;
    Check(!ValidWire(wire), "reject excessive IPC count");
    wire.count = 1;
    wire.eligibleHandles = wire.examinedHandles = 2;
    wire.hits[0] = {120, 5, 1};
    Check(!ValidWire(wire), "reject invalid matching method");
    wire.hits[0].match = 1;
    Check(!ValidWire(wire), "reject File ID match without target identity");
    wire.flags = 4;
    Check(!ValidWire(wire), "reject verified File ID flag with all-zero identity");
    wire.targetFileId[0] = 1;
    Check(ValidWire(wire), "accept valid evidence");
    auto inconsistentStorage = std::make_unique<WireResult>(wire);
    auto& inconsistent = *inconsistentStorage;
    inconsistent.win32Error = ERROR_GEN_FAILURE;
    Check(!ValidWire(inconsistent), "reject confirmed holders on failed terminal scan");
    inconsistent = wire;
    inconsistent.examinedHandles = inconsistent.eligibleHandles = 0;
    Check(!ValidWire(inconsistent), "reject more confirmed holders than examined handles");
    inconsistent = wire;
    inconsistent.cachedNegativeHandles = 2;
    Check(!ValidWire(inconsistent), "reject confirmed holders counted as negative inspections");
    inconsistent = wire;
    ++inconsistent.eligibleHandles;
    Check(!ValidWire(inconsistent), "reject unmarked unfinished handle scan");
    inconsistent.flags |= 9;
    Check(ValidWire(inconsistent), "accept unfinished scan with explicit timeout and partial flags");
    inconsistent = wire;
    inconsistent.hits[0].creation = 0;
    Check(!ValidWire(inconsistent), "reject unknown process creation without partial flag");
    inconsistent.flags |= 1;
    Check(ValidWire(inconsistent), "accept explicitly incomplete process identity");
    inconsistent = wire;
    inconsistent.flags |= 2;
    Check(!ValidWire(inconsistent), "reject truncation without partial flag");
    wire.hits[0].pid = 0;
    Check(!ValidWire(wire), "reject impossible zero PID");
    wire.hits[0].pid = 120;
    wire.hits[0].match = 2;
    Check(!ValidWire(wire), "reject path match with target identity");
    wire.flags = 0;
    wire.targetFileId = {};
    Check(ValidWire(wire), "accept heuristic path evidence");
    wire.targetVolume = 1;
    Check(!ValidWire(wire), "reject hidden volume without verified identity");
    wire.targetVolume = 0;
    wire.count = 2;
    wire.hits[1] = wire.hits[0];
    Check(!ValidWire(wire), "reject duplicate recorded process identity");
    ++wire.hits[1].creation;
    Check(ValidWire(wire), "retain distinct recorded identities with the same PID");
    wire.count = 1;
    wire.flags = 0x80000000;
    Check(!ValidWire(wire), "reject undocumented flags");
    wire.flags = 8; // Timeout without partial is an invalid IPC claim.
    Check(!ValidWire(wire), "reject timeout without incomplete scan flag");
    wire.flags = 9;
    Check(ValidWire(wire), "accept versioned internal worker timeout");
    auto timeoutOriginalStorage = std::make_unique<ScanResult>();
    auto& timeoutOriginal = *timeoutOriginalStorage;
    timeoutOriginal.partial = true;
    timeoutOriginal.timeout = true;
    timeoutOriginal.targetIdentityAvailable = true;
    wire.flags = EncodeScanFlags(timeoutOriginal);
    wire.targetFileId[0] = 1;
    wire.hits[0].match = 1;
    auto timeoutRestoredStorage = std::make_unique<ScanResult>();
    auto& timeoutRestored = *timeoutRestoredStorage;
    DecodeScanFlags(timeoutRestored, wire.flags);
    Check(ValidWire(wire) && timeoutRestored.timeout && timeoutRestored.partial &&
          timeoutRestored.targetIdentityAvailable && !timeoutRestored.truncated,
          "round-trip worker timeout through versioned IPC flags");
    wire.flags = 0;
    const std::vector<uint32_t> pids{11, 11, 11, 22, 22, 33};
    const std::vector<size_t> expected{0, 3, 5, 1, 4, 2};
    Check(FairHandleOrder(pids) == expected, "interleave handles fairly across processes");
    Check(ScanShardForObject(0, 5, 4) == 1, "null kernel object distributes by fair position");
    Check(ScanShardForObject(0x12345ABC, 1, 4) == ScanShardForObject(0x12345ABC, 99, 4),
          "shared FILE_OBJECT cannot cross parallel scan workers");
    Check(ScanShardForObject(0x12345000, 0, 1) == 0, "single-threaded scanner accepts every file object");
    Check(ScanShardForObject(0, 100, 0) == 0, "zero-worker shard helper fails closed");
    Check(!ShouldFallbackToPath(true) && ShouldFallbackToPath(false),
          "skip risky foreign path only when selected target File ID is available");
    Check(IsDefiniteNonDiskType(FILE_TYPE_PIPE) && IsDefiniteNonDiskType(FILE_TYPE_CHAR),
          "cache proven pipe/character file-object nonmatches");
    Check(!IsDefiniteNonDiskType(FILE_TYPE_DISK) && !IsDefiniteNonDiskType(FILE_TYPE_UNKNOWN),
          "never cache disk handles or ambiguous file-type failures");
    static_assert(kScanDeadlineMs == 26000, "parent watchdog allows a bounded 22s worker scan and reply");
    Check(FairHandleOrder({}).empty(), "fair scheduling handles an empty snapshot");
    Check(FairHandleOrder({77, 77, 77}) == std::vector<size_t>({0, 1, 2}),
          "fair scheduling retains order within one process");
    auto timedOutStorage = std::make_unique<ScanResult>();
    auto& timedOut = *timedOutStorage;
    timedOut.partial = true;
    timedOut.timeout = true;
    timedOut.targetIdentityAvailable = true;
    Check(!NoMatchingHandlesObserved(timedOut),
          "internal scan timeout can never imply an open file was released");
    Check(sizeof(WireResult) == 120 + 16 * kMaxHits + 16 * kMaxInaccessibleDetails,
          "LPK7 IPC preserves bounded layout with disjoint diagnostic counters");
    std::array<std::byte, 56> snap{};
    size_t count = 7;
    Check(!ValidateExtendedHandleBuffer(snap.data(), snap.size(), 15, count) && count == 0,
          "reject truncated extended-handle header");
    Check(!ValidateExtendedHandleBuffer(nullptr, 56, 56, count) && count == 0,
          "reject null extended-handle data");
    uintptr_t handleCount = 2;
    std::memcpy(snap.data(), &handleCount, sizeof(handleCount));
    Check(!ValidateExtendedHandleBuffer(snap.data(), snap.size(), snap.size(), count), "reject bad native count");
    handleCount = 1;
    std::memcpy(snap.data(), &handleCount, sizeof(handleCount));
    Check(ValidateExtendedHandleBuffer(snap.data(), snap.size(), snap.size(), count) && count == 1,
          "accept bounded native table");
    Check(!ValidateExtendedHandleBuffer(snap.data(), snap.size(), 55, count) && count == 0,
          "reject count outside returned native length despite adequate allocation");
    Check(!ValidateExtendedHandleBuffer(snap.data(), snap.size(), 57, count) && count == 0,
          "reject reported native length beyond allocation");
    Check(!ValidateExtendedHandleBuffer(snap.data(), snap.size(), 0, count) && count == 0,
          "reject absent native returned length");
    handleCount = 0;
    std::memcpy(snap.data(), &handleCount, sizeof(handleCount));
    Check(ValidateExtendedHandleBuffer(snap.data(), snap.size(), 16, count) && count == 0,
          "accept exactly empty returned native table");
    Check(QuoteArgument(L"a b\\") == L"\"a b\\\\\"", "escape spaces and trailing backslash");
    Check(QuoteArgument(L"a\"b") == L"\"a\\\"b\"", "escape inner quote");
    Check(QuoteArgument(L"документ\\") == L"\"документ\\\\\"", "escape Cyrillic argument and trailing slash");
    Check(NormalizePath(L"") == L"", "reject empty path");
    Check(!NormalizePath(L"C:\\Тест файл.xlsx").empty(), "accept Unicode path");
    Check(NormalizePath(L"\\\\.\\PhysicalDrive0").empty(), "reject device namespace");
    Check(NormalizePath(L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\x").empty(),
          "reject extended GLOBALROOT device namespace");
    Check(NormalizePath(L"\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\x").empty(),
          "reject extended volume namespace rather than misresolve it");
    {
        using lockpeek::WaitObservation;
        const std::array<uint8_t, 16> id{};
        auto resultStorage = std::make_unique<ScanResult>();
        auto& result = *resultStorage;
        result.targetIdentityAvailable = true;
        auto evaluate = [&](bool waiting, bool had, bool pinned) {
            const lockpeek::WaitIdentityHistory history{pinned, false, 0, id};
            return lockpeek::EvaluateWaitObservation(waiting, had, history, result);
        };
        Check(evaluate(false, true, true) == WaitObservation::None &&
              evaluate(true, false, true) == WaitObservation::None,
              "notification requires explicit waiting and previous matches");
        Check(evaluate(true, true, true) == WaitObservation::MissingPinned &&
              evaluate(true, true, false) == WaitObservation::MissingUnpinned,
              "notification distinguishes original identity from path observation");
        result.partial = true;
        Check(evaluate(true, true, true) == WaitObservation::PartialPinned &&
              evaluate(true, true, false) == WaitObservation::PartialUnpinned,
              "notification retains partial-scan uncertainty");
        result.targetVolume = 1;
        Check(evaluate(true, true, true) == WaitObservation::Replaced,
              "changed file identity suppresses release observation");
        result.targetVolume = 0;
        result.timeout = true;
        Check(evaluate(true, true, true) == WaitObservation::None, "no notification on timeout");
        result.timeout = false; result.canceled = true;
        Check(evaluate(true, true, true) == WaitObservation::None, "no notification on cancellation");
        result.canceled = false; result.truncated = true;
        Check(evaluate(true, true, true) == WaitObservation::None, "no notification on truncation");
        result.truncated = false; result.win32Error = ERROR_ACCESS_DENIED;
        Check(evaluate(true, true, true) == WaitObservation::None, "no notification on Win32 error");
        result.win32Error = 0; result.ntstatus = 1;
        Check(evaluate(true, true, true) == WaitObservation::None, "no notification on NTSTATUS error");
        result.ntstatus = 0; result.targetIdentityAvailable = false;
        Check(evaluate(true, true, true) == WaitObservation::None &&
              evaluate(true, true, false) == WaitObservation::None,
              "no notification without current identity, even with prior matches");
        lockpeek::WaitIdentityHistory history{};
        auto heuristicStorage = std::make_unique<ScanResult>();
        auto& heuristic = *heuristicStorage;
        heuristic.hits.push_back({321, 0, Match::Path, {}});
        history.Begin(heuristic);
        Check(!history.pinned && history.unverifiedMatches, "wait records initial path-only matches");
        auto verifiedStorage = std::make_unique<ScanResult>();
        auto& verified = *verifiedStorage;
        verified.targetIdentityAvailable = true;
        verified.targetVolume = 7;
        verified.targetFileId[0] = 9;
        verified.hits.push_back({321, 0, Match::FileId, {}});
        history.ObserveMatches(verified);
        Check(history.pinned && !history.OriginalVerified(), "late pin cannot verify earlier heuristic matches");
        verified.hits.clear();
        Check(lockpeek::EvaluateWaitObservation(true, true, history, verified) == WaitObservation::MissingUnpinned,
              "absence after late pin remains a path-only observation");
        verified.skippedPathQueries = 1;
        Check(lockpeek::EvaluateWaitObservation(true, true, history, verified) == WaitObservation::PartialUnpinned,
              "counter-only uncertainty after late pin remains partial and path-only");
        verified.targetFileId[0] = 10;
        Check(lockpeek::EvaluateWaitObservation(true, true, history, verified) == WaitObservation::Replaced,
              "late pin still detects a subsequent replacement");
        verified.skippedPathQueries = 0;
        history.Begin(verified);
        Check(history.OriginalVerified() && !history.unverifiedMatches,
              "new explicit waiting session resets path-only history");
        history.ObserveMatches(heuristic);
        Check(history.pinned && !history.OriginalVerified(), "path-only matches after a pin also retain uncertainty");
        Check(lockpeek::EvaluateWaitObservation(true, true, history, verified) == WaitObservation::MissingUnpinned,
              "absence after an intervening unverifiable match is not original-file evidence");
        history.Begin(ScanResult{});
        history.ObserveMatches(heuristic);
        verified.hits.push_back({321, 0, Match::FileId, {}});
        history.ObserveMatches(verified);
        Check(history.pinned && !history.OriginalVerified(), "first path-only match during waiting remains unverified");
        Check(!lockpeek::NotifyWaitObservation(false, WaitObservation::MissingPinned) &&
              !lockpeek::NotifyWaitObservation(true, WaitObservation::None) &&
              !lockpeek::NotifyWaitObservation(true, WaitObservation::Replaced) &&
              lockpeek::NotifyWaitObservation(true, WaitObservation::PartialUnpinned),
              "notification gate rejects opt-out, no observation and replacement");
    }
    auto observedStorage = std::make_unique<ScanResult>();
    auto& observed = *observedStorage;
    Check(!NoMatchingHandlesObserved(observed), "waiting does not infer release without file identity");
    observed.targetIdentityAvailable = true;
    Check(NoMatchingHandlesObserved(observed), "waiting can notice absence of observed holders");
    observed.partial = true;
    Check(NoMatchingHandlesObserved(observed), "waiting may report qualified absence with partial scan");
    observed.hits.push_back({321, 0, Match::Path, {}});
    Check(!NoMatchingHandlesObserved(observed), "waiting does not report absence with a matching holder");
    observed.hits.clear();
    observed.timeout = true;
    Check(!NoMatchingHandlesObserved(observed), "waiting ignores timed out scan");
    observed.timeout = false;
    observed.canceled = true;
    Check(!NoMatchingHandlesObserved(observed), "waiting ignores canceled scan");
    observed.canceled = false;
    observed.truncated = true;
    Check(!NoMatchingHandlesObserved(observed), "waiting ignores truncated scan");
    observed.truncated = false;
    observed.win32Error = ERROR_ACCESS_DENIED;
    Check(!NoMatchingHandlesObserved(observed), "waiting ignores error scans");
    observed.win32Error = ERROR_SUCCESS;
    observed.ntstatus = 0xC0000001u;
    Check(!NoMatchingHandlesObserved(observed), "waiting ignores NTSTATUS-only failed observations");
    auto invalidMetadataStorage = std::make_unique<ScanResult>();
    auto& invalidMetadata = *invalidMetadataStorage;
    invalidMetadata.hits.push_back({0, 0, Match::Path, {}});
    PopulateProcessNames(invalidMetadata);
    Check(invalidMetadata.partial && invalidMetadata.hits.empty(),
          "uninspectable process identity is marked incomplete and invalid PID removed");
    auto staleDiagnosticStorage = std::make_unique<ScanResult>();
    auto& staleDiagnostic = *staleDiagnosticStorage;
    staleDiagnostic.inaccessibleProcesses.push_back({GetCurrentProcessId(), ERROR_ACCESS_DENIED, 1, {}});
    staleDiagnostic.inaccessibleProcesses.push_back({GetCurrentProcessId(), ERROR_ACCESS_DENIED, 0, {}});
    PopulateProcessNames(staleDiagnostic);
    Check(staleDiagnostic.inaccessibleProcesses[0].image.empty() &&
          staleDiagnostic.inaccessibleProcesses[1].image.empty(),
          "never attribute name to recycled or unverified process PID");
    FILETIME created{}, exited{}, kernel{}, user{};
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
        ULARGE_INTEGER identity{};
        identity.LowPart = created.dwLowDateTime;
        identity.HighPart = created.dwHighDateTime;
        auto namedDiagnosticStorage = std::make_unique<ScanResult>();
        auto& namedDiagnostic = *namedDiagnosticStorage;
        namedDiagnostic.inaccessibleProcesses.push_back({GetCurrentProcessId(), ERROR_ACCESS_DENIED, identity.QuadPart, {}});
        PopulateProcessNames(namedDiagnostic);
        Check(!namedDiagnostic.inaccessibleProcesses[0].image.empty(),
              "attribute basename only when process creation time matches");
    } else {
        Check(false, "obtain current process identity for basename regression test");
    }
}
// Owned disposable fixture: deny DELETE on the file and FILE_DELETE_CHILD
// on its parent, so neither of the ordinary access routes grants DELETE.
void DeleteDeniedFixture(const std::wstring& base) {
    using namespace lockpeek;
    DWORD flags = 0;
    if (!GetVolumeInformationW(base.substr(0, 3).c_str(), nullptr, 0, nullptr, nullptr, &flags, nullptr, 0) ||
        !(flags & FILE_PERSISTENT_ACLS)) {
        std::puts("SKIP: DELETE denial fixture requires persistent filesystem ACLs");
        return;
    }
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) { Check(false, "query fixture token"); return; }
    Handle token(raw);
    DWORD bytes = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &bytes);
    std::vector<std::byte> info(bytes);
    if (!bytes || !GetTokenInformation(token.get(), TokenUser, info.data(), bytes, &bytes)) {
        Check(false, "query fixture SID"); return;
    }
    LPWSTR rawSid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(info.data())->User.Sid, &rawSid)) {
        Check(false, "format fixture SID"); return;
    }
    const std::wstring sid(rawSid);
    LocalFree(rawSid);
    struct Descriptor {
        PSECURITY_DESCRIPTOR data = nullptr;
        ~Descriptor() { if (data) LocalFree(data); }
        bool Init(const std::wstring& sddl) {
            return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &data, nullptr) != FALSE;
        }
    } dirSecurity, fileSecurity, cleanupSecurity;
    const auto allow = L"(A;;FA;;;" + sid + L")";
    if (!dirSecurity.Init(L"D:P(D;;0x00000040;;;" + sid + L")" + allow) ||
        !fileSecurity.Init(L"D:P(D;;0x00010000;;;" + sid + L")" + allow) ||
        !cleanupSecurity.Init(L"D:P" + allow)) {
        Check(false, "construct private fixture ACLs"); return;
    }
    const auto dir = base + L"-deny";
    SECURITY_ATTRIBUTES dirAttrs{sizeof(SECURITY_ATTRIBUTES), dirSecurity.data, FALSE};
    if (!CreateDirectoryW(dir.c_str(), &dirAttrs)) { Check(false, "create own denied fixture directory"); return; }
    const auto file = dir + L"\\file.txt";
    bool created = false;
    TargetIdentity expected{};
    {
        SECURITY_ATTRIBUTES fileAttrs{sizeof(SECURITY_ATTRIBUTES), fileSecurity.data, FALSE};
        Handle h(CreateFileW(file.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             &fileAttrs, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        created = h.good();
        FILE_ID_INFO id{};
        const bool got = created && GetFileInformationByHandleEx(h.get(), FileIdInfo, &id, sizeof(id));
        Check(got, "create private fixture with denied DELETE and verified identity");
        if (got) {
            expected.volume = id.VolumeSerialNumber;
            std::memcpy(expected.fileId.data(), id.FileId.Identifier, expected.fileId.size());
        }
    }
    if (expected != TargetIdentity{}) {
        const auto result = RunIsolatedDeleteProbe(file, expected, nullptr);
        Check(result.status == DeleteProbeStatus::AccessDenied && result.error == ERROR_ACCESS_DENIED,
              "actual DELETE access denial is distinct from sharing violation");
    }
    if (created) Check(SetFileSecurityW(file.c_str(), DACL_SECURITY_INFORMATION, cleanupSecurity.data) != FALSE,
                       "restore own fixture file ACL for cleanup");
    Check(SetFileSecurityW(dir.c_str(), DACL_SECURITY_INFORMATION, cleanupSecurity.data) != FALSE,
          "restore own fixture directory ACL for cleanup");
    if (created) Check(DeleteFileW(file.c_str()) != FALSE, "delete own denied fixture file");
    Check(RemoveDirectoryW(dir.c_str()) != FALSE, "remove own denied fixture directory");
}

void DeleteProbeFaultTests(const std::wstring& path, const lockpeek::TargetIdentity& expected) {
    using namespace lockpeek;
    // Fault injection exists ONLY in the test executable's worker dispatcher.
    constexpr wchar_t fault[] = L"LOCKPEEK_TEST_DELETE_PROBE_FAULT";
    if (!SetEnvironmentVariableW(fault, L"hang")) { Check(false, "set owned test worker fault"); return; }
    const auto timeout = RunIsolatedDeleteProbe(path, expected, nullptr);
    Check(timeout.status == DeleteProbeStatus::TimedOut && timeout.error == ERROR_TIMEOUT,
          "watchdog bounds hung DELETE probe worker");
    volatile LONG canceled = 0;
    std::thread cancel([&] { Sleep(500); InterlockedExchange(&canceled, 1); });
    const auto stopped = RunIsolatedDeleteProbe(path, expected, &canceled);
    cancel.join();
    Check(stopped.status == DeleteProbeStatus::Canceled && stopped.error == ERROR_CANCELLED,
          "cancel active DELETE probe worker");
    if (SetEnvironmentVariableW(fault, L"oversized")) {
        const auto invalid = RunIsolatedDeleteProbe(path, expected, nullptr);
        Check(invalid.status == DeleteProbeStatus::Unavailable && invalid.error == ERROR_INVALID_DATA,
              "reject oversized DELETE probe wire reply");
    } else Check(false, "set oversized reply fixture");
    SetEnvironmentVariableW(fault, nullptr);
}

// Owner, group and DACL only: ordinary-token QA does not assert SACL equality.
bool ReadFixtureSecurity(const std::wstring& path, std::wstring& sddl) {
    constexpr SECURITY_INFORMATION parts =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD bytes = 0;
    if (GetFileSecurityW(path.c_str(), parts, nullptr, 0, &bytes) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || !bytes || bytes > 1024u * 1024u)
        return false;
    std::vector<std::byte> storage(bytes);
    DWORD used = 0;
    auto* descriptor = reinterpret_cast<PSECURITY_DESCRIPTOR>(storage.data());
    if (!GetFileSecurityW(path.c_str(), parts, descriptor, bytes, &used) ||
        !IsValidSecurityDescriptor(descriptor)) return false;
    struct LocalString {
        LPWSTR text = nullptr;
        ~LocalString() { if (text) LocalFree(text); }
    } value;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1,
        parts, &value.text, nullptr) || !value.text) return false;
    sddl = value.text;
    return true;
}

void ScanWireFaultTests(const std::wstring& path) {
    using namespace lockpeek;
    constexpr wchar_t fault[] = L"LOCKPEEK_TEST_SCAN_FAULT";
    for (const auto* mode : {L"valid", L"short", L"oversized"}) {
        if (!SetEnvironmentVariableW(fault, mode)) {
            Check(false, "set scan wire fixture mode");
            break;
        }
        const auto result = RunIsolatedScan(path, nullptr);
        if (std::wstring_view(mode) == L"valid") {
            Check(!result.win32Error && !result.partial && result.hits.empty(),
                  "accept exact scan wire frame");
        } else {
            Check(result.win32Error == ERROR_INVALID_DATA && result.partial && result.hits.empty(),
                  "reject non-exact scan wire frame");
        }
    }
    if (SetEnvironmentVariableW(fault, L"hang")) {
        volatile LONG canceled = 0;
        std::thread cancel([&] { Sleep(500); InterlockedExchange(&canceled, 1); });
        const auto stopped = RunIsolatedScan(path, &canceled);
        cancel.join();
        Check(stopped.canceled && stopped.partial && stopped.hits.empty(),
              "cancel active scan worker without publishing evidence");
        const auto timeout = RunIsolatedScan(path, nullptr);
        Check(timeout.timeout && timeout.partial && timeout.hits.empty(),
              "watchdog bounds hung scan worker");
    } else Check(false, "set hung scan worker fixture");
    Check(SetEnvironmentVariableW(fault, nullptr) != FALSE, "clear scan wire fixture mode");
}

void ServiceWorkerTests() {
    using namespace lockpeek;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
        Check(false, "obtain owned process creation identity for SCM tests");
        return;
    }
    ULARGE_INTEGER identity{};
    identity.LowPart = created.dwLowDateTime;
    identity.HighPart = created.dwHighDateTime;
    const auto makeResult = [&]() {
        ScanResult result{};
        result.targetIdentityAvailable = true;
        result.hits.push_back({GetCurrentProcessId(), identity.QuadPart, Match::FileId, {}});
        return result;
    };
    constexpr wchar_t fault[] = L"LOCKPEEK_TEST_SERVICE_FAULT";
    SetEnvironmentVariableW(fault, nullptr);
    auto normal = makeResult();
    PopulateProcessNames(normal);
    Check(normal.hits.size() == 1 && !normal.hits[0].image.empty() &&
          normal.hits[0].service.empty() && !normal.hits[0].serviceMetadataUnavailable &&
          !normal.partial, "real isolated SCM query preserves owned non-service file hit");
    auto stale = makeResult();
    --stale.hits[0].creation;
    PopulateProcessNames(stale);
    Check(stale.partial && stale.hits.empty(), "never attribute service metadata to a recycled process identity");
    for (const auto* mode : {L"short", L"oversized", L"wrong-identity", L"hang"}) {
        if (!SetEnvironmentVariableW(fault, mode)) {
            Check(false, "set SCM worker fault fixture");
            break;
        }
        auto result = makeResult();
        PopulateProcessNames(result);
        Check(result.hits.size() == 1 && !result.hits[0].image.empty() &&
              result.hits[0].service.empty() && result.hits[0].serviceMetadataUnavailable &&
              !result.partial && !result.timeout && !result.win32Error,
              "failed optional SCM worker never erases verified hit or claims a scan failure");
    }
    if (SetEnvironmentVariableW(fault, L"hang")) {
        auto result = makeResult();
        volatile LONG canceled = 0;
        std::thread cancel([&] { Sleep(500); InterlockedExchange(&canceled, 1); });
        PopulateProcessNames(result, &canceled);
        cancel.join();
        Check(result.canceled && result.partial && result.hits.size() == 1 &&
              result.hits[0].serviceMetadataUnavailable && result.hits[0].service.empty(),
              "cancel active SCM worker without attributing service names");
    } else Check(false, "set SCM cancellation fixture");
    Check(SetEnvironmentVariableW(fault, nullptr) != FALSE, "clear SCM worker fault fixture");
}

void ServicePositiveMetadataTest() {
    using namespace lockpeek;
    struct ScmHandle {
        SC_HANDLE handle = nullptr;
        ~ScmHandle() { if (handle) CloseServiceHandle(handle); }
    } scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm.handle) { std::puts("SKIP: no SCM connection for positive live service metadata"); return; }
    for (const auto* key : {L"EventLog", L"Schedule", L"RpcSs", L"Winmgmt"}) {
        ScmHandle service{OpenServiceW(scm.handle, key, SERVICE_QUERY_STATUS)};
        if (!service.handle) continue;
        SERVICE_STATUS_PROCESS status{};
        DWORD bytes = 0;
        if (!QueryServiceStatusEx(service.handle, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytes) ||
            status.dwCurrentState != SERVICE_RUNNING || !status.dwProcessId) continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, status.dwProcessId));
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!process.good() || WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT ||
            !GetProcessTimes(process.get(), &created, &exited, &kernel, &user)) continue;
        wchar_t display[257]{};
        DWORD length = static_cast<DWORD>(std::size(display));
        if (!GetServiceDisplayNameW(scm.handle, key, display, &length) || !display[0]) continue;
        ULARGE_INTEGER identity{};
        identity.LowPart = created.dwLowDateTime;
        identity.HighPart = created.dwHighDateTime;
        ScanResult result{};
        result.hits.push_back({status.dwProcessId, identity.QuadPart, Match::Path, {}});
        PopulateProcessNames(result);
        SERVICE_STATUS_PROCESS after{};
        if (!QueryServiceStatusEx(service.handle, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&after), sizeof(after), &bytes) ||
            after.dwCurrentState != SERVICE_RUNNING || after.dwProcessId != status.dwProcessId ||
            WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT) continue;
        Check(result.hits.size() == 1 && !result.hits[0].image.empty() &&
              !result.hits[0].serviceMetadataUnavailable &&
              result.hits[0].service.find(display) != std::wstring::npos,
              "real read-only SCM worker attributes a live service display name");
        return;
    }
    std::puts("SKIP: no stable queryable live service for positive SCM metadata");
}

void IntegrationTests() {
    ServiceWorkerTests();
    ServicePositiveMetadataTest();
    wchar_t directory[MAX_PATH + 1]{};
    if (!GetTempPathW(MAX_PATH, directory)) { Check(false, "get temporary directory"); return; }
    wchar_t temporary[MAX_PATH + 1]{};
    if (!GetTempFileNameW(directory, L"lpk", 0, temporary)) { Check(false, "create temp file"); return; }
    const std::wstring unicodePath = std::wstring(temporary) + L"-тест (два процесса).txt";
    const bool renamed = MoveFileW(temporary, unicodePath.c_str()) != FALSE;
    Check(renamed, "create Unicode temp file path");
    std::wstring path = renamed ? unicodePath : temporary;
    wchar_t longPath[MAX_PATH]{};
    const DWORD longLength = GetLongPathNameW(path.c_str(), longPath, MAX_PATH);
    if (longLength && longLength < MAX_PATH) path = longPath;
    // Test data is created by this test, never an existing user document.
    constexpr char sentinel[] = "LockPeek disposable probe fixture";
    FILETIME originalWrite{};
    {
        Handle h(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        DWORD written = 0;
        Check(h.good() && WriteFile(h.get(), sentinel, sizeof(sentinel), &written, nullptr) &&
              written == sizeof(sentinel), "write disposable fixture contents");
    }
    const DWORD originalAttributes = GetFileAttributesW(path.c_str());
    {
        Handle h(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        Check(h.good() && GetFileTime(h.get(), nullptr, nullptr, &originalWrite), "record fixture write timestamp");
    }
    wchar_t volumeRoot[MAX_PATH + 1]{};
    DWORD volumeFlags = 0;
    const bool volumeKnown = GetVolumePathNameW(path.c_str(), volumeRoot, MAX_PATH + 1) &&
        GetVolumeInformationW(volumeRoot, nullptr, 0, nullptr, nullptr, &volumeFlags, nullptr, 0);
    Check(volumeKnown, "identify disposable fixture filesystem ACL support");
    const bool checkAcl = volumeKnown && (volumeFlags & FILE_PERSISTENT_ACLS);
    std::wstring originalSecurity;
    const bool recordedSecurity = checkAcl && ReadFixtureSecurity(path, originalSecurity);
    if (checkAcl) Check(recordedSecurity, "record fixture owner, group and DACL");
    else if (volumeKnown) std::puts("SKIP: fixture filesystem has no persistent ACL support");
    const auto basename = std::wstring(L"Local\\LockPeek-") + std::to_wstring(GetCurrentProcessId()) + L"-" +
                          std::to_wstring(GetTickCount64());
    const auto r1 = basename + L"-ready1", r2 = basename + L"-ready2",
               r3 = basename + L"-ready3", stop = basename + L"-stop";
    const std::wstring alias = path + L"-hardlink";
    const bool hasHardlink = CreateHardLinkW(alias.c_str(), path.c_str(), nullptr) != FALSE;
    if (!hasHardlink) std::printf("SKIP: hard link identity test (not supported on this volume)\n");
    Handle ready1(CreateEventW(nullptr, TRUE, FALSE, r1.c_str()));
    Handle ready2(CreateEventW(nullptr, TRUE, FALSE, r2.c_str()));
    Handle ready3(CreateEventW(nullptr, TRUE, FALSE, r3.c_str()));
    Handle quit(CreateEventW(nullptr, TRUE, FALSE, stop.c_str()));
    if (!ready1.good() || !ready2.good() || !ready3.good() || !quit.good()) {
        Check(false, "create synchronization events");
        if (hasHardlink) DeleteFileW(alias.c_str());
        DeleteFileW(path.c_str());
        return;
    }
    {
        Child a, b;
        const bool first = LaunchHold(path, r1, stop, a) &&
                           WaitForSingleObject(ready1.get(), 10000) == WAIT_OBJECT_0;
        Check(first, "start one deterministic file holder");
        if (first) {
            const std::unique_ptr<lockpeek::ScanResult> singleStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
            const auto& single = *singleStorage;
            DescribeScan("single", single);
            bool found = false;
            for (const auto& hit : single.hits) if (hit.pid == a.pid) found = true;
            Check(!single.win32Error && !single.timeout && found, "detect one file holder");
            Check(single.workersUsed >= 1 && single.workersUsed <= lockpeek::kElevatedScanWorkers,
                  "isolated worker reports bounded parallel inspection");
            Check(single.debugPrivilegeStatus != lockpeek::DebugPrivilegeStatus::Enabled ||
                  (single.debugPrivilegeError == 0 && single.workersUsed == lockpeek::kElevatedScanWorkers),
                  "verified SeDebugPrivilege uses elevated parallel scan");
            Check(single.targetIdentityAvailable, "test target identity captured across IPC");
            Check(single.provisional.empty(), "clean terminal scan does not expose historical candidates");
            constexpr wchar_t progressFault[] = L"LOCKPEEK_TEST_SCAN_FAULT";
            constexpr wchar_t progressPid[] = L"LOCKPEEK_TEST_PROGRESS_PID";
            constexpr wchar_t progressReady[] = L"LOCKPEEK_TEST_PROGRESS_READY";
            const auto progressName = basename + L"-progress-ready";
            const Handle progressEvent(CreateEventW(nullptr, TRUE, FALSE, progressName.c_str()));
            struct ClearProgressFixture {
                ~ClearProgressFixture() {
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", nullptr);
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_PID", nullptr);
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_READY", nullptr);
                }
            };
            {
                const ClearProgressFixture clear{};
                const auto retained = [&](const lockpeek::ScanResult& interrupted) {
                    bool observed = false;
                    for (const auto& hit : interrupted.provisional)
                        if (hit.pid == a.pid && hit.creation && hit.match == lockpeek::Match::FileId) observed = true;
                    return interrupted.partial && interrupted.hits.empty() && observed &&
                        !lockpeek::NoMatchingHandlesObserved(interrupted) &&
                        !lockpeek::D3SelectionFor(interrupted, 0, 1, GetCurrentProcessId()) &&
                        !lockpeek::D4ReviewSelectionFor(interrupted, 0, 1, GetCurrentProcessId(), true) &&
                        WaitForSingleObject(a.p, 0) == WAIT_TIMEOUT;
                };
                if (progressEvent.good() &&
                    SetEnvironmentVariableW(progressPid, std::to_wstring(a.pid).c_str()) &&
                    SetEnvironmentVariableW(progressReady, progressName.c_str()) &&
                    SetEnvironmentVariableW(progressFault, L"progress-exit")) {
                    const std::unique_ptr<lockpeek::ScanResult> interruptedStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
                    const auto& interrupted = *interruptedStorage;
                    Check(interrupted.win32Error == ERROR_GEN_FAILURE && retained(interrupted),
                          "actual initial owned observation survives abnormal worker exit without action authority");
                    if (SetEnvironmentVariableW(progressFault, L"progress-hang")) {
                        const std::unique_ptr<lockpeek::ScanResult> timedStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
                        const auto& timed = *timedStorage;
                        Check(timed.timeout && !timed.canceled && retained(timed) &&
                              WaitForSingleObject(progressEvent.get(), 0) == WAIT_OBJECT_0,
                              "actual initial owned observation survives watchdog after positive frame");
                        ResetEvent(progressEvent.get());
                        volatile LONG canceled = 0;
                        bool signaled = false;
                        std::thread cancel([&] {
                            signaled = WaitForSingleObject(progressEvent.get(), 15000) == WAIT_OBJECT_0;
                            InterlockedExchange(&canceled, 1);
                        });
                        const std::unique_ptr<lockpeek::ScanResult> stoppedStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, &canceled)));
                        const auto& stopped = *stoppedStorage;
                        cancel.join();
                        Check(signaled && stopped.canceled && retained(stopped),
                              "actual initial owned observation survives cancellation after positive frame");
                    } else Check(false, "set positive-frame hang fixture");
                } else Check(false, "prepare owned progress interruption fixture");
            }
            failures += M4COwnedHolderEvidenceTests(path, a.p, a.pid, single);
            constexpr wchar_t confirmFault[] = L"LOCKPEEK_TEST_SCAN_FAULT";
            if (SetEnvironmentVariableW(confirmFault, L"confirm-fail")) {
                const std::unique_ptr<lockpeek::ScanResult> failedStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
                const auto& failed = *failedStorage;
                Check(SetEnvironmentVariableW(confirmFault, nullptr) != FALSE,
                    "clear test-only confirmation failure mode");
                Check(failed.win32Error && failed.ntstatus == 0xC0000001u && failed.partial &&
                    failed.targetIdentityAvailable && failed.hits.empty() &&
                    !failed.provisional.empty() && !lockpeek::NoMatchingHandlesObserved(failed) &&
                    WaitForSingleObject(a.p, 0) == WAIT_TIMEOUT,
                    "failed fresh snapshot discards owned initial candidates without claiming release");
            } else Check(false, "set test-only confirmation failure mode");
            std::optional<lockpeek::D3Selection> reviewSelection;
            for (size_t i = 0; i < single.hits.size(); ++i)
                if (single.hits[i].pid == a.pid)
                    reviewSelection = lockpeek::D3SelectionFor(single, i, 1, GetCurrentProcessId());
            Check(reviewSelection.has_value(), "D3 capture actual owned holder selection");
            if (reviewSelection) {
                volatile LONG stopped = 1;
                Check(lockpeek::RunIsolatedD3Review(path, *reviewSelection, &stopped).status ==
                      lockpeek::D3ReviewStatus::Canceled, "D3 pre-canceled review does not launch worker");
                const auto review = lockpeek::RunIsolatedD3Review(path, *reviewSelection, nullptr);
                std::printf("D3 owned review status=%u error=%lu\n", static_cast<unsigned>(review.status), review.error);
                Check(review.status == lockpeek::D3ReviewStatus::HolderObserved ||
                      review.status == lockpeek::D3ReviewStatus::ContextUnsupported,
                      "D3 owned review observes matching holder or explicitly refuses unsupported context");
                Check(WaitForSingleObject(a.p, 0) == WAIT_TIMEOUT, "D3 review leaves owned holder alive");
                const auto disabled = lockpeek::RunConfirmedD3Close(path, *reviewSelection, Self(), GetTickCount64(), nullptr);
                const bool optedIn = lockpeek::kD3ForceUiAvailable && lockpeek::LoadPreferences().forceClose;
                Check((!optedIn ? disabled.status == lockpeek::D3ReviewStatus::ActionDenied :
                       (disabled.status == lockpeek::D3ReviewStatus::Excluded ||
                        disabled.status == lockpeek::D3ReviewStatus::ContextUnsupported ||
                        disabled.status == lockpeek::D3ReviewStatus::ProcessChanged)) &&
                      WaitForSingleObject(a.p, 0) == WAIT_TIMEOUT,
                      "D3 production executor refuses disabled opt-in or excluded own-image fixture");
                const auto preflight = lockpeek::RunIsolatedD3Preflight(path, *reviewSelection, Self(), nullptr);
                Check((preflight.status == lockpeek::D3ReviewStatus::Excluded ||
                       preflight.status == lockpeek::D3ReviewStatus::ContextUnsupported ||
                       preflight.status == lockpeek::D3ReviewStatus::ProcessChanged) &&
                      WaitForSingleObject(a.p, 0) == WAIT_TIMEOUT,
                      "D3 preflight refuses own executable or unsupported context without terminating");
                if (review.status == lockpeek::D3ReviewStatus::HolderObserved) {
                    auto stale = *reviewSelection;
                    ++stale.process.creation;
                    Check(lockpeek::RunIsolatedD3Review(path, stale, nullptr).status ==
                          lockpeek::D3ReviewStatus::ProcessChanged, "D3 refuses stale process creation identity");
                    stale = *reviewSelection;
                    ++stale.file.volume;
                    Check(lockpeek::RunIsolatedD3Review(path, stale, nullptr).status ==
                          lockpeek::D3ReviewStatus::FileChanged, "D3 refuses changed file identity");
                }
            }
            const auto probe = lockpeek::RunIsolatedDeleteProbe(path, {single.targetVolume, single.targetFileId}, nullptr);
            Check(probe.status == lockpeek::DeleteProbeStatus::SharingViolation &&
                  probe.error == ERROR_SHARING_VIOLATION, "explicit DELETE access observes non-sharing holder");
        }
        const bool second = LaunchHold(path, r2, stop, b) &&
                            WaitForSingleObject(ready2.get(), 10000) == WAIT_OBJECT_0;
        const bool both = first && second;
        Check(both, "start two deterministic file holders");
        if (both) {
            const std::unique_ptr<lockpeek::ScanResult> resultStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
            const auto& result = *resultStorage;
            DescribeScan("dual", result);
            Check(!result.win32Error && !result.timeout, "isolated native scan succeeded");
            bool foundA = false, foundB = false;
            for (const auto& hit : result.hits) {
                if (hit.pid == a.pid) foundA = true;
                if (hit.pid == b.pid) foundB = true;
            }
            Check(foundA && foundB, "detect both holding processes by PID");
            Check(!result.hits.empty(), "return structured matching evidence");
            if (hasHardlink) {
                const std::unique_ptr<lockpeek::ScanResult> alternateStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(alias, nullptr)));
                const auto& alternate = *alternateStorage;
                DescribeScan("hardlink", alternate);
                bool aliasA = false, aliasB = false;
                for (const auto& hit : alternate.hits) {
                    if (hit.pid == a.pid && hit.match == lockpeek::Match::FileId) aliasA = true;
                    if (hit.pid == b.pid && hit.match == lockpeek::Match::FileId) aliasB = true;
                }
                Check(!alternate.win32Error && !alternate.timeout && aliasA && aliasB,
                      "recognize holders through hard link by volume/file ID");
            }
        }
        Check(SetEvent(quit.get()) != FALSE, "signal both owned holders to stop");
        CheckHolderExit(a);
        CheckHolderExit(b);
    }
    const std::unique_ptr<lockpeek::ScanResult> clearedStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
    const auto& cleared = *clearedStorage;
    DescribeScan("cleared", cleared);
    Check(!cleared.win32Error && !cleared.timeout, "recheck after holders exit");
    Check(cleared.hits.empty(), "no stale holders after processes exited");
    Check(ResetEvent(quit.get()) != FALSE, "reset owned fixture stop event");
    {
        Child permissive;
        const bool launched = LaunchHold(path, r3, stop, permissive, true) &&
                              WaitForSingleObject(ready3.get(), 10000) == WAIT_OBJECT_0;
        Check(launched, "start holder that explicitly allows delete sharing");
        if (launched) {
            const std::unique_ptr<lockpeek::ScanResult> scanStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
            const auto& scan = *scanStorage;
            DescribeScan("sharing", scan);
            bool found = false;
            for (const auto& hit : scan.hits) if (hit.pid == permissive.pid) found = true;
            Check(!scan.win32Error && !scan.timeout && found,
                  "report open handles even when deletion sharing is allowed");
            const auto probe = lockpeek::RunIsolatedDeleteProbe(path, {scan.targetVolume, scan.targetFileId}, nullptr);
            Check(probe.status == lockpeek::DeleteProbeStatus::Opened && !probe.error,
                  "explicit DELETE access succeeds with permissive holder");
            auto wrong = lockpeek::TargetIdentity{scan.targetVolume, scan.targetFileId};
            ++wrong.volume;
            Check(lockpeek::RunIsolatedDeleteProbe(path, wrong, nullptr).status == lockpeek::DeleteProbeStatus::Changed,
                  "reject mismatched pinned target before DELETE access");
            Check(lockpeek::RunIsolatedDeleteProbe(path + L":stream", {scan.targetVolume, scan.targetFileId}, nullptr).status ==
                  lockpeek::DeleteProbeStatus::Unsupported, "reject alternate data stream");
            volatile LONG canceled = 1;
            Check(lockpeek::RunIsolatedDeleteProbe(path, {scan.targetVolume, scan.targetFileId}, &canceled).status ==
                  lockpeek::DeleteProbeStatus::Canceled, "pre-canceled probe does not launch worker");
        }
        Check(SetEvent(quit.get()) != FALSE, "signal permissive holder to stop");
        CheckHolderExit(permissive);
    }
    const lockpeek::TargetIdentity expected{cleared.targetVolume, cleared.targetFileId};
    {
        Handle h(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        char contents[sizeof(sentinel)]{};
        DWORD bytes = 0;
        FILETIME afterWrite{};
        Check(h.good() && ReadFile(h.get(), contents, sizeof(contents), &bytes, nullptr) &&
              bytes == sizeof(contents) && std::memcmp(contents, sentinel, sizeof(sentinel)) == 0 &&
              GetFileTime(h.get(), nullptr, nullptr, &afterWrite) &&
              CompareFileTime(&afterWrite, &originalWrite) == 0 &&
              GetFileAttributesW(path.c_str()) == originalAttributes,
              "probe preserves contents, attributes and write time and closes its DELETE handle");
    }
    if (checkAcl) {
        std::wstring afterSecurity;
        Check(recordedSecurity && ReadFixtureSecurity(path, afterSecurity) &&
            afterSecurity == originalSecurity, "probe preserves fixture owner, group and DACL");
    }
    const auto saved = path + L"-original";
    if (MoveFileW(path.c_str(), saved.c_str())) {
        bool replacement = false;
        {
            Handle h(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            replacement = h.good();
        }
        Check(replacement, "create distinct replacement while original file remains alive");
        if (replacement) {
            Check(lockpeek::RunIsolatedDeleteProbe(path, expected, nullptr).status == lockpeek::DeleteProbeStatus::Changed,
                  "refuse real replacement of previously selected file");
            Check(DeleteFileW(path.c_str()) != FALSE, "remove own replacement");
        }
        const bool restored = RestoreMovedFixture(path, saved);
        Check(restored, "restore own original fixture");
        if (!restored) {
            if (hasHardlink) Check(DeleteFileW(alias.c_str()) != FALSE, "clean up owned hard link after failed restore");
            Check(DeleteFileW(saved.c_str()) != FALSE, "clean up moved owned original after failed restore");
            return;
        }
    } else Check(false, "rename original disposable fixture for replacement test");
    const auto symlink = path + L"-symlink";
    if (CreateSymbolicLinkW(symlink.c_str(), path.c_str(), 2) ||
        CreateSymbolicLinkW(symlink.c_str(), path.c_str(), 0)) {
        Check(lockpeek::RunIsolatedDeleteProbe(symlink, expected, nullptr).status == lockpeek::DeleteProbeStatus::Unsupported,
              "refuse reparse target even with matching underlying identity");
        Check(DeleteFileW(symlink.c_str()) != FALSE, "remove own symbolic link");
    } else std::puts("SKIP: symbolic-link fixture not authorized on this Windows token");
    Check(lockpeek::RunIsolatedDeleteProbe(path.substr(0, path.find_last_of(L'\\')), expected, nullptr).status ==
          lockpeek::DeleteProbeStatus::Unsupported, "refuse directory target");
    DeleteDeniedFixture(path);
    DeleteProbeFaultTests(path, expected);
    ScanWireFaultTests(path);
    if (hasHardlink) Check(DeleteFileW(alias.c_str()) != FALSE, "clean up test hard link");
    Check(DeleteFileW(path.c_str()) != FALSE, "clean up temporary test file");
    Check(lockpeek::RunIsolatedDeleteProbe(path, {cleared.targetVolume, cleared.targetFileId}, nullptr).status ==
          lockpeek::DeleteProbeStatus::Missing, "missing path is not a deletion-sharing conclusion");
    const std::unique_ptr<lockpeek::ScanResult> absentStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, nullptr)));
    const auto& absent = *absentStorage;
    Check(absent.win32Error == ERROR_FILE_NOT_FOUND || absent.win32Error == ERROR_PATH_NOT_FOUND,
          "missing file reports precise error");
    volatile LONG alreadyCanceled = 1;
    const std::unique_ptr<lockpeek::ScanResult> canceledStorage(new lockpeek::ScanResult(lockpeek::RunIsolatedScan(path, &alreadyCanceled)));
    const auto& canceled = *canceledStorage;
    Check(canceled.canceled && canceled.partial && canceled.hits.empty(),
          "canceled scan does not start or publish stale results");
}

bool ClientRectOnScreen(HWND window, RECT& rect) {
    if (!GetClientRect(window, &rect)) return false;
    POINT points[2] = {{rect.left, rect.top}, {rect.right, rect.bottom}};
    if (!MapWindowPoints(window, nullptr, points, 2)) {
        // A zero return is also valid when no coordinate offset is needed.
        // Validate the mapped rectangle instead of trusting that return code.
    }
    rect = {points[0].x, points[0].y, points[1].x, points[1].y};
    return rect.right > rect.left && rect.bottom > rect.top;
}
bool ChildRect(HWND window, int id, RECT& rect) {
    HWND child = GetDlgItem(window, id);
    return child && IsWindowVisible(child) && GetWindowRect(child, &rect);
}
bool LayoutAtCurrentSize(HWND window, const char* label) {
    RECT client{}, choose{}, scan{}, wait{}, copy{}, probe{}, admin{}, list{}, summary{}, details{}, file{}, mode{};
    const bool found = ClientRectOnScreen(window, client) &&
        ChildRect(window, 101, choose) && ChildRect(window, 102, scan) &&
        ChildRect(window, 103, wait) && ChildRect(window, 104, copy) &&
        ChildRect(window, 112, probe) && ChildRect(window, 105, admin) && ChildRect(window, 106, summary) &&
        ChildRect(window, 107, details) && ChildRect(window, 108, list) &&
        ChildRect(window, 109, file) && ChildRect(window, 110, mode);
    Check(found, label);
    if (!found) return false;
    Check(choose.left >= client.left && choose.right <= client.right &&
          choose.top >= client.top && choose.bottom <= client.bottom &&
          admin.left >= client.left && admin.right <= client.right &&
          admin.bottom <= client.bottom, "GUI controls remain within client bounds");
    Check(file.left >= client.left && file.right < choose.left && file.top >= choose.top &&
          file.bottom <= choose.bottom && mode.right <= client.right && mode.bottom < file.top,
          "GUI file field and mode badge fit above the results");
    const HWND folderPick = GetDlgItem(window, 113);
    Check(folderPick != nullptr, "GUI folder chooser control exists");
    if (folderPick && IsWindowVisible(folderPick)) {
        RECT folder{};
        Check(ChildRect(window, 113, folder) && choose.right < folder.left &&
            folder.right <= client.right && folder.top == choose.top && folder.bottom == choose.bottom &&
            (GetWindowLongPtrW(folderPick, GWL_STYLE) & WS_TABSTOP) != 0,
            "GUI folder chooser is keyboard accessible and fits beside file chooser");
    }
    Check(scan.top == wait.top && wait.top == copy.top && copy.top == probe.top && probe.top == admin.top &&
          scan.right < wait.left && wait.right < copy.left && copy.right < probe.left && probe.right < admin.left,
          "GUI action buttons align and do not overlap");
    Check(list.top >= client.top && list.bottom < summary.top &&
          list.bottom - list.top >= 80 && list.right <= client.right,
          "GUI process list remains readable above the status panel");
    Check(summary.top >= list.bottom && summary.bottom <= details.top &&
          details.bottom < scan.top && summary.right <= client.right,
          "GUI summary and details do not overlap action buttons");
    return true;
}
struct SettingsSearch { HWND owner; DWORD pid; HWND dialog; };
BOOL CALLBACK FindSettingsDialog(HWND window, LPARAM data) {
    auto* search = reinterpret_cast<SettingsSearch*>(data);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != search->pid || GetWindow(window, GW_OWNER) != search->owner) return TRUE;
    if (!GetDlgItem(window, 311) || !GetDlgItem(window, 313) ||
        !GetDlgItem(window, 319) || !GetDlgItem(window, IDCANCEL)) return TRUE;
    search->dialog = window;
    return FALSE;
}
BOOL CALLBACK FindAboutDialog(HWND window, LPARAM data) {
    auto* search = reinterpret_cast<SettingsSearch*>(data);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != search->pid || !IsWindowVisible(window) ||
        !GetDlgItem(window, 324) || !GetDlgItem(window, IDOK)) return TRUE;
    // Windows may normalize the owner of nested dialogs to the root window.
    const HWND owner = GetWindow(window, GW_OWNER);
    if (owner != search->owner && owner != GetAncestor(search->owner, GA_ROOTOWNER))
        return TRUE;
    search->dialog = window;
    return FALSE;
}
void AboutDialogSmoke(HWND settings, DWORD pid) {
    HWND button = GetDlgItem(settings, 323);
    Check(button && IsWindowEnabled(button) && IsWindowVisible(button) &&
        (GetWindowLongPtrW(button, GWL_STYLE) & WS_TABSTOP),
        "read-only About/help is available and keyboard accessible");
    if (!button || !IsWindowEnabled(button)) return;
    if (!PostMessageW(settings, WM_COMMAND, MAKEWPARAM(323, BN_CLICKED), reinterpret_cast<LPARAM>(button))) {
        Check(false, "About/help command can be posted"); return;
    }
    SettingsSearch search{settings, pid, nullptr};
    for (int attempt = 0; attempt < 80; ++attempt) {
        EnumWindows(FindAboutDialog, reinterpret_cast<LPARAM>(&search));
        if (search.dialog) break;
        Sleep(50);
    }
    Check(search.dialog != nullptr && !IsWindowEnabled(settings), "native About/help modal opens");
    if (!search.dialog) return;
    const HWND field = GetDlgItem(search.dialog, 324);
    Check(field && (GetWindowLongPtrW(field, GWL_STYLE) & (ES_READONLY | ES_MULTILINE | WS_VSCROLL)) ==
        (ES_READONLY | ES_MULTILINE | WS_VSCROLL), "About/help text is read-only and scrollable");
    wchar_t content[4096]{};
    DWORD_PTR count = 0;
    Check(field && SendMessageTimeoutW(field, WM_GETTEXT, std::size(content),
        reinterpret_cast<LPARAM>(content), SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &count) &&
        count > 100 && std::wstring(content).find(L"LockPeek " LOCKPEEK_VERSION_WIDE) == 0,
        "About/help contains current version and substantive guidance");
    DWORD_PTR selection = 0;
    Check(field && SendMessageTimeoutW(field, EM_GETSEL, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &selection) &&
          LOWORD(selection) == HIWORD(selection), "About/help does not initially select its entire text");
    PostMessageW(search.dialog, WM_CLOSE, 0, 0);
    for (int attempt = 0; attempt < 80 && (IsWindow(search.dialog) || !IsWindowEnabled(settings)); ++attempt) Sleep(50);
    Check(!IsWindow(search.dialog) && IsWindowEnabled(settings), "About/help closes and restores settings");
}
void SettingsDialogSmoke(HWND owner, HWND button) {
    if (!button) return;
    if (!PostMessageW(owner, WM_COMMAND, MAKEWPARAM(111, BN_CLICKED), reinterpret_cast<LPARAM>(button))) {
        Check(false, "settings command can be posted"); return;
    }
    SettingsSearch search{owner, 0, nullptr};
    GetWindowThreadProcessId(owner, &search.pid);
    for (int attempt = 0; attempt < 80; ++attempt) {
        EnumWindows(FindSettingsDialog, reinterpret_cast<LPARAM>(&search));
        if (search.dialog && IsWindowVisible(search.dialog)) break;
        search.dialog = nullptr;
        Sleep(50);
    }
    Check(search.dialog != nullptr, "native modal settings dialog opens");
    if (!search.dialog) return;
    const HWND force = GetDlgItem(search.dialog, 325);
    DWORD_PTR forceState = BST_CHECKED;
    const bool forceAvailable = lockpeek::kD3ForceUiAvailable &&
        lockpeek::QueryTokenMode().mode == lockpeek::TokenMode::Ordinary;
    const bool forceChecked = lockpeek::kD3ForceUiAvailable && lockpeek::LoadPreferences().forceClose;
    Check(force && (IsWindowEnabled(force) != FALSE) == forceAvailable &&
          SendMessageTimeoutW(force, BM_GETCHECK, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &forceState) &&
          forceState == (forceChecked ? BST_CHECKED : BST_UNCHECKED),
          "native D3 option respects ordinary context and saved default-off opt-in");
    for (const int id : {311, 313}) {
        DWORD_PTR count = 0;
        const HWND combo = GetDlgItem(search.dialog, id);
        Check(combo && SendMessageTimeoutW(combo, CB_GETCOUNT, 0, 0,
            SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &count) && count == 3,
            "settings dropdown has three choices");
    }
    HANDLE raw = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) {
        Handle token(raw);
        TOKEN_ELEVATION elevation{};
        DWORD bytes = 0;
        if (GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &bytes) &&
            elevation.TokenIsElevated) {
            Check(!IsWindowEnabled(GetDlgItem(search.dialog, 311)) &&
                  !IsWindowEnabled(GetDlgItem(search.dialog, 313)) &&
                  !IsWindowEnabled(GetDlgItem(search.dialog, 316)) &&
                  !IsWindowEnabled(GetDlgItem(search.dialog, 317)) &&
                  !IsWindowEnabled(GetDlgItem(search.dialog, 319)) &&
                  !IsWindowEnabled(GetDlgItem(search.dialog, 322)) &&
                  !IsWindowEnabled(GetDlgItem(search.dialog, IDOK)),
                  "elevated settings disables all persistent mutations");
        }
    }
    AboutDialogSmoke(search.dialog, search.pid);
    // Cancel only: this hosted smoke never modifies the caller's registry.
    PostMessageW(search.dialog, WM_CLOSE, 0, 0);
    for (int attempt = 0; attempt < 80 && IsWindow(search.dialog); ++attempt) Sleep(50);
    Check(!IsWindow(search.dialog) && IsWindowEnabled(owner), "cancel closes settings and restores main window");
}

void GuiLayoutSmoke(HWND window) {
    RECT original{};
    if (!GetWindowRect(window, &original)) {
        Check(false, "GUI window rectangle available");
        return;
    }
    wchar_t caption[128]{};
    GetWindowTextW(window, caption, static_cast<int>(std::size(caption)));
    Check(std::wstring(caption) == L"LockPeek " LOCKPEEK_VERSION_WIDE, "GUI caption includes numeric application version");
    const HWND file = GetDlgItem(window, 109);
    const HWND list = GetDlgItem(window, 108);
    wchar_t className[64]{};
    if (file) GetClassNameW(file, className, static_cast<int>(std::size(className)));
    Check(file && _wcsicmp(className, L"Edit") == 0 &&
          (GetWindowLongPtrW(file, GWL_STYLE) & ES_READONLY),
          "GUI file field remains a native read-only edit");
    className[0] = L'\0';
    if (list) GetClassNameW(list, className, static_cast<int>(std::size(className)));
    Check(list && _wcsicmp(className, L"SysListView32") == 0 &&
          (GetWindowLongPtrW(list, GWL_STYLE) & LVS_TYPEMASK) == LVS_REPORT,
          "GUI results remain a native report list");
    for (int id = 101; id <= 105; ++id) {
        const HWND button = GetDlgItem(window, id);
        Check(button && (GetWindowLongPtrW(button, GWL_STYLE) & BS_TYPEMASK) == BS_OWNERDRAW &&
              (GetWindowLongPtrW(button, GWL_STYLE) & WS_TABSTOP),
              "GUI action button retains native keyboard access and shared visual style");
    }
    const HWND probe = GetDlgItem(window, 112);
    Check(probe && (GetWindowLongPtrW(probe, GWL_STYLE) & WS_TABSTOP) &&
          (GetWindowLongPtrW(probe, GWL_STYLE) & BS_TYPEMASK) == BS_OWNERDRAW,
          "explicit probe action is keyboard accessible");
    Check(probe && !IsWindowEnabled(probe), "empty window has no enabled DELETE-access action");
    const HWND settings = GetDlgItem(window, 111);
    Check(settings && IsWindowEnabled(settings) &&
          (GetWindowLongPtrW(settings, GWL_STYLE) & WS_TABSTOP),
          "GUI settings button is available and keyboard accessible");
    RECT settingRect{}, modeRect{};
    Check(ChildRect(window, 111, settingRect) && ChildRect(window, 110, modeRect) &&
          settingRect.right <= modeRect.left, "settings button fits before mode badge");
    LayoutAtCurrentSize(window, "GUI layout controls visible at default size");
    // Force the small-window layout and check the same geometry. The main
    // process applies its own DPI-aware minimum bounds through WM_GETMINMAXINFO.
    if (SetWindowPos(window, nullptr, 0, 0, 740, 480,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)) {
        Sleep(250);
        LayoutAtCurrentSize(window, "GUI controls visible after minimizing window dimensions");
        SetWindowPos(window, nullptr, 0, 0,
                     original.right - original.left, original.bottom - original.top,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    } else {
        Check(false, "GUI minimum-size resize accepted");
    }
    SettingsDialogSmoke(window, settings);
}

bool LaunchApp(const std::wstring& exe, const std::wstring& args, Child& child) {
    std::wstring command = lockpeek::QuoteArgument(exe);
    if (!args.empty()) command += L" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &si, &pi)) return false;
    child.p = pi.hProcess;
    child.t = pi.hThread;
    child.pid = pi.dwProcessId;
    return true;
}
void CheckIntegrationLockChild(const wchar_t* mode, const char* label) {
    Child child;
    DWORD code = 0;
    Check(LaunchApp(Self(), mode, child) && WaitForSingleObject(child.p, 5000) == WAIT_OBJECT_0 &&
          GetExitCodeProcess(child.p, &code) && code == 0, label);
}
void IntegrationLockProcessTests() {
    {
        const lockpeek::IntegrationLock owner;
        Check(owner.error() == ERROR_SUCCESS, "parent acquires per-user integration mutex");
        if (owner.error() == ERROR_SUCCESS)
            CheckIntegrationLockChild(L"--integration-lock-busy",
                "independent cooperating process rejects concurrent integration write");
    }
    CheckIntegrationLockChild(L"--integration-lock-free",
        "independent process acquires integration mutex after parent releases it");
}
struct WindowSearch { DWORD pid; HWND window; };
BOOL CALLBACK FindAppWindow(HWND window, LPARAM data) {
    auto* search = reinterpret_cast<WindowSearch*>(data);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != search->pid) return TRUE;
    wchar_t type[64]{};
    GetClassNameW(window, type, static_cast<int>(std::size(type)));
    if (std::wcscmp(type, L"LockPeekMainWindow") != 0) return TRUE;
    search->window = window;
    return FALSE;
}
HWND AwaitAppWindow(const Child& child) {
    for (int attempt = 0; attempt < 100; ++attempt) {
        if (WaitForSingleObject(child.p, 0) != WAIT_TIMEOUT) return nullptr;
        WindowSearch search{child.pid, nullptr};
        EnumWindows(FindAppWindow, reinterpret_cast<LPARAM>(&search));
        if (search.window && GetDlgItem(search.window, 109)) return search.window;
        Sleep(50);
    }
    return nullptr;
}
bool AwaitVisibility(HWND window, bool visible) {
    for (int attempt = 0; attempt < 60; ++attempt) {
        if (!IsWindow(window)) return false;
        if ((IsWindowVisible(window) != FALSE) == visible) return true;
        Sleep(50);
    }
    return false;
}
void StopOwnedApp(Child& child, HWND window, UINT message, WPARAM w = 0) {
    if (window) PostMessageW(window, message, w, 0);
    if (WaitForSingleObject(child.p, 8000) != WAIT_OBJECT_0) {
        Check(false, "owned app exits on close/session end");
        // Test cleanup is restricted to the child created by this test.
        TerminateProcess(child.p, 10);
        WaitForSingleObject(child.p, 5000);
    }
}
struct ProcessDialogSearch {
    DWORD pid;
    HWND owner;
    HWND dialog = nullptr;
};
BOOL CALLBACK FindProcessDialog(HWND window, LPARAM parameter) {
    auto& search = *reinterpret_cast<ProcessDialogSearch*>(parameter);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != search.pid || GetWindow(window, GW_OWNER) != search.owner ||
        !IsWindowVisible(window) || !GetDlgItem(window, 324)) return TRUE;
    search.dialog = window;
    return FALSE;
}
std::wstring ReadControlText(HWND control) {
    wchar_t text[2048]{};
    DWORD_PTR count = 0;
    if (!control || !SendMessageTimeoutW(control, WM_GETTEXT, std::size(text), reinterpret_cast<LPARAM>(text),
                                         SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &count)) return {};
    return text;
}
bool ClickOwnedButton(HWND window, int id) {
    const HWND button = GetDlgItem(window, id);
    DWORD_PTR ignored = 0;
    return button && IsWindowEnabled(button) &&
           SendMessageTimeoutW(window, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(button),
                               SMTO_ABORTIFHUNG | SMTO_BLOCK, 2000, &ignored) != 0;
}
bool AwaitEnabled(HWND control) {
    for (int attempt = 0; control && attempt < 300; ++attempt) {
        if (IsWindowEnabled(control)) return true;
        Sleep(100);
    }
    return false;
}
void DeleteProbeGuiSmoke(HWND window) {
    const HWND probe = GetDlgItem(window, 112);
    const HWND retry = GetDlgItem(window, 102);
    const HWND summary = GetDlgItem(window, 106);
    const HWND details = GetDlgItem(window, 107);
    Check(AwaitEnabled(probe), "completed scan enables explicit DELETE-access check");
    if (!probe || !IsWindowEnabled(probe)) return;
    Check(ReadControlText(summary).find(L"DELETE") == std::wstring::npos &&
          ReadControlText(details).find(L"DELETE") == std::wstring::npos,
          "ordinary scan does not display a requested DELETE-access observation");
    if (ClickOwnedButton(window, 103)) {
        Check(!IsWindowEnabled(probe), "waiting disables explicit DELETE-access check");
        Check(ClickOwnedButton(window, 103), "stop waiting in owned test window");
        Check(AwaitEnabled(retry), "normal scan finishes after stopping waiting");
        Check(ClickOwnedButton(window, 102), "re-scan own file after canceled waiting");
        Check(AwaitEnabled(probe), "completed re-scan enables explicit probe");
    } else Check(false, "start waiting in owned test window");
    if (!ClickOwnedButton(window, 112)) { Check(false, "invoke explicit DELETE-access action"); return; }
    Check(AwaitEnabled(probe), "explicit DELETE-access worker completes");
    const auto title = ReadControlText(summary);
    const auto result = ReadControlText(details);
    Check(title.find(L"DELETE") != std::wstring::npos &&
          (result.find(L"open succeeded for the verified file") != std::wstring::npos ||
           result.find(L"удалось для проверенного файла") != std::wstring::npos) &&
          (result.find(L"No deletion or rename guarantee") != std::wstring::npos ||
           result.find(L"не гарантировано") != std::wstring::npos),
          "real GUI probe presents verified open and no-deletion guarantee");
    Check(ClickOwnedButton(window, 102), "normal re-scan after explicit probe");
    Check(AwaitEnabled(probe), "normal re-scan finishes without implicit probe");
    Check(ReadControlText(summary).find(L"DELETE") == std::wstring::npos,
          "ordinary re-scan clears recorded DELETE-access observation");
}
void ProcessDetailsSmoke(HWND window, DWORD appPid, bool probe = true) {
    const HWND list = GetDlgItem(window, 108);
    const HWND retry = GetDlgItem(window, 102);
    DWORD_PTR count = 0;
    bool ready = false;
    for (int attempt = 0; list && retry && attempt < 300; ++attempt) {
        if (IsWindowEnabled(retry) &&
            SendMessageTimeoutW(list, LVM_GETITEMCOUNT, 0, 0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK, 500, &count) && count > 0) {
            ready = true;
            break;
        }
        Sleep(100);
    }
    Check(ready, "file invocation displays own test-file holder after completed scan");
    if (!ready) return;
    Check(count <= lockpeek::kMaxHits, "GUI result row count is bounded");
    if (count > lockpeek::kMaxHits) return;
    const std::wstring expectedPid = L"\r\nPID " + std::to_wstring(GetCurrentProcessId()) + L"\r\n";
    bool foundExpected = false;
    // WM_GETTEXT is system-marshaled; do not send foreign LVM_GETITEMTEXT
    // pointers or allocate memory in the application process.
    for (DWORD_PTR expectedRow = 0; expectedRow < count; ++expectedRow) {
        DWORD_PTR ignored = 0, selected = 0;
        const bool key = SendMessageTimeoutW(list, WM_KEYDOWN, expectedRow ? VK_DOWN : VK_HOME, 0,
            SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &ignored) != 0;
        const bool row = key && SendMessageTimeoutW(list, LVM_GETNEXTITEM, static_cast<WPARAM>(-1),
            LVNI_SELECTED, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &selected) &&
            selected == expectedRow;
        Check(row, "native list keyboard selects expected process row");
        if (!row) return;
        const bool opened = PostMessageW(list, WM_KEYDOWN, VK_RETURN, 0) != FALSE;
        ProcessDialogSearch search{appPid, window};
        for (int i = 0; opened && !search.dialog && i < 80; ++i) {
            EnumWindows(FindProcessDialog, reinterpret_cast<LPARAM>(&search));
            if (!search.dialog) Sleep(50);
        }
        Check(search.dialog != nullptr, "Enter opens read-only process details");
        if (!search.dialog) return;
        const HWND field = GetDlgItem(search.dialog, 324);
        wchar_t text[4096]{};
        DWORD_PTR copied = 0;
        const bool read = field && SendMessageTimeoutW(field, WM_GETTEXT, std::size(text),
            reinterpret_cast<LPARAM>(text), SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &copied) && copied > 0;
        const std::wstring detail(text);
        const bool evidence = read && (GetWindowLongPtrW(field, GWL_STYLE) & ES_READONLY) &&
              detail.find(L"PID ") != std::wstring::npos &&
              (detail.find(L"not a live process query") != std::wstring::npos ||
               detail.find(L"не текущий запрос к процессу") != std::wstring::npos);
        Check(evidence, "process dialog contains read-only snapshot evidence and caveat");
        Check(read && (detail.find(L"What you can do:") != std::wstring::npos ||
                       detail.find(L"Что можно сделать:") != std::wstring::npos) &&
                      (detail.find(L"Missing service information") != std::wstring::npos ||
                       detail.find(L"Отсутствие сведений о службах") != std::wstring::npos),
              "process dialog displays manual-close guidance and service uncertainty");
        foundExpected = evidence && detail.find(expectedPid) != std::wstring::npos;
        PostMessageW(search.dialog, WM_CLOSE, 0, 0);
        for (int i = 0; i < 80 && (IsWindow(search.dialog) || !IsWindowEnabled(window)); ++i) Sleep(50);
        const bool closed = !IsWindow(search.dialog) && IsWindowEnabled(window);
        Check(closed, "process details closes and restores owner");
        if (!closed) return;
        if (foundExpected) break;
    }
    Check(foundExpected, "process details identifies exact PID of own disposable test-file holder");
    if (foundExpected && probe) DeleteProbeGuiSmoke(window);
}
struct GuiResources { DWORD handles = 0, gdi = 0, user = 0; };
bool SampleGuiResources(const Child& child, HWND window, GuiResources& sample) {
    DWORD pid = 0;
    if (WaitForSingleObject(child.p, 0) != WAIT_TIMEOUT ||
        !GetWindowThreadProcessId(window, &pid) || pid != child.pid ||
        !GetProcessHandleCount(child.p, &sample.handles)) return false;
    sample.gdi = GetGuiResources(child.p, GR_GDIOBJECTS);
    sample.user = GetGuiResources(child.p, GR_USEROBJECTS);
    return sample.handles && sample.gdi && sample.user;
}
bool OwnsLiveGui(const Child& child, HWND window) {
    DWORD pid = 0;
    return WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT &&
        GetWindowThreadProcessId(window, &pid) && pid == child.pid;
}
bool RecheckOwnedFile(HWND window, const Child& child) {
    if (!OwnsLiveGui(child, window)) return false;
    const HWND retry = GetDlgItem(window, 102);
    const HWND list = GetDlgItem(window, 108);
    DWORD_PTR rows = 0;
    return AwaitEnabled(retry) && OwnsLiveGui(child, window) &&
        ClickOwnedButton(window, 102) && AwaitEnabled(retry) &&
        OwnsLiveGui(child, window) && list &&
        SendMessageTimeoutW(list, LVM_GETITEMCOUNT, 0, 0,
            SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &rows) && rows > 0;
}
bool SnapshotOwnedGui(const Child& child, bool live, DWORD& threads, DWORD& childEntries);
bool ReportOwnedGuiHandleTypes(HWND window, const Child& child, const char* label, unsigned scans);
bool ReportOwnedGuiThreadCount(HWND window, const Child& child, const char* stage,
                               unsigned scans, DWORD observed);

// Diagnostic-only observations of the retained test child. They never turn a
// failed resource bound into a pass or select a different baseline.
void ReportShortGuiResources(HWND window, const Child& child, const char* stage, unsigned scans) {
    GuiResources sample{};
    DWORD threads = 0, children = 0;
    if (!SampleGuiResources(child, window, sample) ||
        !SnapshotOwnedGui(child, true, threads, children)) {
        std::printf("RESOURCE diagnostic unavailable stage=%s scans=%u\n", stage, scans);
        return;
    }
    std::printf("RESOURCE diagnostic stage=%s scans=%u handles=%lu GDI=%lu USER=%lu threads=%lu child_entries=%lu\n",
        stage, scans, sample.handles, sample.gdi, sample.user, threads, children);
    ReportOwnedGuiHandleTypes(window, child, stage, scans);
    ReportOwnedGuiThreadCount(window, child, stage, scans, threads);
    std::fflush(stdout);
}
void GuiResourceGrowthSmoke(HWND window, const Child& child) {
    // Let pending native UI initialization/cleanup after the details and
    // DELETE-access smoke settle before the fixed scan warmup. No scans in
    // this control interval; the baseline is never reset during measurement.
    GuiResources beforeIdle{}, afterIdle{};
    const bool idleStart = SampleGuiResources(child, window, beforeIdle);
    Check(idleStart, "owned GUI pre-warmup idle control starts");
    if (!idleStart) return;
    ReportShortGuiResources(window, child, "short-prewarmup-idle-start", 0);
    Sleep(3000);
    const bool idleEnd = SampleGuiResources(child, window, afterIdle);
    Check(idleEnd, "owned GUI pre-warmup idle control completes");
    if (!idleEnd) return;
    ReportShortGuiResources(window, child, "short-prewarmup-idle-end", 0);
    std::printf("RESOURCE no-scan idle control: handles=%lu->%lu GDI=%lu->%lu USER=%lu->%lu\n",
        beforeIdle.handles, afterIdle.handles, beforeIdle.gdi, afterIdle.gdi,
        beforeIdle.user, afterIdle.user);
    const auto scan = [&]() { return RecheckOwnedFile(window, child); };
    GuiResources baseline{};
    bool warmed = true;
    for (unsigned i = 0; i < 2; ++i) {
        if (!scan()) { warmed = false; break; }
    }
    warmed = warmed && SampleGuiResources(child, window, baseline);
    Check(warmed, "owned GUI resource baseline after two warmup scans");
    if (!warmed) return;
    std::printf("RESOURCE baseline: handles=%lu GDI=%lu USER=%lu\n",
        baseline.handles, baseline.gdi, baseline.user);
    ReportShortGuiResources(window, child, "short-baseline", 0);
    bool bounded = true;
    for (unsigned i = 1; i <= 8; ++i) {
        GuiResources sample{};
        const bool ok = scan() && SampleGuiResources(child, window, sample);
        Check(ok, "owned GUI repeated scan completes with resource sample");
        if (!ok) return;
        std::printf("RESOURCE scan %u: handles=%lu GDI=%lu USER=%lu\n",
            i, sample.handles, sample.gdi, sample.user);
        const bool within =
            static_cast<unsigned long long>(sample.handles) <= baseline.handles + 2ULL &&
            static_cast<unsigned long long>(sample.gdi) <= baseline.gdi + 2ULL &&
            static_cast<unsigned long long>(sample.user) <= baseline.user + 2ULL;
        if (bounded && !within)
            ReportShortGuiResources(window, child, "short-first-crossing", i);
        bounded = bounded && within;
    }
    Check(bounded, "owned GUI kernel/GDI/USER resource growth stays within two objects");
    if (!bounded) {
        ReportShortGuiResources(window, child, "short-final", 8);
        Sleep(1000);
        ReportShortGuiResources(window, child, "short-idle1", 8);
        Sleep(9000);
        ReportShortGuiResources(window, child, "short-idle10", 8);
    }
}
enum class ResourceSoak { None, Smoke, Sustained, FailureFixture };
struct GuiSoakSample {
    GuiResources gui{};
    SIZE_T privateBytes = 0, workingSet = 0;
    DWORD threads = 0, childEntries = 0;
    ULONGLONG cpuTicks = 0;
};
bool SnapshotOwnedGui(const Child& child, bool live, DWORD& threads, DWORD& childEntries) {
    if (GetProcessId(child.p) != child.pid ||
        WaitForSingleObject(child.p, 0) != (live ? WAIT_TIMEOUT : WAIT_OBJECT_0)) return false;
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!snapshot.good() || !Process32FirstW(snapshot.get(), &entry)) return false;
    bool found = false;
    threads = childEntries = 0;
    do {
        if (entry.th32ProcessID == child.pid) {
            found = true;
            threads = entry.cntThreads;
        } else if (entry.th32ParentProcessID == child.pid) {
            ++childEntries;
        }
    } while (Process32NextW(snapshot.get(), &entry));
    return GetLastError() == ERROR_NO_MORE_FILES && (!live || (found && threads != 0));
}
bool AwaitNoGuiChildren(const Child& child, bool live, DWORD& threads, DWORD& childEntries) {
    const ULONGLONG start = GetTickCount64();
    do {
        if (!SnapshotOwnedGui(child, live, threads, childEntries)) return false;
        if (!childEntries) return true;
        Sleep(100);
    } while (GetTickCount64() - start < 10000ULL);
    return false;
}
ULONGLONG FileTimeTicks(FILETIME time) {
    return (static_cast<ULONGLONG>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}
bool SampleGuiSoak(HWND window, const Child& child, GuiSoakSample& sample) {
    if (!AwaitNoGuiChildren(child, true, sample.threads, sample.childEntries) ||
        !SampleGuiResources(child, window, sample.gui)) return false;
    PROCESS_MEMORY_COUNTERS_EX memory{};
    memory.cb = sizeof(memory);
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessMemoryInfo(child.p, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)) ||
        !GetProcessTimes(child.p, &creation, &exit, &kernel, &user) ||
        !OwnsLiveGui(child, window)) return false;
    sample.privateBytes = memory.PrivateUsage;
    sample.workingSet = memory.WorkingSetSize;
    sample.cpuTicks = FileTimeTicks(kernel) + FileTimeTicks(user);
    return sample.privateBytes != 0 && sample.workingSet != 0;
}
void PrintGuiSoakSample(const char* label, unsigned scans, ULONGLONG elapsed, const GuiSoakSample& sample) {
    std::printf("SOAK %s scans=%u elapsed_ms=%llu handles=%lu GDI=%lu USER=%lu threads=%lu child_entries=%lu private=%llu working_set=%llu cpu_100ns=%llu\n",
        label, scans, static_cast<unsigned long long>(elapsed),
        sample.gui.handles, sample.gui.gdi, sample.gui.user, sample.threads, sample.childEntries,
        static_cast<unsigned long long>(sample.privateBytes),
        static_cast<unsigned long long>(sample.workingSet),
        static_cast<unsigned long long>(sample.cpuTicks));
    std::fflush(stdout);
}
bool ReportHandleTypes(HANDLE process, const char* label, unsigned scans) {
    HPSS snapshot = nullptr;
    const auto flags = static_cast<PSS_CAPTURE_FLAGS>(
        PSS_CAPTURE_HANDLES | PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION);
    DWORD error = PssCaptureSnapshot(process, flags, 0, &snapshot);
    if (error != ERROR_SUCCESS) {
        std::printf("SOAK handle-types unavailable stage=%s scans=%u capture_error=%lu\n", label, scans, error);
        return false;
    }
    HPSSWALK marker = nullptr;
    std::array<size_t, 7> counts{};
    error = PssWalkMarkerCreate(nullptr, &marker);
    if (error == ERROR_SUCCESS) {
        for (;;) {
            PSS_HANDLE_ENTRY entry{};
            error = PssWalkSnapshot(snapshot, PSS_WALK_HANDLES, marker, &entry, sizeof(entry));
            if (error != ERROR_SUCCESS) break;
            const size_t type = (entry.Flags & PSS_HANDLE_HAVE_TYPE) ?
                static_cast<size_t>(entry.ObjectType) : 0;
            ++counts[type < counts.size() ? type : 0];
        }
        const DWORD markerError = PssWalkMarkerFree(marker);
        if (error == ERROR_NO_MORE_ITEMS) error = markerError;
    }
    const DWORD freeError = PssFreeSnapshot(GetCurrentProcess(), snapshot);
    if (error != ERROR_SUCCESS || freeError != ERROR_SUCCESS) {
        std::printf("SOAK handle-types unavailable stage=%s scans=%u walk_error=%lu free_error=%lu\n",
            label, scans, error, freeError);
        return false;
    }
    std::printf("SOAK handle-types stage=%s scans=%u unknown=%zu process=%zu thread=%zu mutex=%zu event=%zu section=%zu semaphore=%zu\n",
        label, scans, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]);
    std::fflush(stdout);
    return counts[1] || counts[2] || counts[3] || counts[4] || counts[5] || counts[6];
}
bool ReportOwnedGuiHandleTypes(HWND window, const Child& child, const char* label, unsigned scans) {
    return OwnsLiveGui(child, window) && ReportHandleTypes(child.p, label, scans) && OwnsLiveGui(child, window);
}

struct ThreadObservation {
    DWORD id = 0;
    ULONGLONG creation = 0;
    uintptr_t start = 0;
};
struct ThreadObservations {
    std::array<ThreadObservation, 128> entries{};
    size_t count = 0;
    bool valid = false;
};
bool AddThreadObservation(ThreadObservations& observations, ThreadObservation entry) {
    if (!entry.id || !entry.creation || observations.count >= observations.entries.size()) return false;
    for (size_t i = 0; i < observations.count; ++i)
        if (observations.entries[i].id == entry.id) return false;
    observations.entries[observations.count++] = entry;
    return true;
}
bool HasThreadObservation(const ThreadObservations& observations, const ThreadObservation& entry) {
    for (size_t i = 0; i < observations.count; ++i)
        if (observations.entries[i].id == entry.id &&
            observations.entries[i].creation == entry.creation) return true;
    return false;
}
struct ThreadChanges {
    size_t retained = 0, added = 0, absent = 0, addedStartGroups = 0, unknownStarts = 0;
};
ThreadChanges CompareThreadObservations(const ThreadObservations& before,
                                        const ThreadObservations& after) {
    ThreadChanges result{};
    for (size_t i = 0; i < before.count; ++i)
        if (!HasThreadObservation(after, before.entries[i])) ++result.absent;
    for (size_t i = 0; i < after.count; ++i) {
        const auto& entry = after.entries[i];
        if (HasThreadObservation(before, entry)) {
            ++result.retained;
            continue;
        }
        ++result.added;
        if (!entry.start) {
            ++result.unknownStarts;
            continue;
        }
        bool counted = false;
        for (size_t j = 0; j < i; ++j)
            if (after.entries[j].start == entry.start &&
                !HasThreadObservation(before, after.entries[j])) {
                counted = true;
                break;
            }
        if (!counted) ++result.addedStartGroups;
    }
    return result;
}
bool ReportThreadChanges(const ThreadObservations& before, const ThreadObservations& after,
                         const char* comparison, unsigned scans) {
    if (!before.valid || !after.valid) {
        std::printf("SOAK thread-lifecycle unavailable comparison=%s scans=%u\n", comparison, scans);
        return false;
    }
    const auto changes = CompareThreadObservations(before, after);
    std::printf("SOAK thread-lifecycle comparison=%s scans=%u retained=%zu added=%zu absent=%zu added_start_groups=%zu unknown_starts=%zu\n",
        comparison, scans, changes.retained, changes.added, changes.absent,
        changes.addedStartGroups, changes.unknownStarts);
    return true;
}
bool ReportOwnedGuiThreadCount(HWND window, const Child& child, const char* stage,
                               unsigned scans, DWORD observed, ThreadObservations& observations) {
    observations = {};
    if (!OwnsLiveGui(child, window)) {
        std::printf("SOAK thread-count unavailable stage=%s scans=%u identity\n", stage, scans);
        return false;
    }
    HPSS snapshot = nullptr;
    const DWORD capture = PssCaptureSnapshot(child.p, PSS_CAPTURE_THREADS, 0, &snapshot);
    if (capture != ERROR_SUCCESS) {
        std::printf("SOAK thread-count unavailable stage=%s scans=%u capture_error=%lu\n",
                    stage, scans, capture);
        return false;
    }
    PSS_THREAD_INFORMATION info{};
    const DWORD query = PssQuerySnapshot(snapshot, PSS_QUERY_THREAD_INFORMATION, &info, sizeof(info));
    DWORD walk = ERROR_INVALID_DATA;
    size_t walked = 0, exited = 0;
    if (query == ERROR_SUCCESS && info.ThreadsCaptured && !info.ContextLength &&
        info.ThreadsCaptured <= observations.entries.size()) {
        HPSSWALK marker = nullptr;
        walk = PssWalkMarkerCreate(nullptr, &marker);
        if (walk == ERROR_SUCCESS) {
            for (;;) {
                PSS_THREAD_ENTRY entry{};
                walk = PssWalkSnapshot(snapshot, PSS_WALK_THREADS, marker, &entry, sizeof(entry));
                if (walk != ERROR_SUCCESS) break;
                if (++walked > info.ThreadsCaptured || entry.ProcessId != child.pid ||
                    entry.SizeOfContextRecord) {
                    walk = ERROR_INVALID_DATA;
                    break;
                }
                if ((entry.Flags & PSS_THREAD_FLAGS_TERMINATED) || FileTimeTicks(entry.ExitTime)) {
                    ++exited;
                    continue;
                }
                if (!AddThreadObservation(observations, {entry.ThreadId, FileTimeTicks(entry.CreateTime),
                        reinterpret_cast<uintptr_t>(entry.Win32StartAddress)})) {
                    walk = ERROR_INVALID_DATA;
                    break;
                }
            }
            const DWORD markerError = PssWalkMarkerFree(marker);
            if (walk == ERROR_NO_MORE_ITEMS)
                walk = walked == info.ThreadsCaptured ? markerError : ERROR_INVALID_DATA;
        }
    }
    const DWORD released = PssFreeSnapshot(GetCurrentProcess(), snapshot);
    if (query != ERROR_SUCCESS || released != ERROR_SUCCESS || !info.ThreadsCaptured ||
        info.ContextLength || !OwnsLiveGui(child, window)) {
        std::printf("SOAK thread-count unavailable stage=%s scans=%u query_error=%lu free_error=%lu\n",
                    stage, scans, query, released);
        return false;
    }
    std::printf("SOAK thread-count stage=%s scans=%u toolhelp=%lu pss=%lu\n",
                stage, scans, observed, info.ThreadsCaptured);
    observations.valid = walk == ERROR_SUCCESS && observations.count != 0;
    if (observations.valid)
        std::printf("SOAK thread-lifecycle stage=%s scans=%u active=%zu terminated=%zu\n",
                    stage, scans, observations.count, exited);
    else
        std::printf("SOAK thread-lifecycle unavailable stage=%s scans=%u walk_error=%lu\n",
                    stage, scans, walk);
    std::fflush(stdout);
    return observations.valid;
}

bool ReportOwnedGuiThreadCount(HWND window, const Child& child, const char* stage,
                               unsigned scans, DWORD observed) {
    ThreadObservations observations{};
    return ReportOwnedGuiThreadCount(window, child, stage, scans, observed, observations);
}

bool AttributionScmQuery() {
    const SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return false;
    struct CloseScm {
        SC_HANDLE handle;
        ~CloseScm() { if (handle) CloseServiceHandle(handle); }
    } guard{scm};
    DWORD bytes = 0, count = 0, resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        nullptr, 0, &bytes, &count, &resume, nullptr) ||
        GetLastError() != ERROR_MORE_DATA || !bytes || bytes > 4u * 1024u * 1024u) return false;
    std::vector<std::byte> data(bytes);
    count = resume = 0;
    const bool queried = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        reinterpret_cast<LPBYTE>(data.data()), bytes, &bytes, &count, &resume, nullptr) != FALSE;
    const bool closed = CloseServiceHandle(scm) != FALSE;
    if (closed) guard.handle = nullptr;
    return queried && closed;
}

int ResourceAttribution(std::wstring_view mode) {
    const bool scm = mode == L"scm" || mode == L"scm-reused";
    const bool scan = mode == L"scan";
    const bool reused = mode == L"scm-reused";
    if (!scm && !scan && mode != L"thread") return 2;
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", nullptr);
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_DELETE_PROBE_FAULT", nullptr);
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SERVICE_FAULT", nullptr);
    struct OwnedFile {
        std::wstring path;
        ~OwnedFile() { if (!path.empty()) DeleteFileW(path.c_str()); }
    } temporary;
    if (scan) {
        wchar_t directory[MAX_PATH]{}, file[MAX_PATH]{};
        const DWORD length = GetTempPathW(MAX_PATH, directory);
        if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpa", 0, file)) return 3;
        temporary.path = file;
    }
    const Handle holder(scan ? CreateFileW(temporary.path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr) : nullptr);
    if (scan && !holder.good()) return 3;
    const DWORD ownPid = GetCurrentProcessId();
    auto operation = [&]() {
        if (scm) return AttributionScmQuery();
        if (!scan) return GetCurrentThreadId() != 0;
        const auto result = lockpeek::RunIsolatedScan(temporary.path, nullptr);
        if (result.win32Error || result.ntstatus || result.timeout || result.canceled ||
            !result.targetIdentityAvailable) return false;
        for (const auto& hit : result.hits)
            if (hit.pid == ownPid && hit.match == lockpeek::Match::FileId) return !hit.serviceMetadataUnavailable;
        return false;
    };
    auto once = [&]() {
        bool ok = false;
        if (reused) return operation();
        std::thread worker([&] {
            try { ok = operation(); } catch (...) { ok = false; }
        });
        worker.join();
        return ok;
    };
    const auto run = [&]() {
        std::printf("ATTRIBUTION mode=%s iterations=320 interval_ms=2000\n",
            scan ? "scan" : reused ? "scm-reused" : scm ? "scm" : "thread");
        // Measurements are self-snapshots in independent test processes.
        // They are diagnostic, not the GUI acceptance screen.
        DWORD baseline = 0;
        const auto sample = [&](const char* stage, unsigned count, DWORD& handles) {
            if (!GetProcessHandleCount(GetCurrentProcess(), &handles)) return false;
            std::printf("ATTRIBUTION %s iterations=%u handles=%lu\n", stage, count, handles);
            std::fflush(stdout);
            return ReportHandleTypes(GetCurrentProcess(), stage, count);
        };
        for (unsigned i = 0; i < 10; ++i) if (!once()) return false;
        Sleep(1000);
        if (!sample("baseline", 0, baseline)) return false;
        unsigned firstCrossing = 0;
        DWORD peak = baseline;
        for (unsigned i = 1; i <= 320; ++i) {
            Sleep(2000);
            if (!once()) {
                std::printf("ATTRIBUTION operation failed at %u\n", i);
                return false;
            }
            if (i % 10 == 0) {
                Sleep(1000);
                DWORD count = 0;
                if (!sample("sample", i, count)) return false;
                if (count > peak) peak = count;
                if (!firstCrossing && count > baseline + 2ULL) firstCrossing = i;
            }
        }
        DWORD idle10 = 0, idle60 = 0;
        Sleep(10000);
        if (!sample("idle10", 320, idle10)) return false;
        Sleep(50000);
        if (!sample("idle60", 320, idle60)) return false;
        std::printf("ATTRIBUTION summary baseline=%lu peak=%lu idle10=%lu idle60=%lu first_crossing=%u\n",
            baseline, peak, idle10, idle60, firstCrossing);
        std::fflush(stdout);
        return true;
    };
    bool ok = false;
    try {
        if (reused) {
            std::thread worker([&] { try { ok = run(); } catch (...) { ok = false; } });
            worker.join();
        } else ok = run();
    } catch (...) { ok = false; }
    Check(ok, "bounded resource attribution completed (not GUI acceptance)");
    return failures ? 10 : 0;
}

bool SoakWithinBounds(const GuiSoakSample& baseline, const GuiSoakSample& sample) {
    return sample.gui.handles <= baseline.gui.handles + 2ULL &&
        sample.gui.gdi <= baseline.gui.gdi + 2ULL &&
        sample.gui.user <= baseline.gui.user + 2ULL &&
        sample.threads <= baseline.threads + 2ULL &&
        (sample.privateBytes <= baseline.privateBytes ||
         sample.privateBytes - baseline.privateBytes <= 8ULL * 1024 * 1024) &&
        !sample.childEntries;
}
int MappingResourceSmoke() {
    using namespace lockpeek;
    const auto fail = [](const char* stage, DWORD error) {
        std::printf("MAPPING RESOURCE failure stage=%s win32=%lu\n", stage, static_cast<unsigned long>(error));
        return false;
    };
    const auto run = [&]() {
        const DWORD token = RequireOrdinaryToken();
        if (token != ERROR_SUCCESS) return fail("ordinary-token", token);
        wchar_t directory[MAX_PATH]{}, file[MAX_PATH]{};
        const DWORD length = GetTempPathW(MAX_PATH, directory);
        if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpr", 0, file))
            return fail("temp-file", GetLastError());
        struct Cleanup {
            const wchar_t* path;
            void* view = nullptr;
            ~Cleanup() {
                if (view) Check(UnmapViewOfFile(view) != FALSE, "resource fixture unmaps owned view");
                Check(DeleteFileW(path) != FALSE, "resource fixture removes owned file");
            }
        } cleanup{file};
        wchar_t longPath[MAX_PATH]{};
        const auto longLength = GetLongPathNameW(file, longPath, MAX_PATH);
        const std::wstring target = longLength && longLength < MAX_PATH ? longPath : file;
        {
            const Handle data(CreateFileW(file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ |
                FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            LARGE_INTEGER size{}; size.QuadPart = 4096;
            if (!data.good() || !SetFilePointerEx(data.get(), size, nullptr, FILE_BEGIN) ||
                !SetEndOfFile(data.get())) return fail("prepare-file", GetLastError());
            const Handle section(CreateFileMappingW(data.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
            if (!section.good()) return fail("create-section", GetLastError());
            cleanup.view = MapViewOfFile(section.get(), FILE_MAP_READ, 0, 0, 0);
            if (!cleanup.view) return fail("map-view", GetLastError());
        }
        const DWORD pid = GetCurrentProcessId();
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
            return fail("creation", GetLastError());
        const auto creation = FileTimeTicks(created);
        wchar_t systemDirectory[MAX_PATH]{};
        const auto systemLength = GetSystemDirectoryW(systemDirectory, MAX_PATH);
        if (!systemLength || systemLength >= MAX_PATH)
            return fail("system-directory", GetLastError());
        const std::wstring consoleHost = std::wstring(systemDirectory) + L"\\conhost.exe";
        std::vector<ServiceIdentity> initialConsoleHosts;
        const auto snapshotChildren = [&](bool initial, DWORD& threads, DWORD& newChildren) {
            const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);
            if (!snapshot.good() || !Process32FirstW(snapshot.get(), &entry))
                return fail("process-snapshot", GetLastError());
            threads = newChildren = 0;
            do {
                if (entry.th32ProcessID == pid) { threads = entry.cntThreads; continue; }
                if (entry.th32ParentProcessID != pid) continue;
                // Snapshot parent IDs alone do not establish live process identity.
                const Handle child(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    FALSE, entry.th32ProcessID));
                FILETIME birth{}, exit{}, childKernel{}, childUser{};
                std::wstring image(32768, L'\0');
                DWORD imageLength = static_cast<DWORD>(image.size());
                const bool known = child.good() && GetProcessId(child.get()) == entry.th32ProcessID &&
                    GetProcessTimes(child.get(), &birth, &exit, &childKernel, &childUser) &&
                    QueryFullProcessImageNameW(child.get(), 0, image.data(), &imageLength) &&
                    imageLength && imageLength < image.size();
                if (known) image.resize(imageLength);
                const auto stamp = known ? FileTimeTicks(birth) : 0;
                const auto state = child.good() ? WaitForSingleObject(child.get(), 0) : WAIT_FAILED;
                const bool verifiedConsole = known && state == WAIT_TIMEOUT && stamp >= creation &&
                    CompareStringOrdinal(image.c_str(), static_cast<int>(image.size()),
                        consoleHost.c_str(), static_cast<int>(consoleHost.size()), TRUE) == CSTR_EQUAL;
                const ServiceIdentity identity{entry.th32ProcessID, stamp};
                const bool admitted = verifiedConsole &&
                    (initial || std::find(initialConsoleHosts.begin(), initialConsoleHosts.end(), identity) !=
                        initialConsoleHosts.end());
                if (initial && admitted) initialConsoleHosts.push_back(identity);
                if (!admitted) ++newChildren;
                if (initial || !admitted) {
                    const auto name = known ? image.substr(image.find_last_of(L"\\/") + 1) :
                        std::wstring(L"[unavailable]");
                    std::printf("MAPPING RESOURCE child initial=%d pid=%lu creation=%llu name=%ls state=%lu baseline_console=%d\n",
                        initial, static_cast<unsigned long>(entry.th32ProcessID),
                        static_cast<unsigned long long>(stamp), name.c_str(),
                        static_cast<unsigned long>(state), admitted);
                }
            } while (Process32NextW(snapshot.get(), &entry));
            const auto enumerationError = GetLastError();
            if (enumerationError != ERROR_NO_MORE_FILES || !threads)
                return fail("process-enumeration", enumerationError);
            return true;
        };
        DWORD initialThreads = 0, initialUnexpected = 0;
        if (!snapshotChildren(true, initialThreads, initialUnexpected) || initialUnexpected)
            return fail("initial-child-baseline", ERROR_INVALID_DATA);
        std::printf("MAPPING RESOURCE pre-scan console_baseline=%zu threads=%lu unexpected=%lu\n",
            initialConsoleHosts.size(), static_cast<unsigned long>(initialThreads),
            static_cast<unsigned long>(initialUnexpected));
        const auto start = GetTickCount64();
        constexpr unsigned warmup = 4, iterations = 16;
        const auto scan = [&](const char* phase, unsigned index) {
            if (GetTickCount64() - start >= 100000ULL) return fail("total-budget", ERROR_TIMEOUT);
            const auto result = RunExtendedDiagnosticScan(target, nullptr);
            const auto& mapping = result.mapping;
            const bool valid = ValidMappingSweep(mapping);
            bool ownHolder = false, ownMapping = false;
            for (const auto& hit : result.hits) if (hit.pid == pid) ownHolder = true;
            if (valid) for (uint32_t i = 0; i < mapping.count; ++i) {
                const auto& hit = mapping.hits[i];
                if (hit.pid == pid && hit.creation == creation && hit.dataRegions && !hit.imageRegions)
                    ownMapping = true;
            }
            std::printf("MAPPING RESOURCE scan phase=%s index=%u identity=%d win32=%lu nt=%u timeout=%d canceled=%d requested=%d mapping_error=%lu flags=%u valid=%d visited=%u inspected=%u unavailable=%u unstable=%u uncertain=%u mapped=%u own_mapping=%d own_holder=%d\n",
                phase, index, result.targetIdentityAvailable, static_cast<unsigned long>(result.win32Error),
                result.ntstatus, result.timeout, result.canceled, result.mappingRequested,
                static_cast<unsigned long>(mapping.error), mapping.flags, valid, mapping.visited,
                mapping.inspected, mapping.unavailable, mapping.unstable, mapping.uncertain,
                mapping.count, ownMapping, ownHolder);
            return result.targetIdentityAvailable && !result.win32Error && !result.ntstatus &&
                !result.timeout && !result.canceled && result.mappingRequested &&
                !mapping.error && valid && ownMapping && !ownHolder;
        };
        const auto sample = [&](GuiSoakSample& out) {
            const auto deadline = GetTickCount64() + 2000;
            do {
                if (!snapshotChildren(false, out.threads, out.childEntries)) return false;
                if (!out.childEntries) {
                    PROCESS_MEMORY_COUNTERS_EX memory{};
                    memory.cb = sizeof(memory);
                    if (!GetProcessHandleCount(GetCurrentProcess(), &out.gui.handles) ||
                        !GetProcessMemoryInfo(GetCurrentProcess(),
                            reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)))
                        return fail("resource-counters", GetLastError());
                    out.privateBytes = memory.PrivateUsage;
                    return out.privateBytes != 0 || fail("private-bytes-zero", ERROR_INVALID_DATA);
                }
                Sleep(50);
            } while (GetTickCount64() < deadline);
            std::printf("MAPPING RESOURCE child entries remain=%lu threads=%lu\n",
                static_cast<unsigned long>(out.childEntries), static_cast<unsigned long>(out.threads));
            return fail("child-quiescence", ERROR_TIMEOUT);
        };
        for (unsigned i = 1; i <= warmup; ++i)
            if (!scan("warmup", i)) return fail("warmup-observation", ERROR_INVALID_DATA);
        GuiSoakSample baseline{};
        if (!sample(baseline)) return fail("baseline-sample", ERROR_INVALID_DATA);
        std::printf("MAPPING RESOURCE baseline handles=%lu threads=%lu private=%llu\n",
            static_cast<unsigned long>(baseline.gui.handles), static_cast<unsigned long>(baseline.threads),
            static_cast<unsigned long long>(baseline.privateBytes));
        for (unsigned i = 1; i <= iterations; ++i) {
            if (!scan("measured", i)) {
                std::printf("MAPPING RESOURCE operation failed at %u\n", i);
                return false;
            }
            GuiSoakSample observed{};
            if (!sample(observed)) return fail("measured-sample", ERROR_INVALID_DATA);
            std::printf("MAPPING RESOURCE sample=%u handles=%lu threads=%lu children=%lu private=%llu\n",
                i, static_cast<unsigned long>(observed.gui.handles), static_cast<unsigned long>(observed.threads),
                static_cast<unsigned long>(observed.childEntries), static_cast<unsigned long long>(observed.privateBytes));
            if (!SoakWithinBounds(baseline, observed)) return fail("measured-bounds", ERROR_INVALID_DATA);
        }
        Sleep(1000);
        GuiSoakSample idle{};
        if (!sample(idle)) return fail("idle-sample", ERROR_INVALID_DATA);
        if (!SoakWithinBounds(baseline, idle)) return fail("idle-bounds", ERROR_INVALID_DATA);
        if (GetTickCount64() - start >= 100000ULL) return fail("total-budget", ERROR_TIMEOUT);
        std::printf("MAPPING RESOURCE summary iterations=%u idle_handles=%lu idle_threads=%lu idle_private=%llu\n",
            iterations, static_cast<unsigned long>(idle.gui.handles), static_cast<unsigned long>(idle.threads),
            static_cast<unsigned long long>(idle.privateBytes));
        return true;
    };
    bool ok = false;
    try { ok = run(); } catch (...) { ok = false; }
    Check(ok, "ordinary repeated mapped-view scan resource screening (hosted smoke, not sustained client QA)");
    std::printf("MAPPING RESOURCE FAILURES: %d\n", failures);
    return failures ? 10 : 0;
}

bool LastFivePrivateIncreasing(const std::array<SIZE_T, 5>& history, size_t samples) {
    if (samples < history.size()) return false;
    const size_t first = samples % history.size();
    for (size_t i = 1; i < history.size(); ++i)
        if (history[(first + i) % history.size()] <= history[(first + i - 1) % history.size()])
            return false;
    return true;
}
void GuiSoakScreeningTests() {
    ThreadObservations before{}, after{};
    Check(AddThreadObservation(before, {1, 100, 10}) &&
          AddThreadObservation(before, {2, 200, 20}) &&
          AddThreadObservation(after, {1, 100, 10}) &&
          AddThreadObservation(after, {2, 201, 30}) &&
          AddThreadObservation(after, {3, 300, 30}) &&
          AddThreadObservation(after, {4, 400, 0}),
          "thread observation admits valid sample identities");
    const auto changes = CompareThreadObservations(before, after);
    Check(changes.retained == 1 && changes.added == 3 && changes.absent == 1 &&
          changes.addedStartGroups == 1 && changes.unknownStarts == 1,
          "thread lifecycle separates reused ID, added groups and unknown starts");
    Check(!AddThreadObservation(after, {2, 999, 99}) &&
          !AddThreadObservation(after, {0, 100, 10}) &&
          !AddThreadObservation(after, {5, 0, 10}),
          "thread observation refuses ambiguous or missing identities");
    ThreadObservations full{};
    full.count = full.entries.size();
    Check(!AddThreadObservation(full, {99, 99, 99}), "thread observation rejects capacity overflow");
    Check(!ReportThreadChanges(before, after, "invalid-fixture", 0),
          "thread lifecycle refuses unavailable snapshots");
    GuiSoakSample baseline{};
    baseline.gui = {100, 40, 30};
    baseline.threads = 3;
    baseline.privateBytes = 2ULL * 1024 * 1024;
    GuiSoakSample sample = baseline;
    sample.gui = {102, 42, 32};
    sample.threads = 5;
    sample.privateBytes += 8ULL * 1024 * 1024;
    Check(SoakWithinBounds(baseline, sample), "resource screening accepts exact growth boundaries");
    ++sample.gui.handles;
    Check(!SoakWithinBounds(baseline, sample), "resource screening rejects excess kernel handles");
    --sample.gui.handles;
    ++sample.gui.gdi;
    Check(!SoakWithinBounds(baseline, sample), "resource screening rejects excess GDI objects");
    --sample.gui.gdi;
    ++sample.gui.user;
    Check(!SoakWithinBounds(baseline, sample), "resource screening rejects excess USER objects");
    --sample.gui.user;
    ++sample.threads;
    Check(!SoakWithinBounds(baseline, sample), "resource screening rejects excess threads");
    --sample.threads;
    ++sample.privateBytes;
    Check(!SoakWithinBounds(baseline, sample), "resource screening rejects excess private bytes");
    --sample.privateBytes;
    sample.childEntries = 1;
    Check(!SoakWithinBounds(baseline, sample), "resource screening rejects remaining direct child entries");
    sample = baseline;
    --sample.privateBytes;
    Check(SoakWithinBounds(baseline, sample), "resource screening accepts decreased private bytes");
    Check(!LastFivePrivateIncreasing({1, 2, 3, 4, 5}, 4),
        "resource trend requires five samples");
    Check(LastFivePrivateIncreasing({1, 2, 3, 4, 5}, 5),
        "resource trend detects strictly increasing last five samples");
    Check(!LastFivePrivateIncreasing({1, 2, 3, 3, 5}, 5),
        "resource trend does not treat an equal sample as strictly increasing");
    Check(LastFivePrivateIncreasing({6, 7, 3, 4, 5}, 7),
        "resource trend evaluates chronological order after ring wrap");
    Check(!LastFivePrivateIncreasing({6, 2, 3, 4, 5}, 7),
        "resource trend rejects false monotonic order after ring wrap");
}
void GuiResourceSoak(HWND window, const Child& child, ResourceSoak mode,
                     bool* fixtureObserved) {
    const bool full = mode == ResourceSoak::Sustained;
    const ULONGLONG minimumMs = full ? 1800000ULL : 30000ULL;
    const ULONGLONG maximumMs = minimumMs + (full ? 600000ULL : 120000ULL);
    const unsigned minimumScans = full ? 100u : 10u;
    HANDLE raw = nullptr;
    const bool opened = OpenProcessToken(child.p, TOKEN_QUERY, &raw) != FALSE;
    Handle token(raw);
    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    const bool known = opened && GetTokenInformation(token.get(), TokenElevation,
        &elevation, sizeof(elevation), &returned) && returned == sizeof(elevation);
    Check(known, "resource soak identifies owned GUI token");
    if (!known) return;
    std::printf("SOAK mode=%s elevated=%lu minimum_ms=%llu minimum_scans=%u\n",
        full ? "sustained" : (mode == ResourceSoak::FailureFixture ? "failure-fixture" : "smoke"),
        elevation.TokenIsElevated,
        static_cast<unsigned long long>(minimumMs), minimumScans);
    for (unsigned i = 0; i < 10; ++i) {
        if (!RecheckOwnedFile(window, child)) {
            Check(false, "resource soak warmup recheck completes");
            return;
        }
    }
    Sleep(1000);
    GuiSoakSample baseline{};
    const bool warmed = SampleGuiSoak(window, child, baseline);
    Check(warmed, "resource soak warmed baseline and no direct child entries");
    if (!warmed) return;
    PrintGuiSoakSample("baseline", 0, 0, baseline);
    Check(ReportOwnedGuiHandleTypes(window, child, "baseline", 0), "resource soak baseline owned handle-type diagnostics");
    ThreadObservations baselineThreads{};
    const bool baselineObserved = ReportOwnedGuiThreadCount(window, child, "baseline", 0,
        baseline.threads, baselineThreads);
    const ULONGLONG start = GetTickCount64();
    ULONGLONG lastSample = start;
    unsigned scans = 0;
    size_t samples = 0;
    std::array<SIZE_T, 5> lastPrivate{};
    for (;;) {
        if (GetTickCount64() - start >= maximumMs) {
            Check(false, "resource soak reaches required duration and count within deadline");
            return;
        }
        Sleep(2000);
        if (!RecheckOwnedFile(window, child)) {
            Check(false, "resource soak measured recheck completes with results");
            return;
        }
        ++scans;
        const ULONGLONG now = GetTickCount64();
        const bool finished = scans >= minimumScans && now - start >= minimumMs;
        if (finished || scans % 10 == 0 || now - lastSample >= 300000ULL) {
            Sleep(finished ? 10000 : 1000);
            GuiSoakSample sample{};
            const bool sampled = SampleGuiSoak(window, child, sample);
            Check(sampled, "resource soak obtains quiescent sample and no direct child entries");
            if (!sampled) return;
            lastSample = GetTickCount64();
            PrintGuiSoakSample("sample", scans, lastSample - start, sample);
            const bool naturalBounded = SoakWithinBounds(baseline, sample);
            bool injected = false;
            if (mode == ResourceSoak::FailureFixture && naturalBounded && baseline.threads <= MAXDWORD - 3) {
                auto synthetic = sample;
                synthetic.threads = baseline.threads + 3;
                injected = !SoakWithinBounds(baseline, synthetic);
                if (injected) std::puts("SOAK fixture synthetic thread-bound failure (not a measured count)");
            }
            const bool bounded = naturalBounded && !injected;
            Check(bounded, "resource soak handles/GDI/USER/threads/private bytes within screening limits");
            Check(ReportOwnedGuiHandleTypes(window, child, "sample", scans),
                  "resource soak sample owned handle-type diagnostics");
            if (!bounded) {
                ThreadObservations failureThreads{};
                const bool failureObserved = ReportOwnedGuiThreadCount(window, child, "failure", scans,
                    sample.threads, failureThreads);
                const bool failureCompared = ReportThreadChanges(baselineThreads, failureThreads, "baseline-failure", scans);
                bool observed = baselineObserved && failureObserved && failureCompared;
                unsigned followups = 0;
                for (DWORD delay : {10000UL, 50000UL}) {
                    Sleep(delay);
                    GuiSoakSample followup{};
                    if (!SampleGuiSoak(window, child, followup)) {
                        std::puts("SOAK failure follow-up sample unavailable");
                        break;
                    }
                    PrintGuiSoakSample("failure-followup", scans, GetTickCount64() - start, followup);
                    Check(ReportOwnedGuiHandleTypes(window, child, "failure-followup", scans),
                          "resource soak follow-up owned handle-type diagnostics");
                    ThreadObservations idleThreads{};
                    const bool countReported = ReportOwnedGuiThreadCount(window, child, "failure-followup", scans,
                        followup.threads, idleThreads);
                    const bool baselineCompared = ReportThreadChanges(baselineThreads, idleThreads, "baseline-idle", scans);
                    const bool failureIdleCompared = ReportThreadChanges(failureThreads, idleThreads, "failure-idle", scans);
                    observed = observed && countReported && baselineCompared && failureIdleCompared;
                    ++followups;
                }
                if (fixtureObserved && injected && observed && followups == 2) *fixtureObserved = true;
                return;
            }
            lastPrivate[samples % lastPrivate.size()] = sample.privateBytes;
            ++samples;
        }
        if (finished) break;
    }
    Check(GetTickCount64() - start >= minimumMs && scans >= minimumScans,
          "resource soak reaches minimum measured duration and scan count");
    if (samples >= lastPrivate.size()) {
        Check(!LastFivePrivateIncreasing(lastPrivate, samples),
            "resource soak last five private-byte samples not strictly increasing");
    } else if (full) {
        Check(false, "sustained resource soak has at least five measured samples");
    } else {
        std::puts("SKIP: short resource soak does not establish a five-sample trend");
    }
}
void TrayLifecycleSmoke(const std::wstring& exe) {
    Child tray;
    if (!LaunchApp(exe, L"", tray)) { Check(false, "start no-argument tray application"); return; }
    HWND window = AwaitAppWindow(tray);
    Check(window != nullptr, "no-argument process creates a recoverable main window");
    if (!window) { StopOwnedApp(tray, nullptr, WM_CLOSE); return; }
    Sleep(500);
    HANDLE rawToken = nullptr;
    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    const bool opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken) != FALSE;
    Handle token(rawToken);
    const bool known = opened && GetTokenInformation(token.get(), TokenElevation,
        &elevation, sizeof(elevation), &returned);
    Check(known, "identify test token elevation");
    const bool elevated = known && elevation.TokenIsElevated != 0;
    const bool hidden = !IsWindowVisible(window);
    if (elevated) Check(!hidden, "elevated no-argument startup remains visible without UIPI relaxation");
    if (hidden) {
        // Wake the real notification-icon callback in either documented
        // encoding. It only opens the same process's window.
        PostMessageW(window, WM_APP + 8, 0, MAKELPARAM(WM_USER, 1));
        PostMessageW(window, WM_APP + 8, 1, WM_LBUTTONDBLCLK);
        Check(AwaitVisibility(window, true), "tray callback restores hidden main window");
        PostMessageW(window, WM_CLOSE, 0, 0);
        Check(AwaitVisibility(window, false), "resident close returns to tray");
        Check(WaitForSingleObject(tray.p, 0) == WAIT_TIMEOUT, "resident survives window close");
    } else if (!elevated) {
        std::puts("SKIP: tray icon unavailable in hosted session; visible fallback retained");
    }
    if (known && !elevated) {
        Child duplicate;
        if (LaunchApp(exe, L"", duplicate)) {
            const bool exits = WaitForSingleObject(duplicate.p, 4000) == WAIT_OBJECT_0;
            Check(exits, "second no-argument invocation does not create another resident");
            if (!exits) { TerminateProcess(duplicate.p, 10); WaitForSingleObject(duplicate.p, 5000); }
        } else Check(false, "launch duplicate resident");
    } else std::puts("SKIP: ordinary-user resident singleton requires an ordinary token");
    StopOwnedApp(tray, window, hidden ? WM_ENDSESSION : WM_CLOSE, hidden ? TRUE : 0);
}
void FileInvocationSmoke(const std::wstring& exe, ResourceSoak mode = ResourceSoak::None,
                         bool* fixtureObserved = nullptr) {
    HWND window = nullptr;
    wchar_t directory[MAX_PATH]{}, temp[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, directory) || !GetTempFileNameW(directory, L"lpk", 0, temp)) {
        Check(false, "create own temporary file for Explorer invocation"); return;
    }
    std::wstring path = std::wstring(temp) + L" файл с пробелами.txt";
    if (!MoveFileW(temp, path.c_str())) {
        DeleteFileW(temp);
        Check(false, "create Unicode and space-containing file path"); return;
    }
    wchar_t longPath[MAX_PATH]{};
    const DWORD longLength = GetLongPathNameW(path.c_str(), longPath, MAX_PATH);
    if (longLength && longLength < MAX_PATH) path = longPath;
    {
        // The test itself owns a read handle to its temporary file. No unrelated
        // process or persistent state is needed for the real GUI row smoke.
        Handle holder(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        Check(holder.good(), "hold own temporary file for process-details GUI smoke");
        Child file;
        if (LaunchApp(exe, L"--file " + lockpeek::QuoteArgument(path), file)) {
            window = AwaitAppWindow(file);
            Check(window && AwaitVisibility(window, true), "Explorer file invocation opens visible window");
            const HWND field = window ? GetDlgItem(window, 109) : nullptr;
            std::wstring value(path.size() + 1, L'\0');
            DWORD_PTR length = 0;
            bool selected = false;
            for (int attempt = 0; field && attempt < 40; ++attempt) {
                const LRESULT got = SendMessageTimeoutW(field, WM_GETTEXT,
                    static_cast<WPARAM>(value.size()), reinterpret_cast<LPARAM>(value.data()),
                    SMTO_ABORTIFHUNG | SMTO_BLOCK, 500, &length);
                if (got && length == path.size() && std::wstring(value.c_str()) == path) {
                    selected = true;
                    break;
                }
                Sleep(50);
            }
            Check(selected,
                  "Explorer file path selected exactly, including Cyrillic and spaces");
            if (selected && holder.good()) {
                const int previousFailures = failures;
                ProcessDetailsSmoke(window, file.pid, mode == ResourceSoak::None);
                if (mode == ResourceSoak::None) GuiResourceGrowthSmoke(window, file);
                else if (failures == previousFailures) {
                    GuiResourceSoak(window, file, mode, fixtureObserved);
                    if (failures == previousFailures) {
                        const bool live = OwnsLiveGui(file, window);
                        Check(live, "resource soak GUI remains alive for final fixture identity check");
                        if (live) ProcessDetailsSmoke(window, file.pid, false);
                    }
                }
            }
            StopOwnedApp(file, OwnsLiveGui(file, window) ? window : nullptr, WM_CLOSE);
            if (mode != ResourceSoak::None) {
                DWORD threads = 0, children = 0, code = 0;
                Check(WaitForSingleObject(file.p, 0) == WAIT_OBJECT_0 &&
                    GetExitCodeProcess(file.p, &code) && code == 0,
                    "resource soak owned GUI exits normally");
                Check(AwaitNoGuiChildren(file, false, threads, children),
                    "resource soak no direct child entries after GUI exit");
            }
        } else Check(false, "launch Explorer file invocation");
    }
    Check(DeleteFileW(path.c_str()) != FALSE, "remove own GUI test file");
}

// Manual UI acceptance deliberately does not synthesize Yes/No, select a
// foreign target, change the opt-in registry value or bypass the product gate.
bool AwaitD3Operator(HANDLE console, DWORD timeoutMs) {
    const auto started = GetTickCount64();
    for (;;) {
        const auto elapsed = GetTickCount64() - started;
        if (elapsed >= timeoutMs) return false;
        if (WaitForSingleObject(console, static_cast<DWORD>(timeoutMs - elapsed)) != WAIT_OBJECT_0) return false;
        INPUT_RECORD event{};
        DWORD read = 0;
        if (!ReadConsoleInputW(console, &event, 1, &read) || read != 1) return false;
        if (event.EventType == KEY_EVENT && event.Event.KeyEvent.bKeyDown) {
            if (event.Event.KeyEvent.wVirtualKeyCode == VK_ESCAPE) return false;
            if (event.Event.KeyEvent.wVirtualKeyCode == VK_RETURN) return true;
        }
    }
}
void D3ClientUiFixture(const std::wstring& exe, bool hosted = false, bool d4Only = false) {
    using namespace lockpeek;
    const auto console = GetStdHandle(STD_INPUT_HANDLE);
    DWORD consoleMode = 0;
    if (QueryTokenMode().mode != TokenMode::Ordinary ||
        (!hosted && (!console || console == INVALID_HANDLE_VALUE || !GetConsoleMode(console, &consoleMode)))) {
        Check(false, "D3 UI acceptance requires an ordinary interactive console"); return;
    }
    wchar_t directory[MAX_PATH + 1]{}, temporary[MAX_PATH + 1]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"lpu", 0, temporary)) {
        Check(false, "create owned D3 UI file"); return;
    }
    struct Cleanup {
        std::wstring data, exe;
        ~Cleanup() {
            if (!exe.empty()) Check(DeleteFileW(exe.c_str()) != FALSE, "remove owned D3 UI executable copy");
            if (!data.empty()) Check(DeleteFileW(data.c_str()) != FALSE, "remove owned D3 UI file");
        }
    } files{temporary, {}};
    wchar_t longPath[MAX_PATH]{};
    const DWORD longLength = GetLongPathNameW(files.data.c_str(), longPath, MAX_PATH);
    if (longLength && longLength < MAX_PATH) files.data = longPath;
    const auto copy = files.data + L"-D3-owned-holder.exe";
    if (!CopyFileW(Self().c_str(), copy.c_str(), TRUE)) {
        Check(false, "copy owned D3 UI holder executable"); return;
    }
    files.exe = copy;
    const auto prefix = std::wstring(L"Local\\LockPeek-D3UI-") + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const auto readyName = prefix + L"-ready", stopName = prefix + L"-stop";
    const Handle ready(CreateEventW(nullptr, TRUE, FALSE, readyName.c_str()));
    const Handle stop(CreateEventW(nullptr, TRUE, FALSE, stopName.c_str()));
    if (!ready.good() || !stop.good()) { Check(false, "create owned D3 UI events"); return; }
    Child holder;
    struct Release { HANDLE event; ~Release() { SetEvent(event); } } release{stop.get()};
    if (!LaunchHold(files.data, readyName, stopName, holder, false, files.exe) ||
        WaitForSingleObject(ready.get(), 10000) != WAIT_OBJECT_0) {
        Check(false, "launch owned D3 UI holder"); return;
    }
    if (hosted) {
        // Internal native UI regression, actual App/scanner implementation;
        // it cannot select a caller-supplied target or use a fake scan.
        Check(RunUiD3Regression(GetModuleHandleW(nullptr), files.data, holder.p, Check, d4Only) == 0,
              d4Only ? "D4 hosted native UI fixture window created and cleaned up" :
                       "D3 hosted native UI fixture window created and cleaned up");
        return;
    }
    Child app;
    if (!LaunchApp(exe, L"--file " + QuoteArgument(files.data), app)) {
        Check(false, "launch matching D3 acceptance application"); return;
    }
    const HWND window = AwaitAppWindow(app);
    const auto finishApp = [&] {
        StopOwnedApp(app, window && OwnsLiveGui(app, window) ? window : nullptr, WM_CLOSE);
    };
    const HWND retry = window ? GetDlgItem(window, 102) : nullptr;
    const HWND list = window ? GetDlgItem(window, 108) : nullptr;
    const HWND field = window ? GetDlgItem(window, 109) : nullptr;
    const auto rows = [&]() -> DWORD_PTR {
        DWORD_PTR count = 0;
        if (!list || !OwnsLiveGui(app, window) ||
            !SendMessageTimeoutW(list, LVM_GETITEMCOUNT, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 500, &count))
            return static_cast<DWORD_PTR>(-1);
        return count;
    };
    const bool readyUi = window && OwnsLiveGui(app, window) && AwaitVisibility(window, true) &&
        AwaitEnabled(retry) && ReadControlText(field) == files.data && rows() == 1;
    Check(readyUi, "D3 real UI opens exact disposable file with one observed row");
    if (!readyUi) { finishApp(); return; }
    std::printf("D3 UI PHASE 1: ONLY select the disposable owned holder PID %lu.\n"
                "Inspect default-off Settings, enable force-close, review the warning and choose No.\n"
                "Do NOT choose Yes yet. Return to this console and press Enter after the No dialog closes.\n"
                "Esc or timeout aborts. Record the observed Settings/warning/default-No separately.\n", holder.pid);
    std::fflush(stdout);
    const bool noPhase = AwaitD3Operator(console, 90000) &&
        WaitForSingleObject(holder.p, 0) == WAIT_TIMEOUT && OwnsLiveGui(app, window) &&
        IsWindowEnabled(window) && IsWindowEnabled(retry) && rows() == 1;
    Check(noPhase, "operator reports No; independent owned holder remains live and selected-file row remains");
    if (!noPhase) { finishApp(); return; }
    std::printf("D3 UI PHASE 2: select ONLY the same owned holder PID %lu.\n"
                "Confirm the one-target action with Yes, then acknowledge its result.\n"
                "Do not press Recheck; the application must rescan automatically.\n", holder.pid);
    std::fflush(stdout);
    DWORD code = 0;
    const bool exited = WaitForSingleObject(holder.p, 90000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(holder.p, &code) && code == ERROR_CANCELLED;
    Check(exited, "real controlled UI action observed exit of exact retained owned holder");
    if (exited) {
        bool refreshed = false;
        const auto started = GetTickCount64();
        do {
            if (!OwnsLiveGui(app, window)) break;
            if (IsWindowEnabled(window) && IsWindowEnabled(retry) && rows() == 0 &&
                ReadControlText(field) == files.data) { refreshed = true; break; }
            Sleep(100);
        } while (GetTickCount64() - started < 45000);
        Check(refreshed, "real UI returns to same file with completed empty result after owned exit");
    }
    // The operator's warning/No/default-off and no manual recheck observations
    // are not automatically proved by these state observations.
    std::puts("D3 UI: record manual warning, consent and automatic-rescan observations separately.");
    finishApp();
}
struct BatchWindowSearch { DWORD pid; HWND window = nullptr; };
BOOL CALLBACK FindBatchWindow(HWND window, LPARAM data) {
    auto& search = *reinterpret_cast<BatchWindowSearch*>(data);
    DWORD pid = 0;
    if (GetWindowThreadProcessId(window, &pid) && pid == search.pid &&
        IsWindowVisible(window) && GetDlgItem(window, 326) && GetDlgItem(window, IDOK)) {
        search.window = window;
        return FALSE;
    }
    return TRUE;
}
bool ReadBatchReport(HWND window, std::wstring& text) {
    const HWND edit = GetDlgItem(window, 326);
    DWORD_PTR length = 0, copied = 0, currentLength = 0;
    if (!edit || !(GetWindowLongPtrW(edit, GWL_STYLE) & ES_READONLY) ||
        !SendMessageTimeoutW(edit, WM_GETTEXTLENGTH, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &length) ||
        length >= 2000000) return false;
    text.assign(static_cast<size_t>(length) + 1, L'\0');
    if (!SendMessageTimeoutW(edit, WM_GETTEXT, text.size(), reinterpret_cast<LPARAM>(text.data()),
        SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &copied) || copied > length ||
        !SendMessageTimeoutW(edit, WM_GETTEXTLENGTH, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK,
                            1000, &currentLength) || currentLength != copied) return false;
    text.resize(static_cast<size_t>(copied));
    return true;
}
bool AwaitBatchReport(const Child& child, BatchWindowSearch& search, std::wstring& report, DWORD limit,
                      bool requireFinished, unsigned count = 2) {
    const auto started = GetTickCount64();
    const auto suffix = std::to_wstring(count) + L" / " + std::to_wstring(count);
    while (GetTickCount64() - started < limit && WaitForSingleObject(child.p, 0) == WAIT_TIMEOUT) {
        if (!search.window) EnumWindows(FindBatchWindow, reinterpret_cast<LPARAM>(&search));
        DWORD owner = 0;
        if (search.window && GetWindowThreadProcessId(search.window, &owner) && owner == child.pid &&
            (!requireFinished || IsWindowEnabled(GetDlgItem(search.window, 329))) &&
            ReadBatchReport(search.window, report)) {
            if (!requireFinished || report.starts_with(L"Finished: " + suffix) ||
                report.starts_with(L"Завершено: " + suffix)) return true;
        }
        Sleep(100);
    }
    return false;
}
void BatchCancellationFixture(const std::wstring& first, const std::wstring& second) {
    Child child;
    if (!LaunchApp(Self(), L"--batch-gui-cancel-window " + lockpeek::QuoteArgument(first) + L" " +
        lockpeek::QuoteArgument(second), child)) {
        Check(false, "launch owned batch cancel fixture"); return;
    }
    BatchWindowSearch search{child.pid};
    std::wstring report;
    const bool ready = AwaitBatchReport(child, search, report, 10000, false);
    Check(ready, "actual batch cancellation fixture is visible");
    if (!ready) return;
    Check(!IsWindowEnabled(GetDlgItem(search.window, 327)) &&
          !IsWindowEnabled(GetDlgItem(search.window, 328)) &&
          !IsWindowEnabled(GetDlgItem(search.window, 329)),
          "batch handoff and clipboard controls remain disabled during active scan");
    // The test runner's isolated scan worker has an owned hang fault. The
    // production application has no such command or environment hook.
    const bool requested = ClickOwnedButton(search.window, IDOK);
    const bool finished = requested && AwaitBatchReport(child, search, report, 10000, true);
    const auto canceled = report.find(L"Canceled; result incomplete.") != std::wstring::npos ||
                          report.find(L"Отменено; результат неполный.") != std::wstring::npos;
    const auto notPublished = report.find(L"Holder observation not published for interrupted scan.") != std::wstring::npos ||
                              report.find(L"Наблюдение процессов прерванной проверки не опубликовано.") != std::wstring::npos;
    const bool noHolders = report.find(L"PID ") == std::wstring::npos &&
        report.find(L"Observed holders: ") == std::wstring::npos &&
        report.find(L"Наблюдаемые процессы: ") == std::wstring::npos;
    if (!(finished && canceled && notPublished && noHolders))
        std::fwprintf(stderr, L"Batch cancellation: requested=%d finished=%d canceled=%d omitted=%d noHolders=%d report=%ls\n",
                      requested, finished, canceled, notPublished, noHolders, report.c_str());
    Check(finished && canceled && notPublished && noHolders,
          "actual batch Cancel stops bounded scan work and reports incomplete observations without publishing interrupted holders");
    if (finished) Check(ClickOwnedButton(search.window, IDOK), "close canceled batch report");
    DWORD code = 0;
    Check(WaitForSingleObject(child.p, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(child.p, &code) && code == 1,
          "canceled batch report exits with incomplete status");
}
// Observe only a fresh direct child of the retained batch fixture, using
// its exact executable and creation time. Never terminate a discovered PID.
bool ObserveBatchHandoff(const Child& batch, HWND report, const std::wstring& exe,
                         const std::wstring& expectedPath) {
    FILETIME requested{};
    GetSystemTimeAsFileTime(&requested);
    if (!ClickOwnedButton(report, 328)) return false;
    const auto started = GetTickCount64();
    while (GetTickCount64() - started < 35000 &&
           WaitForSingleObject(batch.p, 0) == WAIT_TIMEOUT) {
        const Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (!snapshot.good() || !Process32FirstW(snapshot.get(), &entry)) return false;
        do {
            if (entry.th32ParentProcessID != batch.pid) continue;
            const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                             FALSE, entry.th32ProcessID));
            if (!process.good() || WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT) continue;
            FILETIME creation{}, exit{}, kernel{}, user{};
            std::wstring image(32768, L'\0');
            DWORD length = static_cast<DWORD>(image.size());
            if (!GetProcessTimes(process.get(), &creation, &exit, &kernel, &user) ||
                CompareFileTime(&creation, &requested) < 0 ||
                !QueryFullProcessImageNameW(process.get(), 0, image.data(), &length)) continue;
            image.resize(length);
            if (CompareStringOrdinal(image.c_str(), -1, exe.c_str(), -1, TRUE) != CSTR_EQUAL) continue;
            WindowSearch search{entry.th32ProcessID, nullptr};
            EnumWindows(FindAppWindow, reinterpret_cast<LPARAM>(&search));
            DWORD pid = 0;
            if (!search.window || !GetWindowThreadProcessId(search.window, &pid) ||
                pid != GetProcessId(process.get()) || !GetDlgItem(search.window, 109) ||
                !IsWindowEnabled(GetDlgItem(search.window, 102))) continue;
            const bool exact = ReadControlText(GetDlgItem(search.window, 109)) == expectedPath;
            // Ordinary cooperative close of the verified fixture descendant.
            if (WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT ||
                !GetWindowThreadProcessId(search.window, &pid) || pid != GetProcessId(process.get()))
                return false;
            PostMessageW(search.window, WM_CLOSE, 0, 0);
            return exact && WaitForSingleObject(process.get(), 8000) == WAIT_OBJECT_0;
        } while (Process32NextW(snapshot.get(), &entry));
        Sleep(100);
    }
    return false;
}
int BatchGuiFixture(wchar_t** argv) {
    using namespace lockpeek;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 20;
    const Handle first(CreateFileW(argv[3], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    const Handle second(CreateFileW(argv[4], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!first.good() || !second.good()) return 21;
    Child child;
    if (!LaunchApp(argv[2], L"--files " + QuoteArgument(argv[3]) + L" " + QuoteArgument(argv[4]), child)) return 22;
    BatchWindowSearch search{child.pid};
    std::wstring report;
    const bool finished = AwaitBatchReport(child, search, report, 145000, true);
    Check(finished, "actual ordinary batch GUI completes both file observations");
    if (finished && search.window) {
        Check((report.find(L"Handle-only scan: mapped EXE/DLL/data not checked.") != std::wstring::npos &&
               report.find(L"Inspect file starts a fresh single-file scan") != std::wstring::npos) ||
              (report.find(L"Только дескрипторы: отображённые EXE/DLL и данные не проверяются.") != std::wstring::npos &&
               report.find(L"запускает новую одиночную проверку") != std::wstring::npos),
              "actual read-only report explains mapping coverage and fresh-scan path");
        const auto marker = L"PID " + std::to_wstring(GetCurrentProcessId()) + L" [File ID]";
        const size_t a = report.find(argv[3]), b = report.find(argv[4]);
        const size_t firstHit = report.find(marker, a);
        Check(a != std::wstring::npos && b != std::wstring::npos && a < b &&
              firstHit != std::wstring::npos && firstHit < b &&
              report.find(marker, b) != std::wstring::npos,
              "actual batch GUI reports both exact files and owned holder identity");
        const HWND filePicker = GetDlgItem(search.window, 327);
        const HWND inspect = GetDlgItem(search.window, 328);
        const HWND copy = GetDlgItem(search.window, 329);
        DWORD_PTR count = 0, selected = 0;
        Check(filePicker && inspect && copy && IsWindowEnabled(filePicker) && IsWindowEnabled(copy) &&
              !IsWindowEnabled(inspect) &&
              SendMessageTimeoutW(filePicker, CB_GETCOUNT, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &count) &&
              count == 2 &&
              SendMessageTimeoutW(filePicker, CB_GETCURSEL, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &selected) &&
              selected == static_cast<DWORD_PTR>(CB_ERR),
              "actual batch report exposes two fresh-scan choices and requires explicit selection");
        DWORD_PTR ignored = 0;
        Check(filePicker && inspect &&
              SendMessageTimeoutW(filePicker, CB_SETCURSEL, 1, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &ignored) &&
              ignored == 1 &&
              SendMessageTimeoutW(search.window, WM_COMMAND, MAKEWPARAM(327, CBN_SELCHANGE),
                                  reinterpret_cast<LPARAM>(filePicker), SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &ignored) &&
              IsWindowEnabled(inspect),
              "actual batch selection enables explicit new-file scan");
        if (inspect && IsWindowEnabled(inspect))
            Check(ObserveBatchHandoff(child, search.window, argv[2], argv[4]),
                  "actual batch handoff opens a fresh ordinary scan of the selected second file and exits normally");
        Check(ClickOwnedButton(search.window, IDOK), "actual ordinary batch report closes");
    } else if (search.window) PostMessageW(search.window, WM_CLOSE, 0, 0);
    DWORD code = 0;
    Check(WaitForSingleObject(child.p, 5000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.p, &code) && (code == 0 || code == 1),
        "actual ordinary batch GUI exits normally");
    if (!failures) BatchCancellationFixture(argv[3], argv[4]);
    std::printf("BATCH GUI FAILURES: %d\n", failures);
    return failures ? 1 : 0;
}

int FolderGuiFixture(wchar_t** argv) {
    using namespace lockpeek;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 20;
    const Handle first(CreateFileW(argv[3], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    const Handle second(CreateFileW(argv[4], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!first.good() || !second.good()) return 21;
    Child child;
    if (!LaunchApp(argv[2], L"--folder " + QuoteArgument(argv[6]), child)) return 22;
    BatchWindowSearch search{child.pid};
    std::wstring report;
    const bool finished = AwaitBatchReport(child, search, report, 145000, true, 3);
    Check(finished, "actual ordinary folder GUI completes three direct file observations");
    if (finished) {
        Check((report.find(L"Handle-only scan: mapped EXE/DLL/data not checked.") != std::wstring::npos &&
               report.find(L"Inspect file starts a fresh single-file scan") != std::wstring::npos) ||
              (report.find(L"Только дескрипторы: отображённые EXE/DLL и данные не проверяются.") != std::wstring::npos &&
               report.find(L"запускает новую одиночную проверку") != std::wstring::npos),
              "actual read-only report explains mapping coverage and fresh-scan path");
        const bool directScope = (report.find(L"Subdirectories excluded: 1") != std::wstring::npos ||
            report.find(L"Исключено подпапок: 1") != std::wstring::npos) &&
            report.find(L"excluded.txt") == std::wstring::npos;
        const bool alias = report.find(L"Same file identity as an earlier entry.") != std::wstring::npos ||
            report.find(L"Тот же идентификатор файла, что у предыдущей записи.") != std::wstring::npos;
        Check(directScope && alias, "actual folder GUI reports direct scope and identity alias");
        const auto marker = L"PID " + std::to_wstring(GetCurrentProcessId()) + L" [File ID]";
        std::vector<size_t> positions;
        for (int i = 3; i <= 5; ++i) positions.push_back(report.find(argv[i]));
        std::sort(positions.begin(), positions.end());
        bool holders = positions.back() != std::wstring::npos &&
            positions[0] < positions[1] && positions[1] < positions[2];
        for (size_t i = 0; holders && i < positions.size(); ++i) {
            const size_t hit = report.find(marker, positions[i]);
            holders = hit != std::wstring::npos && (i + 1 == positions.size() || hit < positions[i + 1]);
        }
        Check(holders, "actual folder GUI attributes held files to their matching identities");
        if (!(directScope && alias && holders))
            std::fwprintf(stderr, L"Folder report: direct=%d alias=%d holders=%d length=%zu report=%ls\n",
                          directScope, alias, holders, report.size(), report.c_str());
        DWORD_PTR count = 0;
        const HWND picker = GetDlgItem(search.window, 327);
        Check(picker && IsWindowEnabled(picker) && !IsWindowEnabled(GetDlgItem(search.window, 328)) &&
              SendMessageTimeoutW(picker, CB_GETCOUNT, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &count) &&
              count == 3, "actual folder report exposes only three direct-file fresh-scan choices");
        Check(ClickOwnedButton(search.window, IDOK), "close actual ordinary folder report");
    } else if (search.window) PostMessageW(search.window, WM_CLOSE, 0, 0);
    DWORD code = 0;
    Check(WaitForSingleObject(child.p, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(child.p, &code) &&
          (code == 0 || code == 1), "actual ordinary folder GUI exits normally");
    std::printf("FOLDER GUI FAILURES: %d\n", failures);
    return failures ? 1 : 0;
}

int FolderEnumerationFixture(wchar_t** argv) {
    using namespace lockpeek;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 20;
    const std::unique_ptr<FolderResult> limitedStorage(new FolderResult(RunIsolatedFolder(argv[2], nullptr)));
    const auto& limited = *limitedStorage;
    Check(!limited.canceled && !limited.timeout && !limited.wire.error &&
          limited.wire.flags == 1 && limited.wire.count == kFolderMaxFiles &&
          limited.wire.visited == kFolderMaxFiles + 1 &&
          !limited.wire.subdirectories && !limited.wire.skipped,
          "actual ordinary folder enumeration reports file limit instead of full coverage");
    const std::unique_ptr<FolderResult> emptyStorage(new FolderResult(RunIsolatedFolder(argv[3], nullptr)));
    const auto& empty = *emptyStorage;
    Check(!empty.wire.error && !empty.canceled && !empty.timeout &&
          !empty.wire.flags && !empty.wire.count && !empty.wire.visited,
          "actual ordinary empty folder enumeration has no direct children");
    const std::unique_ptr<FolderResult> missingStorage(new FolderResult(RunIsolatedFolder(argv[4], nullptr)));
    const auto& missing = *missingStorage;
    Check(missing.wire.error && !missing.wire.count,
          "actual ordinary missing directory fails without child evidence");
    volatile LONG canceled = 1;
    const std::unique_ptr<FolderResult> stoppedStorage(new FolderResult(RunIsolatedFolder(argv[2], &canceled)));
    const auto& stopped = *stoppedStorage;
    Check(stopped.canceled && stopped.wire.error && !stopped.wire.count,
          "actual ordinary folder worker cancellation refuses child evidence");
    std::printf("FOLDER ENUMERATION FAILURES: %d\n", failures);
    return failures ? 1 : 0;
}


int ExplorerMenuFixture(const std::wstring& exe) {
    using namespace lockpeek;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 20;
    constexpr wchar_t fileKey[] = L"Software\\Classes\\*\\shell\\StanleyLl0yd.LockPeek.CheckFile";
    constexpr wchar_t folderKey[] = L"Software\\Classes\\Directory\\shell\\StanleyLl0yd.LockPeek.CheckFolder";
    constexpr wchar_t prefs[] = L"Software\\StanleyLl0yd\\LockPeek";
    const auto absent = [](const wchar_t* path) {
        HKEY key = nullptr;
        const auto status = RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_QUERY_VALUE, &key);
        if (key) RegCloseKey(key);
        return status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND;
    };
    const auto read = [](const std::wstring& path, const wchar_t* name) {
        std::wstring value(32768, L'\0');
        DWORD bytes = static_cast<DWORD>(value.size() * sizeof(wchar_t));
        if (RegGetValueW(HKEY_CURRENT_USER, path.c_str(), name, RRF_RT_REG_SZ,
            nullptr, value.data(), &bytes) != ERROR_SUCCESS || bytes < sizeof(wchar_t) ||
            bytes % sizeof(wchar_t) || bytes > value.size() * sizeof(wchar_t) ||
            value[bytes / sizeof(wchar_t) - 1] != L'\0') return std::wstring{};
        return std::wstring(value.c_str());
    };
    const auto command = [&](const wchar_t* key, const wchar_t* mode) {
        const auto actual = read(std::wstring(key) + L"\\command", nullptr);
        const auto expected = QuoteArgument(exe) + mode;
        const auto owner = read(key, L"LockPeekOwner");
        const auto model = read(key, L"MultiSelectModel");
        const bool same = actual == expected;
        std::printf("MENU command %ls exact=%d owner=%d model=%d\n",
            mode, same, owner == L"StanleyLl0yd/LockPeek", model == L"Single");
        if (!same) std::printf("MENU command actual=[%ls] expected=[%ls]\n",
            actual.c_str(), expected.c_str());
        return same && owner == L"StanleyLl0yd/LockPeek" && model == L"Single";
    };
    const auto run = [&](const wchar_t* mode, DWORD expected) {
        Child child;
        DWORD code = UINT32_MAX;
        const bool launched = LaunchApp(exe, mode, child);
        const DWORD wait = launched ? WaitForSingleObject(child.p, 10000) : WAIT_FAILED;
        const bool observed = wait == WAIT_OBJECT_0 && GetExitCodeProcess(child.p, &code);
        std::printf("MENU mode=%ls launched=%d wait=%lu observed=%d code=%lu expected=%lu\n",
            mode, launched, static_cast<unsigned long>(wait), observed,
            static_cast<unsigned long>(code), static_cast<unsigned long>(expected));
        return observed && code == expected;
    };
    const auto optedOut = [&] {
        DWORD value = 0, bytes = sizeof(value);
        return RegGetValueW(HKEY_CURRENT_USER, prefs, L"ExplorerMenuDisabled", RRF_RT_REG_DWORD,
            nullptr, &value, &bytes) == ERROR_SUCCESS && value == 1;
    };
    // Only the explicit disposable ordinary-profile CI invokes this fixture.
    // Refuse preexisting verb paths or an existing opt-out record.
    DWORD value = 0, bytes = sizeof(value);
    const auto prefStatus = RegGetValueW(HKEY_CURRENT_USER, prefs, L"ExplorerMenuDisabled",
        RRF_RT_REG_DWORD, nullptr, &value, &bytes);
    if (!absent(fileKey) || !absent(folderKey) ||
        (prefStatus != ERROR_FILE_NOT_FOUND && prefStatus != ERROR_PATH_NOT_FOUND)) return 21;
    bool registered = false, complete = false;
    const auto completeRegistration = [&] {
        const DWORD status = QueryExplorerMenu(registered, &complete);
        std::printf("MENU query status=%lu owned=%d complete=%d\n",
            static_cast<unsigned long>(status), registered, complete);
        return status == ERROR_SUCCESS && registered && complete;
    };
    Check(run(L"--register-menu", ERROR_SUCCESS), "actual ordinary EXE registers menu");
    Check(command(fileKey, L" --file \"%1\""), "exact owned single-selection file command");
    Check(command(folderKey, L" --folder \"%1\""), "exact owned single-selection folder command");
    Check(completeRegistration(), "combined registration reports complete");
    // Remove only the test-created folder command in the disposable profile;
    // the owner marker remains, but the menu is no longer fully installed.
    Check(RegDeleteKeyW(HKEY_CURRENT_USER, (std::wstring(folderKey) + L"\\command").c_str()) == ERROR_SUCCESS &&
        QueryExplorerMenu(registered, &complete) == ERROR_SUCCESS && registered && !complete,
        "owned marker without command reports partial registration");
    Check(run(L"--register-menu", ERROR_SUCCESS), "actual EXE refresh succeeds");
    Check(command(folderKey, L" --folder \"%1\""), "refresh repairs exact folder command");
    Check(completeRegistration(), "refresh restores complete status");
    Check(run(L"--unregister-menu", ERROR_SUCCESS) && absent(fileKey) && absent(folderKey) && optedOut(),
        "actual ordinary EXE removes both entries and remembers opt-out");
    Check(EnsureExplorerMenu() == ERROR_SUCCESS && absent(fileKey) && absent(folderKey),
        "ordinary tray registration respects previous opt-out");
    if (failures) {
        std::printf("EXPLORER MENU FAILURES: %d\n", failures);
        return 1;
    }
    HKEY collision = nullptr;
    DWORD disposition = 0;
    const auto created = RegCreateKeyExW(HKEY_CURRENT_USER, folderKey, 0, nullptr, 0,
        KEY_SET_VALUE, nullptr, &collision, &disposition);
    constexpr wchar_t sentinel[] = L"LockPeek-owned-test-collision";
    if (created != ERROR_SUCCESS || disposition != REG_CREATED_NEW_KEY) {
        if (collision) RegCloseKey(collision);
        return 22;
    }
    const auto written = RegSetValueExW(collision, L"LockPeekOwner", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(sentinel), sizeof(sentinel));
    RegCloseKey(collision);
    if (written != ERROR_SUCCESS) return 23;
    Check(run(L"--register-menu", ERROR_ACCESS_DENIED) && absent(fileKey) &&
        read(folderKey, L"LockPeekOwner") == sentinel && optedOut(),
        "known foreign folder entry refuses installation without changing file entry");
    // Simulate an interrupted earlier file-only installation in this
    // disposable profile. A foreign folder must not prevent owned cleanup.
    HKEY partial = nullptr;
    disposition = 0;
    const auto partialCreated = RegCreateKeyExW(HKEY_CURRENT_USER, fileKey, 0, nullptr, 0,
        KEY_SET_VALUE, nullptr, &partial, &disposition);
    constexpr wchar_t owner[] = L"StanleyLl0yd/LockPeek";
    if (partialCreated != ERROR_SUCCESS || disposition != REG_CREATED_NEW_KEY) {
        if (partial) RegCloseKey(partial);
        return 24;
    }
    const auto partialWritten = RegSetValueExW(partial, L"LockPeekOwner", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(owner), sizeof(owner));
    RegCloseKey(partial);
    if (partialWritten != ERROR_SUCCESS) return 25;
    Check(QueryExplorerMenu(registered, &complete) == ERROR_ACCESS_DENIED && registered && !complete,
        "query retains owned partial status despite foreign entry");
    Check(run(L"--unregister-menu", ERROR_ACCESS_DENIED) && absent(fileKey) &&
        read(folderKey, L"LockPeekOwner") == sentinel && optedOut(),
        "owned file entry is removed; foreign folder entry and opt-out remain");
    // Delete only the test-created leaf with its exact marker, never a tree.
    Check(read(folderKey, L"LockPeekOwner") == sentinel &&
        RegDeleteKeyW(HKEY_CURRENT_USER, folderKey) == ERROR_SUCCESS,
        "remove only owned collision fixture leaf");
    if (!failures) {
        Check(run(L"--register-menu", ERROR_SUCCESS) &&
            command(fileKey, L" --file \"%1\"") && command(folderKey, L" --folder \"%1\""),
            "explicit re-enable restores both owned entries");
        Check(run(L"--unregister-menu", ERROR_SUCCESS) && absent(fileKey) && absent(folderKey) && optedOut(),
            "finish with both owned entries removed");
    }
    std::printf("EXPLORER MENU FAILURES: %d\n", failures);
    return failures ? 1 : 0;
}

int DiagnosticOwnedFixture(wchar_t** argv) {
    using namespace lockpeek;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 20;
    const bool mapping = std::wstring_view(argv[1]) == L"--cli-mapping-fixture";
    const Handle first(mapping ? nullptr : CreateFileW(argv[3], GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    const Handle second(mapping ? nullptr : CreateFileW(argv[4], GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    struct MappingView {
        void* view = nullptr;
        ~MappingView() { if (view) UnmapViewOfFile(view); }
    } retained;
    if (mapping) {
        const Handle data(CreateFileW(argv[3], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!data.good()) return 21;
        const Handle section(CreateFileMappingW(data.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
        if (!section.good()) return 21;
        retained.view = MapViewOfFile(section.get(), FILE_MAP_READ, 0, 0, 0);
        if (!retained.view) return 21;
    } else if (!first.good() || !second.good()) return 21;
    const bool routing = std::wstring_view(argv[1]) == L"--cli-owned-fixture";
    const auto eventPrefix = L"Local\\LockPeekGroupFixture-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    const auto readyName = eventPrefix + L"-ready", stopName = eventPrefix + L"-stop";
    const Handle ready(routing ? CreateEventW(nullptr, TRUE, FALSE, readyName.c_str()) : nullptr);
    const bool readyNew = ready.good() && GetLastError() != ERROR_ALREADY_EXISTS;
    const Handle stop(routing ? CreateEventW(nullptr, TRUE, FALSE, stopName.c_str()) : nullptr);
    const bool stopNew = stop.good() && GetLastError() != ERROR_ALREADY_EXISTS;
    Child secondHolder;
    struct Release { HANDLE event; ~Release() { if (event) SetEvent(event); } } release{stop.get()};
    if (routing) {
        if (!readyNew || !stopNew ||
            !LaunchHold(argv[4], readyName, stopName, secondHolder, true) ||
            WaitForSingleObject(ready.get(), 10000) != WAIT_OBJECT_0) return 28;
        std::fprintf(stderr, "GROUP_SECOND_HOLDER=%lu\n", static_cast<unsigned long>(secondHolder.pid));
        std::fflush(stderr);

        // A missing file inside a group must fall back individually, while
        // the two other paths keep shared, independently attributed evidence.
        const std::vector<std::wstring> mixed{argv[3], argv[6], argv[4]};
        const auto group = RunIsolatedDiagnosticGroup(mixed, nullptr);
        const auto hasPid = [](const ScanResult& row, DWORD pid) {
            return std::any_of(row.hits.begin(), row.hits.end(), [pid](const Hit& hit) {
                return hit.pid == pid && hit.match == Match::FileId;
            });
        };
        std::fprintf(stderr, "GROUP_MIXED_ROWS=%zu parent=%lu second=%lu\n",
            group.size(), static_cast<unsigned long>(GetCurrentProcessId()),
            static_cast<unsigned long>(secondHolder.pid));
        for (size_t i = 0; i < group.size(); ++i) {
            const auto& row = group[i];
            std::fprintf(stderr, "GROUP_ROW %zu win32=%lu nt=%u identity=%d partial=%d timeout=%d canceled=%d targets=%u snapshots=%u hits=%zu parent=%d second=%d\n",
                i, static_cast<unsigned long>(row.win32Error), row.ntstatus,
                row.targetIdentityAvailable, row.partial, row.timeout, row.canceled,
                row.groupTargetCount, row.groupSnapshotCount, row.hits.size(),
                hasPid(row, GetCurrentProcessId()), hasPid(row, secondHolder.pid));
        }
        std::fflush(stderr);
        if (group.size() != 3 || !group[0].targetIdentityAvailable ||
            !group[2].targetIdentityAvailable || group[0].groupTargetCount != 2 ||
            group[2].groupTargetCount != 2 || group[0].groupSnapshotCount != 2 ||
            group[2].groupSnapshotCount != 2 || !hasPid(group[0], GetCurrentProcessId()) ||
            !hasPid(group[2], GetCurrentProcessId()) || hasPid(group[0], secondHolder.pid) ||
            !hasPid(group[2], secondHolder.pid) || !group[1].win32Error ||
            group[1].targetIdentityAvailable || group[1].groupTargetCount ||
            !group[1].hits.empty()) return 29;
        std::fputs("GROUP_MIXED_FALLBACK=PASS\n", stderr);
        std::fflush(stderr);

        // Fault only after the actual retained second holder is observed.
        {
            const std::vector<std::wstring> progressPaths{argv[4], argv[3], argv[4]};
            const TargetIdentity expected{group[2].targetVolume, group[2].targetFileId};
            const TargetIdentity unrelated{group[0].targetVolume, group[0].targetFileId};
            const auto eventName = eventPrefix + L"-progress";
            const Handle progressEvent(CreateEventW(nullptr, TRUE, FALSE, eventName.c_str()));
            if (!progressEvent.good() || GetLastError() == ERROR_ALREADY_EXISTS) return 30;
            struct ClearGroupFault {
                ~ClearGroupFault() {
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", nullptr);
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_PID", nullptr);
                    SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_READY", nullptr);
                }
            } clearGroupFault{};
            const auto retains = [&](const std::vector<ScanResult>& rows) {
                if (rows.size() != 3 || WaitForSingleObject(secondHolder.p, 0) != WAIT_TIMEOUT) return false;
                for (size_t i = 0; i < rows.size(); ++i) {
                    const auto& row = rows[i];
                    const bool observed = std::any_of(row.provisional.begin(), row.provisional.end(),
                        [&](const ProvisionalHit& hit) {
                            return hit.pid == secondHolder.pid && hit.creation && hit.match == Match::FileId;
                        });
                    if (!row.partial || row.targetIdentityAvailable || !row.hits.empty() ||
                        NoMatchingHandlesObserved(row) ||
                        D3SelectionFor(row, 0, 1, GetCurrentProcessId()) ||
                        D4ReviewSelectionFor(row, 0, 1, GetCurrentProcessId(), true) ||
                        observed != (i != 1)) return false;
                    if (i != 1 && (!row.provisionalIdentity || *row.provisionalIdentity != expected)) return false;
                    if (i == 1 && row.provisionalIdentity && *row.provisionalIdentity != unrelated) return false;
                }
                return true;
            };
            if (!SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_PID", std::to_wstring(secondHolder.pid).c_str()) ||
                !SetEnvironmentVariableW(L"LOCKPEEK_TEST_PROGRESS_READY", eventName.c_str()) ||
                !SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", L"progress-exit")) return 30;
            const auto exited = RunIsolatedDiagnosticGroup(progressPaths, nullptr);
            if (!retains(exited) || exited[0].win32Error != ERROR_GEN_FAILURE) {
                std::fputs("GROUP_PROGRESS_EXIT=FAIL\n", stderr); return 30;
            }
            if (!SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", L"progress-hang")) return 30;
            const auto timed = RunIsolatedDiagnosticGroup(progressPaths, nullptr);
            if (!retains(timed) || !timed[0].timeout || timed[0].canceled ||
                WaitForSingleObject(progressEvent.get(), 0) != WAIT_OBJECT_0) {
                std::fputs("GROUP_PROGRESS_WATCHDOG=FAIL\n", stderr); return 30;
            }
            if (!ResetEvent(progressEvent.get())) return 30;
            volatile LONG canceled = 0;
            bool signaled = false;
            std::jthread cancelThread([&] {
                signaled = WaitForSingleObject(progressEvent.get(), 15000) == WAIT_OBJECT_0;
                InterlockedExchange(&canceled, 1);
            });
            const auto stopped = RunIsolatedDiagnosticGroup(progressPaths, &canceled);
            cancelThread.join();
            if (!signaled || !retains(stopped) || !stopped[0].canceled) {
                std::fputs("GROUP_PROGRESS_CANCEL=FAIL\n", stderr); return 30;
            }
            std::fputs("GROUP_PROGRESS_INTERRUPTION=PASS\n", stderr);
            std::fflush(stderr);
        }
    }
    HANDLE inheritedRaw = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_OUTPUT_HANDLE), GetCurrentProcess(),
                         &inheritedRaw, 0, TRUE, DUPLICATE_SAME_ACCESS)) return 22;
    const Handle output(inheritedRaw);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    const Handle input(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    const Handle error(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!input.good() || !error.good()) return 23;
    SIZE_T size = 0;
    if (InitializeProcThreadAttributeList(nullptr, 1, 0, &size) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || !size) return 24;
    std::vector<std::byte> storage(size);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!attributes || !InitializeProcThreadAttributeList(attributes, 1, 0, &size)) return 24;
    struct Guard { LPPROC_THREAD_ATTRIBUTE_LIST p; ~Guard() { DeleteProcThreadAttributeList(p); } } guard{attributes};
    HANDLE handles[]{output.get(), input.get(), error.get()};
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles,
                                   sizeof(handles), nullptr, nullptr)) return 25;
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdOutput = output.get();
    si.StartupInfo.hStdInput = input.get();
    si.StartupInfo.hStdError = error.get();
    si.lpAttributeList = attributes;
    const bool folder = std::wstring_view(argv[1]) == L"--cli-folder-fixture";
    const bool wait = std::wstring_view(argv[1]) == L"--cli-wait-fixture";
    std::wstring command = QuoteArgument(argv[2]) + (folder ? L" --diagnose-folder" : wait ? L" --wait-file" : L" --diagnose");
    if (mapping) command += L" " + QuoteArgument(argv[3]);
    else if (wait) command += L" " + QuoteArgument(argv[5]) + L" " + QuoteArgument(argv[3]);
    else if (folder) command += L" " + QuoteArgument(argv[5]);
    else for (int i = 3; i <= 6; ++i) command += L" " + QuoteArgument(argv[i]);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(argv[2], command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                        &si.StartupInfo, &pi)) return 26;
    Child child;
    child.p = pi.hProcess; child.t = pi.hThread; child.pid = pi.dwProcessId;
    DWORD code = 0;
    if (WaitForSingleObject(child.p, 150000) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(child.p, &code)) return 27;
    if (routing) {
        DWORD holderCode = 0;
        if (WaitForSingleObject(secondHolder.p, 0) != WAIT_TIMEOUT || !SetEvent(stop.get()) ||
            WaitForSingleObject(secondHolder.p, 10000) != WAIT_OBJECT_0 ||
            !GetExitCodeProcess(secondHolder.p, &holderCode) || holderCode) return 30;
    }
    return static_cast<int>(code);
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wstring_view(argv[1]) == L"--ipc-mutations")
        return IpcMutationTests() ? 1 : 0;
    if (argc == 3 && std::wstring_view(argv[1]) == L"--explorer-menu-fixture")
        return ExplorerMenuFixture(argv[2]);
    if ((argc == 4 && std::wstring_view(argv[1]) == L"--cli-mapping-fixture") ||
        (argc == 7 && std::wstring_view(argv[1]) == L"--cli-owned-fixture") ||
        (argc == 6 && (std::wstring_view(argv[1]) == L"--cli-folder-fixture" ||
                       std::wstring_view(argv[1]) == L"--cli-wait-fixture")))
        return DiagnosticOwnedFixture(argv);
    if (argc == 3 && std::wstring_view(argv[1]) == L"--folder-worker")
        return lockpeek::RunFolderWorker(argv[2]);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--batch-gui-cancel-window") {
        if (!SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", L"hang")) return 5;
        const std::vector<std::wstring> paths{argv[2], argv[3]};
        return lockpeek::RunBatchDialog(paths);
    }
    if (argc == 5 && std::wstring_view(argv[1]) == L"--batch-gui-fixture")
        return BatchGuiFixture(argv);
    if (argc == 7 && std::wstring_view(argv[1]) == L"--folder-gui-fixture")
        return FolderGuiFixture(argv);
    if (argc == 5 && std::wstring_view(argv[1]) == L"--folder-enumeration-fixture")
        return FolderEnumerationFixture(argv);
    if (argc == 7 && std::wstring_view(argv[1]) == L"--m4c-owned-c1") return M4CScopedChild(argv);
    if (argc == 8 && std::wstring_view(argv[1]) == L"--m4c-owned-d4") return M4DOwnedChild(argv);
    if (argc == 5 && std::wstring_view(argv[1]) == L"--d4-hold-two")
        return D4HoldSameTwo(argv[2], argv[3], argv[4]);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--d4-hold-none")
        return D4HoldNonFile(argv[2], argv[3]);
    if (argc == 9 && std::wstring_view(argv[1]) == L"--d4-hold-switch")
        return D4HoldSwitch(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], argv[8]);
    if (argc == 6 && std::wstring_view(argv[1]) == L"--d4-preflight-worker")
        return lockpeek::RunD4PreflightWorker(argv[2], argv[3], argv[4], argv[5], {}, false);
    if (argc == 7 && std::wstring_view(argv[1]) == L"--d4-pinned-preflight-worker")
        return lockpeek::RunD4PreflightWorker(argv[2], argv[3], argv[4], argv[5], argv[6], true);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--m4d-owned-baseline")
        return M4DOwnedClosureTests() ? 1 : 0;
    if (argc == 2 && std::wstring_view(argv[1]) == L"--m4c-ci") {
        OwnedRemoteMappingTests(true);
        failures += M4CScopedEvidenceTests(true);
        D3OwnedExecutionTests(true);
        const int d4FailuresBefore = failures;
        D4OwnedExecutionTests(true);
        std::printf("D4 HOSTED FAILURES: %d\n", failures - d4FailuresBefore);
        if (!failures) D3ClientUiFixture({}, true);
        else std::puts("D3 HOSTED UI NOT RUN: required backend evidence failed");
        std::printf("D3 HOSTED FAILURES: %d\n", failures);
        const int d4UiFailuresBefore = failures;
        if (!failures) D3ClientUiFixture({}, true, true);
        else std::puts("D4 HOSTED UI NOT RUN: required backend or D3 UI evidence failed");
        std::printf("D4 HOSTED UI FAILURES: %d\n", failures - d4UiFailuresBefore);
        return failures ? 1 : 0;
    }
    if ((argc == 2 || argc == 3) && std::wstring_view(argv[1]) == L"--m4c-c1") {
        failures += M4CScopedEvidenceTests(true);
        D3OwnedExecutionTests(true);
        D4OwnedExecutionTests(true);
        if (argc == 3 && !failures) D3ClientUiFixture(argv[2]);
        else if (argc == 2) std::puts("D3 UI NOT RUN: backend-only invocation is not consolidated acceptance");
        else std::puts("D3 UI NOT RUN: required backend evidence failed");
        std::printf("D3 %s FAILURES: %d\n", argc == 3 ? "CONSOLIDATED CLIENT" : "BACKEND", failures);
        return failures ? 1 : 0;
    }
    if (argc == 2 && std::wstring_view(argv[1]) == L"--mapping-resource-smoke")
        return MappingResourceSmoke();
    if (argc == 3 && std::wstring_view(argv[1]) == L"--resource-attribution")
        return ResourceAttribution(argv[2]);
    if (argc == 2 && std::wstring_view(argv[1]) == L"--integration-lock-busy") {
        const lockpeek::IntegrationLock lock;
        return lock.error() == ERROR_BUSY ? 0 : 11;
    }
    if (argc == 2 && std::wstring_view(argv[1]) == L"--integration-lock-free") {
        const lockpeek::IntegrationLock lock;
        return lock.error() == ERROR_SUCCESS ? 0 : 12;
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--tray-lifecycle-smoke") {
        TrayLifecycleSmoke(argv[2]);
        FileInvocationSmoke(argv[2]);
        Check(lockpeek::RunUiCompletionRegression(GetModuleHandleW(nullptr), Check) == 0,
              "native completion regression window created and cleaned up");
        std::printf("TRAY LIFECYCLE SMOKE FAILURES: %d\n", failures);
        return failures ? 10 : 0;
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--resource-soak-failure-fixture") {
        bool observed = false;
        GuiSoakScreeningTests();
        if (!failures) FileInvocationSmoke(argv[2], ResourceSoak::FailureFixture, &observed);
        const bool expectedFailure = observed && failures == 1;
        std::printf("RESOURCE SOAK FAILURE FIXTURE: %s failures=%d\n",
                    expectedFailure ? "EXPECTED_FAILURE" : "UNQUALIFIED", failures);
        return expectedFailure ? 10 : 13;
    }
    if (argc == 3 && (std::wstring_view(argv[1]) == L"--resource-soak-smoke" ||
                      std::wstring_view(argv[1]) == L"--resource-soak")) {
        const auto mode = std::wstring_view(argv[1]) == L"--resource-soak" ?
            ResourceSoak::Sustained : ResourceSoak::Smoke;
        GuiSoakScreeningTests();
        if (!failures) FileInvocationSmoke(argv[2], mode);
        std::printf("RESOURCE SOAK FAILURES: %d\n", failures);
        return failures ? 10 : 0;
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--gui-message-smoke") {
        wchar_t* end = nullptr;
        const unsigned long long raw = std::wcstoull(argv[2], &end, 10);
        if (!raw || !end || *end != L'\0') return 6;
        HWND window = reinterpret_cast<HWND>(static_cast<uintptr_t>(raw));
        if (!IsWindow(window)) return 7;
        // Invalid pointer payloads must not be read, deleted, or trusted.
        if (!PostMessageW(window, WM_APP + 7, 0, 1) ||
            !PostMessageW(window, WM_APP + 7, 42, 2)) return 8;
        GuiLayoutSmoke(window);
        std::printf("GUI LAYOUT SMOKE FAILURES: %d\n", failures);
        return failures ? 9 : 0;
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--d4-retained-file-worker")
        return lockpeek::RunD4RetainedFileWorker(argv[2]);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--d3-final-file-worker")
        return lockpeek::RunD3FinalFileWorker(argv[2], argv[3]);
    if (argc == 6 && std::wstring_view(argv[1]) == L"--d3-preflight-worker" && argv[5][0])
        return lockpeek::RunD3ReviewWorker(argv[2], argv[3], argv[4], argv[5]);
    if (argc == 5 && std::wstring_view(argv[1]) == L"--d3-review-worker")
        return lockpeek::RunD3ReviewWorker(argv[2], argv[3], argv[4]);
    if (argc == 3 && std::wstring_view(argv[1]) == L"--service-worker") {
        wchar_t fault[32]{};
        const DWORD length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_SERVICE_FAULT", fault,
                                                     static_cast<DWORD>(std::size(fault)));
        if (length && length < std::size(fault)) {
            const std::wstring_view mode(fault);
            if (mode == L"hang") { Sleep(60000); return 5; }
            if (mode == L"short" || mode == L"oversized" || mode == L"wrong-identity") {
                auto wireStorage = std::make_unique<lockpeek::WireServiceResult>();
                auto& wire = *wireStorage;
                wire.size = sizeof(wire);
                wire.count = 1;
                wire.entries[0] = {1, 0, 1};
                auto bytesStorage = std::make_unique<std::array<std::byte, sizeof(wire) + 1>>();
                auto& bytes = *bytesStorage;
                std::memcpy(bytes.data(), &wire, sizeof(wire));
                DWORD size = static_cast<DWORD>(sizeof(wire));
                if (mode == L"short") --size;
                if (mode == L"oversized") ++size;
                DWORD written = 0;
                return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), size, &written, nullptr) &&
                       written == size ? 0 : 6;
            }
        }
        return lockpeek::RunServiceWorker(argv[2]);
    }
    if (argc == 4 && std::wstring(argv[1]) == L"--delete-probe-worker") {
        wchar_t fault[32]{};
        const DWORD length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_DELETE_PROBE_FAULT", fault,
                                                     static_cast<DWORD>(std::size(fault)));
        if (length && length < std::size(fault)) {
            if (std::wstring_view(fault) == L"hang") { Sleep(60000); return 5; }
            if (std::wstring_view(fault) == L"oversized") {
                auto bytesStorage = std::make_unique<std::array<std::byte, sizeof(lockpeek::WireDeleteProbe) + 1>>();
                auto& bytes = *bytesStorage;
                DWORD written = 0;
                return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), static_cast<DWORD>(bytes.size()),
                                 &written, nullptr) && written == bytes.size() ? 0 : 6;
            }
        }
        return lockpeek::RunDeleteProbeWorker(argv[2], argv[3]);
    }
    if (argc >= 4 && argc <= static_cast<int>(lockpeek::kScanGroupSize) + 2 &&
        std::wstring_view(argv[1]) == L"--group-worker") {
        wchar_t fault[32]{};
        const DWORD length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", fault,
                                                     static_cast<DWORD>(std::size(fault)));
        if (length && length < std::size(fault) && std::wstring_view(fault) == L"hang") {
            Sleep(60000); return 5;
        }
        const std::vector<std::wstring> paths(argv + 2, argv + argc);
        return lockpeek::RunDiagnosticGroupWorker(paths);
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--scan-worker") {
        wchar_t fault[32]{};
        const DWORD length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", fault,
                                                     static_cast<DWORD>(std::size(fault)));
        if (length && length < std::size(fault)) {
            const std::wstring_view mode(fault);
            if (mode == L"hang") { Sleep(60000); return 5; }
            if (mode == L"valid" || mode == L"short" || mode == L"oversized") {
                auto wireStorage = std::make_unique<lockpeek::WireResult>();
                auto& wire = *wireStorage;
                wire.size = sizeof(wire);
                auto bytesStorage = std::make_unique<std::array<std::byte, sizeof(wire) + 1>>();
                auto& bytes = *bytesStorage;
                std::memcpy(bytes.data(), &wire, sizeof(wire));
                DWORD size = static_cast<DWORD>(sizeof(wire));
                if (mode == L"oversized") ++size;
                if (mode == L"short") --size;
                DWORD written = 0;
                return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), size, &written, nullptr) &&
                       written == size ? 0 : 6;
            }
        }
        return lockpeek::RunScanWorker(argv[2]);
    }
    if (argc == 3 && std::wstring_view(argv[1]) == L"--mapping-names-worker") {
        wchar_t fault[128]{};
        const auto length = GetEnvironmentVariableW(L"LOCKPEEK_TEST_MAPPING_NAMES_FAULT", fault,
            static_cast<DWORD>(std::size(fault)));
        if (length && length < std::size(fault) &&
            std::wstring_view(fault).starts_with(L"Local\\LockPeekMappingNamesFault-")) {
            const Handle started(OpenEventW(EVENT_MODIFY_STATE, FALSE, fault));
            if (!started.good() || !SetEvent(started.get())) return 5;
            Sleep(60000); return 5;
        }
        return lockpeek::RunMappingNamesWorker(argv[2]);
    }
    if (argc == 5 && std::wstring_view(argv[1]) == L"--mapping-worker")
        return lockpeek::RunMappingWorker(argv[2], argv[3], argv[4]);
    if (argc == 6 && std::wstring_view(argv[1]) == L"--mapping-test-worker") {
        wchar_t fault[32]{};
        const auto n = GetEnvironmentVariableW(L"LOCKPEEK_TEST_MAPPING_FAULT", fault,
            static_cast<DWORD>(std::size(fault)));
        if (n && n < std::size(fault)) {
            const std::wstring_view mode(fault);
            if (mode == L"hang") { Sleep(60000); return 5; }
            if (mode == L"abnormal") return 5;
            if (mode == L"short" || mode == L"oversized" || mode == L"malformed" ||
                mode == L"empty" || mode == L"foreign") {
                auto fakeStorage = std::make_unique<lockpeek::MappingSweep>();
                auto& fake = *fakeStorage;
                if (mode == L"foreign") {
                    fake.requested = fake.visited = fake.inspected = 1;
                    fake.regions = fake.candidates = fake.nameQueries = 1;
                    fake.matchedProcesses = fake.count = 1;
                    fake.hits[0] = {1, 0xffffffffu, 0, 1};
                }
                auto wireStorage = std::make_unique<lockpeek::MappingWire>();
                auto& wire = *wireStorage;
                if (!lockpeek::EncodeMappingWire(fake, wire)) return 5;
                if (mode == L"malformed") wire[0] = 0;
                auto bytesStorage = std::make_unique<std::array<std::byte, sizeof(wire) + 1>>();
                auto& bytes = *bytesStorage;
                std::memcpy(bytes.data(), wire.data(), sizeof(wire));
                DWORD size = static_cast<DWORD>(sizeof(wire));
                if (mode == L"short") --size;
                if (mode == L"oversized") ++size;
                DWORD written = 0;
                return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), size, &written, nullptr) &&
                    written == size ? 0 : 6;
            }
        }
        return lockpeek::RunMappingTestWorker(argv[2], argv[3], argv[4], argv[5]);
    }
    if (argc == 5 && std::wstring_view(argv[1]) == L"--hold-mapping")
        return HoldMappedFile(argv[2], argv[3], argv[4]);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--d4-hold-directory")
        return D4HoldWithDirectory(argv[2], argv[3]);
    if ((argc == 5 || argc == 6) && std::wstring(argv[1]) == L"--hold") {
        if (argc == 6 && std::wstring(argv[5]) != L"--allow-delete") return 2;
        return HoldFile(argv[2], argv[3], argv[4], argc == 6);
    }
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_DELETE_PROBE_FAULT", nullptr);
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SCAN_FAULT", nullptr);
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_SERVICE_FAULT", nullptr);
    SetEnvironmentVariableW(L"LOCKPEEK_TEST_MAPPING_FAULT", nullptr);
    UnitTests();
    failures += ScanProgressContractTests();
    failures += MappingCoverageContractTests();
    failures += IpcMutationTests();
    OwnedMappedPathTests();
    OwnedRemoteMappingTests(false);
    failures += M4CReadOnlyEvidenceTests();
    failures += M4CScopedEvidenceTests(false);
    D3OwnedExecutionTests(false);
    D4OwnedExecutionTests(false);
    IntegrationLockProcessTests();
    IntegrationTests();
    std::printf("TOTAL FAILURES: %d\n", failures);
    return failures ? 1 : 0;
}
