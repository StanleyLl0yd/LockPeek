#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "mapping_scan.h"
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif
#include <psapi.h>
#include <limits>

namespace lockpeek {
namespace {
bool ValidNativePath(std::wstring_view path) noexcept {
    return path.size() > 8 && path.size() < 32768 && path.starts_with(L"\\Device\\") &&
        path.find(L'\0') == std::wstring_view::npos;
}
std::wstring NativePath(HANDLE file, DWORD nameKind) {
    std::wstring path(32768, L'\0');
    const DWORD length = GetFinalPathNameByHandleW(file, path.data(),
        static_cast<DWORD>(path.size()), VOLUME_NAME_NT | nameKind);
    if (!length || length >= path.size()) return {};
    path.resize(length);
    if (!ValidNativePath(path)) return {};
    return path;
}
}
bool NativeMappingPaths::valid() const noexcept {
    return !empty() && (normalized.empty() || ValidNativePath(normalized)) &&
        (opened.empty() || ValidNativePath(opened));
}
NativeMappingPaths NativeMappingTargetPath(HANDLE file) {
    return {NativePath(file, FILE_NAME_NORMALIZED), NativePath(file, FILE_NAME_OPENED)};
}

MappedPathObservation ObserveMappedPath(HANDLE process, const NativeMappingPaths& target,
    uint32_t maxRegions, DWORD budgetMs, const volatile LONG* cancel) {
    MappedPathObservation result{};
    if (!process || process == INVALID_HANDLE_VALUE || !target.valid() ||
        !maxRegions || maxRegions > 65536 ||
        !budgetMs || budgetMs > 5000) {
        result.error = ERROR_INVALID_PARAMETER;
        return result;
    }
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    uintptr_t cursor = reinterpret_cast<uintptr_t>(system.lpMinimumApplicationAddress);
    const auto upper = reinterpret_cast<uintptr_t>(system.lpMaximumApplicationAddress);
    const auto started = GetTickCount64();
    std::wstring name(32768, L'\0');
    MappingNameCache cache;
    const auto stopped = [&]() {
        if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0)) {
            result.canceled = true; return true;
        }
        if (GetTickCount64() - started >= budgetMs) {
            result.timedOut = true; return true;
        }
        return false;
    };
    while (cursor <= upper) {
        if (stopped()) break;
        if (result.regions == maxRegions) { result.limited = true; break; }
        MEMORY_BASIC_INFORMATION region{};
        const auto read = VirtualQueryEx(process, reinterpret_cast<const void*>(cursor), &region, sizeof(region));
        if (read != sizeof(region)) {
            const DWORD error = GetLastError();
            result.error = error ? error : ERROR_INVALID_DATA;
            break;
        }
        ++result.regions;
        const auto base = reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (base > cursor || !region.RegionSize ||
            region.RegionSize > std::numeric_limits<uintptr_t>::max() - base ||
            base + region.RegionSize <= cursor) {
            result.error = ERROR_INVALID_DATA;
            break;
        }
        const auto end = base + region.RegionSize;
        if (region.State == MEM_COMMIT && (region.Type == MEM_IMAGE || region.Type == MEM_MAPPED)) {
            if (stopped()) break;
            ++result.candidates;
            const auto allocation = reinterpret_cast<uintptr_t>(region.AllocationBase);
            bool matched = false;
            if (base == cursor && cache.reuse(allocation, base, end, region.Type, matched)) {
                ++result.reusedNames;
            } else {
                cache.reset();
                ++result.nameQueries;
                const DWORD length = K32GetMappedFileNameW(process, region.BaseAddress, name.data(),
                    static_cast<DWORD>(name.size()));
                if (!length || length >= name.size() || !ValidNativePath(std::wstring_view(name.data(), length))) {
                    ++result.uncertain;
                    cursor = end;
                    continue;
                }
                matched = target.matches(std::wstring_view(name.data(), length));
                cache.remember(allocation, base, end, region.Type, matched);
            }
            if (matched) {
                if (region.Type == MEM_IMAGE) ++result.imageMatches;
                else ++result.dataMatches;
            }
        } else cache.reset();
        cursor = end;
    }
    stopped();
    return result;
}
}
