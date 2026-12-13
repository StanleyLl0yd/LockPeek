#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>

namespace lockpeek {
struct MappedPathObservation {
    uint32_t regions = 0, candidates = 0, imageMatches = 0, dataMatches = 0, uncertain = 0;
    DWORD error = ERROR_SUCCESS;
    bool limited = false, canceled = false, timedOut = false;
};

// Exact native path observation only; never File ID or action authority.
// Call only in a bounded isolated diagnostic worker or an owned test fixture.
struct NativeMappingPaths {
    std::wstring normalized, opened;
    bool empty() const noexcept { return normalized.empty() && opened.empty(); }
    bool valid() const noexcept;
    bool matches(std::wstring_view path) const noexcept {
        return !path.empty() && (path == normalized || path == opened);
    }
};
NativeMappingPaths NativeMappingTargetPath(HANDLE file);
MappedPathObservation ObserveMappedPath(HANDLE process, const NativeMappingPaths& target,
    uint32_t maxRegions, DWORD budgetMs, const volatile LONG* cancel = nullptr);
}
