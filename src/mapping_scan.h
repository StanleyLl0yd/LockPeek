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
std::wstring NativeMappingTargetPath(HANDLE file);
MappedPathObservation ObserveMappedPath(HANDLE process, std::wstring_view target,
    uint32_t maxRegions, DWORD budgetMs, const volatile LONG* cancel = nullptr);
}
