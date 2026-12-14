#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>

namespace lockpeek {
struct MappedPathObservation {
    uint32_t regions = 0, candidates = 0, imageMatches = 0, dataMatches = 0, uncertain = 0;
    uint32_t nameQueries = 0, reusedNames = 0;
    DWORD error = ERROR_SUCCESS;
    bool limited = false, canceled = false, timedOut = false;
};

// One contiguous allocation/type in one walk, for a single fixed target.
// A known result is a path observation, not stable allocation identity.
class MappingNameCache {
    uintptr_t allocation_ = 0, end_ = 0;
    DWORD type_ = 0;
    bool matched_ = false;
public:
    void reset() noexcept { allocation_ = end_ = 0; type_ = 0; matched_ = false; }
    bool reuse(uintptr_t allocation, uintptr_t base, uintptr_t end, DWORD type,
               bool& matched) noexcept {
        if (!allocation_ || allocation != allocation_ || base != end_ ||
            end <= base || type != type_) { reset(); return false; }
        matched = matched_;
        end_ = end;
        return true;
    }
    void remember(uintptr_t allocation, uintptr_t base, uintptr_t end, DWORD type,
                  bool matched) noexcept {
        reset();
        if (!allocation || allocation > base || end <= base ||
            (type != MEM_IMAGE && type != MEM_MAPPED)) return;
        allocation_ = allocation; end_ = end; type_ = type; matched_ = matched;
    }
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
