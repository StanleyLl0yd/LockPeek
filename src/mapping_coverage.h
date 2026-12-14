#pragma once
#include "mapping_scan.h"
#include <array>
#include <span>

namespace lockpeek {
inline constexpr uint32_t kMappingProcessLimit = 4096;
inline constexpr uint32_t kMappingRegionLimit = 262144;
inline constexpr uint32_t kMappingHitLimit = 128;
inline constexpr DWORD kMappingSweepBudgetMs = 6000;
enum MappingSweepFlag : uint32_t {
    MappingLimited = 1u, MappingTimedOut = 2u, MappingCanceled = 4u,
    MappingSnapshotIncomplete = 8u, MappingTruncated = 16u
};
struct MappingProcessHit {
    uint64_t creation = 0;
    uint32_t pid = 0, imageRegions = 0, dataRegions = 0;
    bool operator==(const MappingProcessHit&) const = default;
};
struct MappingSweep {
    uint32_t requested = 0, visited = 0, excluded = 0, unavailable = 0, unstable = 0;
    uint32_t inspected = 0, incompleteProcesses = 0, regions = 0, candidates = 0, uncertain = 0;
    uint32_t nameQueries = 0, reusedNames = 0;
    uint32_t matchedProcesses = 0, count = 0, flags = 0;
    DWORD error = ERROR_SUCCESS;
    std::array<MappingProcessHit, kMappingHitLimit> hits{};
};
constexpr bool MappingCoverageIncomplete(const MappingSweep& s) noexcept {
    return !s.requested || s.error || s.flags || s.visited != s.requested ||
        s.excluded || s.unavailable || s.unstable || s.incompleteProcesses || s.uncertain;
}
constexpr bool ValidMappingSweep(const MappingSweep& s) noexcept {
    if (s.flags & ~31u || s.requested > kMappingProcessLimit || s.visited > s.requested ||
        uint64_t{s.excluded} + s.unavailable + s.unstable + s.inspected != s.visited ||
        s.incompleteProcesses > s.inspected || s.regions > kMappingRegionLimit ||
        s.candidates > s.regions || s.uncertain > s.nameQueries ||
        uint64_t{s.nameQueries} + s.reusedNames != s.candidates ||
        (s.reusedNames && s.nameQueries == s.uncertain) ||
        (!s.inspected && !s.unstable && s.regions) ||
        s.matchedProcesses > s.inspected ||
        s.count != (s.matchedProcesses < kMappingHitLimit ? s.matchedProcesses : kMappingHitLimit) ||
        ((s.flags & MappingTruncated) != 0) != (s.matchedProcesses > kMappingHitLimit) ||
        (s.visited != s.requested && !s.error &&
         !(s.flags & (MappingLimited | MappingTimedOut | MappingCanceled)))) return false;
    uint64_t matchedRegions = 0;
    for (uint32_t i = 0; i < s.count; ++i) {
        const auto& hit = s.hits[i];
        if (!hit.pid || !hit.creation || (!hit.imageRegions && !hit.dataRegions)) return false;
        matchedRegions += uint64_t{hit.imageRegions} + hit.dataRegions;
        for (uint32_t j = 0; j < i; ++j)
            if (s.hits[j].pid == hit.pid) return false;
    }
    if (matchedRegions + s.matchedProcesses - s.count > s.candidates - s.uncertain) return false;
    for (uint32_t i = s.count; i < kMappingHitLimit; ++i)
        if (s.hits[i] != MappingProcessHit{}) return false;
    return true;
}

// Internal read-only diagnostic primitives. Call only under an outer isolated
// watchdog or for retained owned test fixtures; no result grants action authority.
MappingSweep ObserveMappingProcessList(const NativeMappingPaths& target,
    std::span<const uint32_t> pids, DWORD budgetMs, const volatile LONG* cancel = nullptr);
MappingSweep ObserveMappingSnapshot(const NativeMappingPaths& target,
    DWORD budgetMs, const volatile LONG* cancel = nullptr);
}
