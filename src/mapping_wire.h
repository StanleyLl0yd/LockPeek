#pragma once
#include "mapping_coverage.h"
#include <cstddef>
#include <cstring>
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
#include "scanner.h"
#endif

namespace lockpeek {
inline constexpr uint32_t kMappingWireMagic = 0x314d504c; // LPM1
inline constexpr size_t kMappingWireHeaderWords = 18;
inline constexpr size_t kMappingWireHitWords = 5;
using MappingWire = std::array<uint32_t,
    kMappingWireHeaderWords + kMappingWireHitWords * kMappingHitLimit>;
static_assert(sizeof(MappingWire) == 2632);

// Fixed little-endian Windows wire words; never serialize native struct padding.
inline bool EncodeMappingWire(const MappingSweep& s, MappingWire& wire) noexcept {
    wire = {};
    if (!ValidMappingSweep(s)) return false;
    wire = {kMappingWireMagic, static_cast<uint32_t>(sizeof(MappingWire)),
        s.requested, s.visited, s.excluded, s.unavailable, s.unstable, s.inspected,
        s.incompleteProcesses, s.regions, s.candidates, s.uncertain,
        s.nameQueries, s.reusedNames, s.matchedProcesses, s.count, s.flags, s.error};
    for (size_t i = 0; i < s.count; ++i) {
        const auto& hit = s.hits[i];
        const size_t j = kMappingWireHeaderWords + kMappingWireHitWords * i;
        wire[j] = static_cast<uint32_t>(hit.creation);
        wire[j + 1] = static_cast<uint32_t>(hit.creation >> 32);
        wire[j + 2] = hit.pid;
        wire[j + 3] = hit.imageRegions;
        wire[j + 4] = hit.dataRegions;
    }
    return true;
}

inline bool DecodeMappingWire(std::span<const std::byte> bytes, MappingSweep& out) noexcept {
    out = {};
    if (bytes.size() != sizeof(MappingWire)) return false;
    MappingWire wire{};
    std::memcpy(wire.data(), bytes.data(), bytes.size());
    if (wire[0] != kMappingWireMagic || wire[1] != sizeof(MappingWire)) return false;
    MappingSweep s{};
    s.requested = wire[2]; s.visited = wire[3]; s.excluded = wire[4];
    s.unavailable = wire[5]; s.unstable = wire[6]; s.inspected = wire[7];
    s.incompleteProcesses = wire[8]; s.regions = wire[9]; s.candidates = wire[10];
    s.uncertain = wire[11]; s.nameQueries = wire[12]; s.reusedNames = wire[13];
    s.matchedProcesses = wire[14]; s.count = wire[15]; s.flags = wire[16]; s.error = wire[17];
    if (s.count > kMappingHitLimit) return false;
    for (size_t i = 0; i < kMappingHitLimit; ++i) {
        const size_t j = kMappingWireHeaderWords + kMappingWireHitWords * i;
        s.hits[i] = {uint64_t{wire[j]} | (uint64_t{wire[j + 1]} << 32),
            wire[j + 2], wire[j + 3], wire[j + 4]};
    }
    if (!ValidMappingSweep(s)) return false;
    out = s;
    return true;
}
#ifdef LOCKPEEK_UI_REGRESSION_TESTS
// Only the QA runner dispatches this isolated worker until product qualification.
MappingSweep RunIsolatedMappingTest(const std::wstring& filename, const TargetIdentity& expected,
    uint32_t ownedPid, ULONGLONG deadline, const volatile LONG* cancel = nullptr);
int RunMappingTestWorker(const std::wstring& filename, std::wstring_view identity,
    std::wstring_view pid, std::wstring_view deadline);
#endif
}
