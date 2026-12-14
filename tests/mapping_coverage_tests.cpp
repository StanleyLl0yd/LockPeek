#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/mapping_wire.h"
#include <cstdio>

int MappingCoverageContractTests() {
    using namespace lockpeek;
    int failures = 0;
    const auto check = [&](bool ok, const char* name) {
        std::printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
        if (!ok) ++failures;
    };
    MappingSweep valid{};
    valid.requested = valid.visited = 4;
    valid.excluded = valid.unavailable = valid.unstable = valid.inspected = 1;
    valid.regions = 10; valid.candidates = 5; valid.uncertain = 1;
    valid.nameQueries = 3; valid.reusedNames = 2;
    valid.incompleteProcesses = 1;
    valid.matchedProcesses = valid.count = 1;
    valid.hits[0] = {123, 42, 1, 2};
    check(ValidMappingSweep(valid) && MappingCoverageIncomplete(valid),
          "mapping coverage accounts for inaccessible and uncertain observations");
    auto bad = valid; bad.unstable = 0xffffffffu;
    check(!ValidMappingSweep(bad), "mapping coverage rejects overflowing process accounting");
    bad = valid; bad.hits[0].creation = 0;
    check(!ValidMappingSweep(bad), "mapping coverage rejects unverified process identity");
    bad = valid; bad.hits[0].imageRegions = 0xffffffffu;
    check(!ValidMappingSweep(bad), "mapping coverage rejects overflowing region counts");
    bad = valid; bad.hits[1] = {124, 43, 0, 1};
    check(!ValidMappingSweep(bad), "mapping coverage rejects undeclared holder rows");
    bad = valid; bad.nameQueries = 0xffffffffu;
    check(!ValidMappingSweep(bad), "mapping coverage rejects overflowing name-query counts");
    bad = valid; bad.uncertain = 4;
    check(!ValidMappingSweep(bad), "mapping coverage never treats cached results as query failures");
    bad = valid; bad.uncertain = bad.nameQueries;
    check(!ValidMappingSweep(bad), "mapping coverage refuses cache reuse without a known query");
    MappingSweep noProcess{};
    noProcess.regions = 1;
    check(!ValidMappingSweep(noProcess), "mapping coverage refuses regions without an inspected or unstable process");
    MappingWire wire{};
    MappingSweep decoded{};
    valid.hits[0].creation = 0x123456789abcdef0ull;
    check(EncodeMappingWire(valid, wire) &&
          DecodeMappingWire(std::as_bytes(std::span{wire}), decoded) &&
          decoded.hits[0] == valid.hits[0] && decoded.nameQueries == valid.nameQueries &&
          decoded.reusedNames == valid.reusedNames && decoded.uncertain == valid.uncertain,
          "mapping IPC round trip preserves counters and full process creation identity");
    const auto encoded = wire;
    const auto bytes = std::as_bytes(std::span{wire});
    bool prefixesRejected = true;
    for (size_t length = 0; length < bytes.size(); ++length) {
        decoded = valid;
        if (DecodeMappingWire(bytes.first(length), decoded) || decoded.count ||
            decoded.hits[0] != MappingProcessHit{}) prefixesRejected = false;
    }
    check(prefixesRejected, "mapping IPC rejects every truncated prefix and clears old observations");
    std::array<std::byte, sizeof(MappingWire) + 1> trailing{};
    std::memcpy(trailing.data(), bytes.data(), bytes.size());
    check(!DecodeMappingWire(trailing, decoded), "mapping IPC rejects trailing bytes");
    const auto rejects = [&](size_t index, uint32_t value) {
        wire = encoded; wire[index] = value; decoded = valid;
        return !DecodeMappingWire(std::as_bytes(std::span{wire}), decoded) &&
            !decoded.count && decoded.hits[0] == MappingProcessHit{};
    };
    check(rejects(0, 0) && rejects(1, 0), "mapping IPC rejects unknown version or size");
    check(rejects(15, 0xffffffffu) && rejects(16, 32),
          "mapping IPC rejects oversized hit count and unknown flags");
    check(rejects(kMappingWireHeaderWords + 2, 0) &&
          rejects(kMappingWireHeaderWords + kMappingWireHitWords + 2, 99),
          "mapping IPC rejects invalid declared identity and hidden unused rows");
    check(rejects(12, 0xffffffffu) && rejects(13, 0xffffffffu),
          "mapping IPC rejects malformed name accounting");
    bad = valid; bad.count = 0xffffffffu;
    check(!EncodeMappingWire(bad, wire) && wire == MappingWire{},
          "mapping IPC refuses invalid producer data without emitting observations");
    MappingNameCache cache;
    bool matched = false;
    cache.remember(0x1000, 0x1000, 0x2000, MEM_IMAGE, true);
    check(cache.reuse(0x1000, 0x2000, 0x3000, MEM_IMAGE, matched) && matched,
          "mapping name cache reuses a contiguous same-allocation image match");
    check(cache.reuse(0x1000, 0x3000, 0x4000, MEM_IMAGE, matched) && matched,
          "mapping name cache advances within the same contiguous allocation");
    check(!cache.reuse(0x1000, 0x4000, 0x5000, MEM_MAPPED, matched),
          "mapping name cache refuses changed type");
    cache.remember(0x1000, 0x1000, 0x2000, MEM_MAPPED, false);
    check(cache.reuse(0x1000, 0x2000, 0x3000, MEM_MAPPED, matched) && !matched,
          "mapping name cache reuses only a known nonmatching path");
    check(!cache.reuse(0x1000, 0x4000, 0x5000, MEM_MAPPED, matched),
          "mapping name cache refuses noncontiguous regions");
    cache.remember(0x1000, 0x1000, 0x2000, MEM_IMAGE, true);
    check(!cache.reuse(0x2000, 0x2000, 0x3000, MEM_IMAGE, matched),
          "mapping name cache refuses different allocation");
    cache.remember(0x1000, 0x1000, 0x2000, MEM_IMAGE, true);
    cache.reset();
    check(!cache.reuse(0x1000, 0x2000, 0x3000, MEM_IMAGE, matched),
          "mapping name cache never reuses after an unknown or noncandidate region");
    bad = valid; bad.flags = 32;
    check(!ValidMappingSweep(bad), "mapping coverage rejects unknown flags");
    bad = valid; ++bad.requested;
    check(!ValidMappingSweep(bad), "mapping coverage rejects unexplained unfinished process list");
    bad.flags = MappingTimedOut;
    check(ValidMappingSweep(bad) && MappingCoverageIncomplete(bad),
          "mapping coverage retains bounded observations with explicit timeout");
    bad = valid; bad.flags = MappingTruncated;
    check(!ValidMappingSweep(bad), "mapping coverage rejects inconsistent truncation");
    MappingSweep duplicates{};
    duplicates.requested = duplicates.visited = duplicates.inspected = 2;
    duplicates.regions = duplicates.candidates = duplicates.nameQueries = 2;
    duplicates.matchedProcesses = duplicates.count = 2;
    duplicates.hits[0] = {123, 42, 1, 0};
    duplicates.hits[1] = {124, 42, 0, 1};
    check(!ValidMappingSweep(duplicates), "mapping coverage rejects duplicate process IDs");
    check(ValidMappingSweep(MappingSweep{}) && MappingCoverageIncomplete(MappingSweep{}),
          "empty bounded process list is incomplete, not evidence of absence");
    const NativeMappingPaths example{L"\\Device\\Volume\\Test", {}};
    const uint32_t repeated[]{42, 42};
    const auto invalid = ObserveMappingProcessList({example.normalized, L"invalid"}, repeated, 1000);
    check(invalid.error == ERROR_INVALID_PARAMETER && !invalid.visited && ValidMappingSweep(invalid),
          "mapping coverage refuses invalid alternate path before opening processes");
    const auto refused = ObserveMappingProcessList(example, repeated, 1000);
    check(refused.error == ERROR_INVALID_DATA && !refused.visited &&
          ValidMappingSweep(refused), "mapping process list rejects duplicates before opening processes");
    volatile LONG canceled = 1;
    const auto stopped = ObserveMappingSnapshot(example, 1000, &canceled);
    check((stopped.flags & MappingCanceled) && (stopped.flags & MappingSnapshotIncomplete) &&
          !stopped.visited && ValidMappingSweep(stopped), "mapping snapshot honors cancellation before enumeration");
    return failures;
}
