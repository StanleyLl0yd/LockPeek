#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "mapping_coverage.h"
#include <tlhelp32.h>
#include <algorithm>
#include <vector>

namespace lockpeek {
namespace {
class QueryHandle {
    HANDLE value_;
public:
    explicit QueryHandle(HANDLE value) noexcept : value_(value) {}
    ~QueryHandle() { if (valid()) CloseHandle(value_); }
    QueryHandle(const QueryHandle&) = delete;
    QueryHandle& operator=(const QueryHandle&) = delete;
    bool valid() const noexcept { return value_ && value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const noexcept { return value_; }
};
uint64_t Creation(HANDLE process, uint32_t pid) noexcept {
    if (GetProcessId(process) != pid || WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return 0;
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(process, &creation, &exit, &kernel, &user)) return 0;
    ULARGE_INTEGER value{};
    value.LowPart = creation.dwLowDateTime;
    value.HighPart = creation.dwHighDateTime;
    return value.QuadPart;
}
bool Stopped(MappingSweep& result, ULONGLONG started, DWORD budget,
             const volatile LONG* cancel) noexcept {
    if (cancel && InterlockedCompareExchange(const_cast<volatile LONG*>(cancel), 0, 0))
        result.flags |= MappingCanceled;
    if (GetTickCount64() - started >= budget) result.flags |= MappingTimedOut;
    return (result.flags & (MappingCanceled | MappingTimedOut)) != 0;
}
DWORD LastErrorOrFailure() noexcept {
    const auto error = GetLastError();
    return error ? error : ERROR_GEN_FAILURE;
}
}

MappingSweep ObserveMappingProcessList(const NativeMappingPaths& target,
    std::span<const uint32_t> pids, DWORD budgetMs, const volatile LONG* cancel) {
    MappingSweep result{};
    if (!target.valid() || !budgetMs || budgetMs > kMappingSweepBudgetMs ||
        pids.size() > kMappingProcessLimit) {
        result.error = ERROR_INVALID_PARAMETER;
        return result;
    }
    result.requested = static_cast<uint32_t>(pids.size());
    const auto started = GetTickCount64();
    if (Stopped(result, started, budgetMs, cancel)) return result;
    std::vector<uint32_t> unique(pids.begin(), pids.end());
    std::sort(unique.begin(), unique.end());
    if (std::adjacent_find(unique.begin(), unique.end()) != unique.end()) {
        result.error = ERROR_INVALID_DATA;
        return result;
    }
    for (const auto pid : pids) {
        if (Stopped(result, started, budgetMs, cancel)) break;
        if (result.regions == kMappingRegionLimit) {
            result.flags |= MappingLimited; break;
        }
        ++result.visited;
        if (!pid || pid == GetCurrentProcessId()) { ++result.excluded; continue; }
        const QueryHandle process(OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pid));
        if (!process.valid()) { ++result.unavailable; continue; }
        const auto creation = Creation(process.get(), pid);
        if (!creation) { ++result.unstable; continue; }
        if (Stopped(result, started, budgetMs, cancel)) {
            --result.visited;
            break;
        }
        const auto elapsed = GetTickCount64() - started;
        if (elapsed >= budgetMs) {
            result.flags |= MappingTimedOut;
            --result.visited;
            break;
        }
        const auto remaining = static_cast<DWORD>(budgetMs - elapsed);
        const auto observation = ObserveMappedPath(process.get(), target,
            (std::min)(65536u, kMappingRegionLimit - result.regions),
            (std::min)(250ul, remaining), cancel);
        result.regions += observation.regions;
        result.candidates += observation.candidates;
        result.uncertain += observation.uncertain;
        result.nameQueries += observation.nameQueries;
        result.reusedNames += observation.reusedNames;
        if (Creation(process.get(), pid) != creation) {
            ++result.unstable;
            if (observation.canceled) result.flags |= MappingCanceled;
            continue;
        }
        ++result.inspected;
        if (observation.error || observation.limited || observation.canceled ||
            observation.timedOut || observation.uncertain) ++result.incompleteProcesses;
        if (observation.imageMatches || observation.dataMatches) {
            ++result.matchedProcesses;
            if (result.count < kMappingHitLimit)
                result.hits[result.count++] = {creation, pid, observation.imageMatches, observation.dataMatches};
            else result.flags |= MappingTruncated;
        }
        if (observation.canceled) { result.flags |= MappingCanceled; break; }
        if (observation.error == ERROR_INVALID_PARAMETER) {
            result.error = observation.error; break;
        }
    }
    Stopped(result, started, budgetMs, cancel);
    return result;
}

MappingSweep ObserveMappingSnapshot(const NativeMappingPaths& target,
    DWORD budgetMs, const volatile LONG* cancel) {
    MappingSweep result{};
    if (!target.valid() || !budgetMs || budgetMs > kMappingSweepBudgetMs) {
        result.error = ERROR_INVALID_PARAMETER;
        return result;
    }
    const auto started = GetTickCount64();
    if (Stopped(result, started, budgetMs, cancel)) {
        result.flags |= MappingSnapshotIncomplete;
        return result;
    }
    const QueryHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot.valid()) {
        result.error = LastErrorOrFailure(); result.flags |= MappingSnapshotIncomplete;
        return result;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot.get(), &entry)) {
        result.error = LastErrorOrFailure(); result.flags |= MappingSnapshotIncomplete;
        return result;
    }
    std::vector<uint32_t> pids;
    pids.reserve(256);
    for (;;) {
        if (Stopped(result, started, budgetMs, cancel)) {
            result.flags |= MappingSnapshotIncomplete; break;
        }
        if (pids.size() == kMappingProcessLimit) {
            result.flags |= MappingSnapshotIncomplete | MappingLimited; break;
        }
        pids.push_back(entry.th32ProcessID);
        if (!Process32NextW(snapshot.get(), &entry)) {
            const auto error = GetLastError();
            if (error != ERROR_NO_MORE_FILES) {
                result.error = error ? error : ERROR_GEN_FAILURE;
                result.flags |= MappingSnapshotIncomplete;
            }
            break;
        }
    }
    const auto elapsed = GetTickCount64() - started;
    if (elapsed >= budgetMs) result.flags |= MappingTimedOut;
    if (result.flags & (MappingTimedOut | MappingCanceled)) {
        result.requested = static_cast<uint32_t>(pids.size());
        return result;
    }
    auto observed = ObserveMappingProcessList(target, pids,
        static_cast<DWORD>(budgetMs - elapsed), cancel);
    observed.flags |= result.flags;
    if (!observed.error) observed.error = result.error;
    Stopped(observed, started, budgetMs, cancel);
    return observed;
}
}
