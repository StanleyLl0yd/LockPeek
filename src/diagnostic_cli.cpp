#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "diagnostic_cli.h"
#include "folder_diagnostics.h"
#include "diagnostics.h"
#include "settings.h"
#include "version.h"
#include <thread>
#include <algorithm>

namespace lockpeek {
namespace {
constexpr char kHex[] = "0123456789abcdef";
constexpr size_t kMetadataLimit = 1024;
class CliCancellation {
    volatile LONG value_ = 0;
public:
    void set(LONG state) noexcept { InterlockedExchange(&value_, state); }
    bool requested() noexcept { return InterlockedCompareExchange(&value_, 0, 0) != 0; }
    // Scanner consumers also read the flag exclusively through InterlockedCompareExchange.
    const volatile LONG* address() const noexcept { return &value_; }
};
CliCancellation cliCancel;
volatile LONG cliTimeout = 0;

bool Canceled() noexcept { return cliCancel.requested(); }
bool TimedOut() noexcept { return InterlockedCompareExchange(&cliTimeout, 0, 0) != 0; }

BOOL WINAPI DiagnosticControl(DWORD type) {
    if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) return FALSE;
    cliCancel.set(1);
    return TRUE;
}
class Budget {
    HANDLE done_ = nullptr;
    std::thread timer_;
public:
    explicit Budget(DWORD durationMs) {
        done_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!done_) return;
        try {
            timer_ = std::thread([this, durationMs] {
                if (WaitForSingleObject(done_, durationMs) != WAIT_OBJECT_0) {
                    InterlockedExchange(&cliTimeout, 1);
                    cliCancel.set(1);
                }
            });
        } catch (...) {
            CloseHandle(done_);
            done_ = nullptr;
        }
    }
    ~Budget() {
        if (done_) {
            SetEvent(done_);
            if (timer_.joinable()) timer_.join();
            CloseHandle(done_);
        }
    }
    bool ready() const noexcept { return done_ != nullptr; }
    Budget(const Budget&) = delete;
    Budget& operator=(const Budget&) = delete;
};
struct ControlGuard {
    bool installed = SetConsoleCtrlHandler(DiagnosticControl, TRUE) != FALSE;
    ~ControlGuard() { if (installed) SetConsoleCtrlHandler(DiagnosticControl, FALSE); }
};
void HexUnit(std::string& out, unsigned unit) {
    out += "\\u";
    for (unsigned shift : {12u, 8u, 4u, 0u}) out += kHex[(unit >> shift) & 15u];
}
void JsonString(std::string& out, std::wstring_view value) {
    out += '"';
    for (size_t i = 0; i < value.size(); ++i) {
        const unsigned c = static_cast<unsigned>(value[i]);
        if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
        else if (c >= 32 && c <= 126) out += static_cast<char>(c);
        else if (c >= 0xd800 && c <= 0xdbff) {
            if (i + 1 < value.size() && value[i + 1] >= 0xdc00 && value[i + 1] <= 0xdfff) {
                HexUnit(out, c);
                HexUnit(out, static_cast<unsigned>(value[++i]));
            } else HexUnit(out, 0xfffd);
        } else HexUnit(out, c >= 0xdc00 && c <= 0xdfff ? 0xfffdu : c);
    }
    out += '"';
}
void Bool(std::string& out, bool value) { out += value ? "true" : "false"; }
void NumberString(std::string& out, uint64_t value) {
    out += '"'; out += std::to_string(value); out += '"';
}
const char* Status(const ScanResult& result) noexcept {
    if (result.timeout) return "timeout";
    if (result.canceled) return "canceled";
    if (result.win32Error || result.ntstatus) return "error";
    return DiagnosticComplete(result) ? "complete" : "incomplete";
}
bool OutputValid(HANDLE handle) {
    if (!handle || handle == INVALID_HANDLE_VALUE) return false;
    SetLastError(ERROR_SUCCESS);
    return GetFileType(handle) != FILE_TYPE_UNKNOWN || GetLastError() == ERROR_SUCCESS;
}
bool WriteLine(HANDLE output, std::string_view line) {
    while (!line.empty()) {
        const auto count = static_cast<DWORD>(std::min<size_t>(line.size(), 16384));
        DWORD written = 0;
        if (!WriteFile(output, line.data(), count, &written, nullptr) ||
            !written || written > count) return false;
        line.remove_prefix(written);
    }
    return true;
}
} // namespace

bool ValidDiagnosticPaths(std::span<const std::wstring> paths) noexcept {
    if (paths.empty() || paths.size() > kDiagnosticMaxFiles) return false;
    return std::all_of(paths.begin(), paths.end(), [](const auto& path) {
        return RevealPathEligible(path);
    });
}
bool DiagnosticIdentityKnown(const ScanResult& result) noexcept {
    return result.targetIdentityAvailable &&
        std::any_of(result.targetFileId.begin(), result.targetFileId.end(), [](uint8_t b) { return b != 0; });
}
bool DiagnosticComplete(const ScanResult& result) noexcept {
    return DiagnosticIdentityKnown(result) && !DiagnosticIncomplete(result);
}
std::string DiagnosticJsonLine(size_t index, std::wstring_view path,
                               const ScanResult& result, int duplicateOf) {
    std::string out = "{\"schema\":1,\"version\":\"" LOCKPEEK_VERSION_TEXT "\",\"index\":" + std::to_string(index);
    out += ",\"path\":"; JsonString(out, path);
    out += ",\"status\":\""; out += Status(result); out += '"';
    out += ",\"incomplete\":"; Bool(out, !DiagnosticComplete(result));
    out += ",\"win32_error\":" + std::to_string(result.win32Error);
    out += ",\"ntstatus\":" + std::to_string(result.ntstatus);
    out += ",\"elapsed_ms\":" + std::to_string(result.elapsedMs);
    out += ",\"shared_snapshot\":"; Bool(out, result.groupTargetCount > 1 && result.groupSnapshotCount != 0);
    out += ",\"group_target_count\":" + std::to_string(result.groupTargetCount);
    out += ",\"group_snapshot_count\":" + std::to_string(result.groupSnapshotCount);
    out += ",\"target_identity_known\":"; Bool(out, DiagnosticIdentityKnown(result));
    out += ",\"volume\":";
    if (DiagnosticIdentityKnown(result)) NumberString(out, result.targetVolume); else out += "null";
    out += ",\"file_id\":";
    if (DiagnosticIdentityKnown(result)) {
        out += '"';
        for (auto b : result.targetFileId) { out += kHex[b >> 4]; out += kHex[b & 15]; }
        out += '"';
    } else out += "null";
    out += ",\"duplicate_of\":";
    if (duplicateOf >= 0) out += std::to_string(duplicateOf); else out += "null";
    out += ",\"inaccessible_processes\":" + std::to_string(result.inaccessible);
    out += ",\"uninspectable\":" + std::to_string(result.uninspectable);
    out += ",\"skipped_path_queries\":" + std::to_string(result.skippedPathQueries);
    out += ",\"truncated\":"; Bool(out, result.truncated);
    out += ",\"partial\":"; Bool(out, result.partial);
    out += ",\"timed_out\":"; Bool(out, result.timeout);
    out += ",\"canceled\":"; Bool(out, result.canceled);
    const bool interrupted = result.canceled || result.timeout;
    out += ",\"holders_omitted_due_to_interruption\":"; Bool(out, interrupted);
    out += ",\"holders_omitted_due_to_scan_error\":"; Bool(out, result.win32Error || result.ntstatus);
    out += ",\"provisional_target_identity\":";
    if (!result.provisional.empty() && result.provisionalIdentity) {
        out += "{\"volume\":"; NumberString(out, result.provisionalIdentity->volume);
        out += ",\"file_id\":\"";
        for (auto b : result.provisionalIdentity->fileId) { out += kHex[b >> 4]; out += kHex[b & 15]; }
        out += "\"}";
    } else out += "null";
    out += ",\"provisional_observations\":[";
    bool firstProvisional = true;
    for (const auto& hit : result.provisional) {
        if (!firstProvisional) out += ',';
        firstProvisional = false;
        out += "{\"pid\":" + std::to_string(hit.pid) + ",\"creation\":";
        NumberString(out, hit.creation);
        out += ",\"initial_match\":\"";
        out += hit.match == Match::FileId ? "file_id" : "path_heuristic";
        out += "\",\"confirmed\":false}";
    }
    out += "],\"mapping_observation\":";
    if (!result.mappingRequested) out += "null";
    else {
        const auto& m = result.mapping;
        out += "{\"match\":\"exact_native_path_heuristic\",\"action_authority\":false,\"incomplete\":";
        Bool(out, interrupted || MappingCoverageIncomplete(m));
        out += ",\"elapsed_ms\":";
        if (result.mappingElapsedMs) out += std::to_string(*result.mappingElapsedMs); else out += "null";
        out += ",\"win32_error\":" + std::to_string(m.error);
        out += ",\"flags\":" + std::to_string(m.flags);
        out += ",\"requested_processes\":" + std::to_string(m.requested);
        out += ",\"visited_processes\":" + std::to_string(m.visited);
        out += ",\"excluded_processes\":" + std::to_string(m.excluded);
        out += ",\"unavailable_processes\":" + std::to_string(m.unavailable);
        out += ",\"unstable_processes\":" + std::to_string(m.unstable);
        out += ",\"inspected_processes\":" + std::to_string(m.inspected);
        out += ",\"incomplete_processes\":" + std::to_string(m.incompleteProcesses);
        out += ",\"regions\":" + std::to_string(m.regions);
        out += ",\"candidates\":" + std::to_string(m.candidates);
        out += ",\"uncertain_names\":" + std::to_string(m.uncertain);
        out += ",\"name_queries\":" + std::to_string(m.nameQueries);
        out += ",\"reused_names\":" + std::to_string(m.reusedNames);
        out += ",\"observations\":[";
        for (uint32_t i = 0; i < VisibleMappingCount(result); ++i) {
            if (i) out += ',';
            const auto& row = m.hits[i];
            out += "{\"pid\":" + std::to_string(row.pid) + ",\"creation\":";
            NumberString(out, row.creation);
            out += ",\"image_regions\":" + std::to_string(row.imageRegions);
            out += ",\"data_regions\":" + std::to_string(row.dataRegions);
            out += ",\"process_basename\":";
            const auto name = MappingProcessName(result, i);
            if (name.empty()) out += "null"; else JsonString(out, name);
            out += '}';
        }
        out += "]}";
    }
    out += ",\"lock_release_guaranteed\":false,\"holders\":[";
    if (DiagnosticHoldersOmitted(result)) { out += "]}\n"; return out; }
    bool first = true;
    for (const auto& hit : result.hits) {
        if (!first) out += ',';
        first = false;
        out += "{\"pid\":" + std::to_string(hit.pid) + ",\"creation\":";
        if (hit.creation) NumberString(out, hit.creation); else out += "null";
        out += ",\"match\":\""; out += hit.match == Match::FileId ? "file_id" : "path_heuristic"; out += '"';
        out += ",\"image\":";
        JsonString(out, std::wstring_view(hit.image).substr(0, kMetadataLimit));
        out += ",\"image_truncated\":"; Bool(out, hit.image.size() > kMetadataLimit);
        out += ",\"service\":";
        JsonString(out, std::wstring_view(hit.service).substr(0, kMetadataLimit));
        out += ",\"service_truncated\":"; Bool(out, hit.service.size() > kMetadataLimit);
        out += ",\"service_metadata_unavailable\":"; Bool(out, hit.serviceMetadataUnavailable);
        out += '}';
    }
    out += "]}\n";
    return out;
}

DWORD ParseDiagnosticWaitMs(std::wstring_view seconds) noexcept {
    if (seconds.empty() || seconds.size() > 3) return 0;
    DWORD value = 0;
    for (wchar_t ch : seconds) {
        if (ch < L'0' || ch > L'9') return 0;
        value = value * 10 + static_cast<DWORD>(ch - L'0');
    }
    return value && value <= kDiagnosticBudgetMs / 1000 ? value * 1000 : 0;
}

DiagnosticWaitObservation EvaluateDiagnosticWait(const TargetIdentity* expected,
                                                  const ScanResult& result) noexcept {
    if (result.canceled || result.timeout || result.win32Error || result.ntstatus ||
        !result.provisional.empty() || !DiagnosticIdentityKnown(result)) return DiagnosticWaitObservation::Unavailable;
    if (expected && (expected->volume != result.targetVolume || expected->fileId != result.targetFileId))
        return DiagnosticWaitObservation::Changed;
    if (!result.hits.empty()) return DiagnosticWaitObservation::Continue;
    return result.truncated ? DiagnosticWaitObservation::Unavailable : DiagnosticWaitObservation::NoMatches;
}

namespace {
int RunBoundedWait(HANDLE output, const std::wstring& path, DWORD durationMs, ULONGLONG started) {
    TargetIdentity expected{};
    bool pinned = false, previousMatches = false;
    size_t samples = 0;
    const auto expired = [&] { return TimedOut() || GetTickCount64() - started >= durationMs; };
    ScanResult result{};
    const char* outcome = "unavailable";
    bool observedAbsence = false;
    for (;;) {
        result = {};
        if (expired() || Canceled()) {
            result.partial = result.canceled = true;
            result.timeout = expired();
            outcome = result.timeout ? "deadline" : "canceled";
            break;
        }
        ++samples;
        result = RunIsolatedScan(path, cliCancel.address());
        // Even a canceled/failed scan must not attribute another file's
        // holders to the pinned identity.
        if (!DiagnosticIdentityKnown(result) ||
            (pinned && (expected.volume != result.targetVolume || expected.fileId != result.targetFileId))) {
            result.hits.clear();
            result.provisional.clear();
        }
        if (expired() || Canceled()) {
            result.partial = result.canceled = true;
            result.timeout = result.timeout || expired();
            outcome = expired() ? "deadline" : "canceled";
            break;
        }
        if (result.timeout || result.canceled) {
            outcome = result.timeout ? "scan_timeout" : "canceled";
            break;
        }
        const auto observation = EvaluateDiagnosticWait(pinned ? &expected : nullptr, result);
        if (observation == DiagnosticWaitObservation::Changed) {
            result.partial = true;
            result.hits.clear(); // never attribute replacement-file holders to the pinned file
            result.provisional.clear();
            outcome = "target_changed";
            break;
        }
        if (observation == DiagnosticWaitObservation::Unavailable) {
            result.partial = true;
            outcome = "unavailable";
            break;
        }
        if (!pinned) {
            expected = {result.targetVolume, result.targetFileId};
            pinned = true;
        }
        if (observation == DiagnosticWaitObservation::NoMatches) {
            outcome = previousMatches ? "previous_matches_no_longer_observed" : "no_matches_observed";
            observedAbsence = true;
            break;
        }
        previousMatches = true;
        const auto pause = GetTickCount64();
        while (!expired() && !Canceled() && GetTickCount64() - pause < 2000) Sleep(50);
    }
    // Final record is a point-in-time scan (or explicitly incomplete if the
    // budget expired between scans). No cached holders are presented as live.
    auto line = DiagnosticJsonLine(0, path, result);
    line.resize(line.size() - 2); // remove the closing brace and newline
    line += ",\"kind\":\"wait\",\"wait_status\":\"";
    line += outcome;
    line += "\",\"wait_limit_ms\":" + std::to_string(durationMs);
    line += ",\"wait_elapsed_ms\":" + std::to_string(GetTickCount64() - started);
    line += ",\"scan_attempts\":" + std::to_string(samples);
    line += ",\"previous_matches_observed\":"; Bool(line, previousMatches);
    line += ",\"pinned_volume\":";
    if (pinned) NumberString(line, expected.volume); else line += "null";
    line += ",\"pinned_file_id\":";
    if (pinned) {
        line += '"';
        for (auto b : expected.fileId) { line += kHex[b >> 4]; line += kHex[b & 15]; }
        line += '"';
    } else line += "null";
    line += "}\n";
    if (!WriteLine(output, line)) return 4;
    return observedAbsence && DiagnosticComplete(result) ? 0 : 1;
}
} // namespace

int RunDiagnosticCli(std::span<const std::wstring> paths, const std::wstring& folder, DWORD waitMs) {
    if (folder.empty() ? !ValidDiagnosticPaths(paths) :
        (!paths.empty() || !RevealPathEligible(folder))) return 2;
    if (waitMs && (!folder.empty() || paths.size() != 1 || waitMs < 1000 ||
                   waitMs > kDiagnosticBudgetMs || waitMs % 1000)) return 2;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 3;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!OutputValid(output)) {
        if (!AttachConsole(ATTACH_PARENT_PROCESS)) return 4;
        output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!OutputValid(output)) return 4;
    }
    cliCancel.set(0);
    InterlockedExchange(&cliTimeout, 0);
    ControlGuard control;
    const auto started = GetTickCount64();
    Budget budget(waitMs ? waitMs : kDiagnosticBudgetMs);
    if (!budget.ready()) return 5;
    try {
        if (waitMs) return RunBoundedWait(output, paths.front(), waitMs, started);
        FolderResult enumeration{};
        std::vector<std::wstring> folderPaths;
        bool complete = true;
        if (!folder.empty()) {
            enumeration = RunIsolatedFolder(folder, cliCancel.address());
            if (Canceled()) enumeration.canceled = true;
            if (enumeration.canceled && TimedOut()) enumeration.timeout = true;
            const auto& wire = enumeration.wire;
            complete = !wire.error && !wire.flags && !wire.skipped &&
                !enumeration.canceled && !enumeration.timeout;
            std::string summary = "{\"schema\":1,\"version\":\"" LOCKPEEK_VERSION_TEXT "\",\"kind\":\"folder\",\"path\":";
            JsonString(summary, folder);
            summary += ",\"enumeration_incomplete\":"; Bool(summary, !complete);
            summary += ",\"win32_error\":" + std::to_string(wire.error);
            summary += ",\"timed_out\":"; Bool(summary, enumeration.timeout);
            summary += ",\"canceled\":"; Bool(summary, enumeration.canceled);
            summary += ",\"limit_reached\":"; Bool(summary, wire.flags != 0);
            summary += ",\"files_selected\":" + std::to_string(wire.count);
            summary += ",\"entries_visited\":" + std::to_string(wire.visited);
            summary += ",\"subdirectories_excluded\":" + std::to_string(wire.subdirectories);
            summary += ",\"unsupported_entries_skipped\":" + std::to_string(wire.skipped);
            summary += ",\"recursive\":false,\"directory_handles_inspected\":false,\"lock_release_guaranteed\":false}\n";
            if (!WriteLine(output, summary)) return 4;
            if (wire.error || enumeration.canceled || enumeration.timeout) return 1;
            folderPaths.reserve(wire.count);
            for (size_t i = 0; i < wire.count; ++i)
                folderPaths.push_back(folder + L"\\" + wire.entries[i].name);
            paths = std::span<const std::wstring>(folderPaths);
        }
        struct Seen { TargetIdentity id; size_t index; };
        std::vector<Seen> seen;
        std::vector<ScanResult> group;
        for (size_t index = 0; index < paths.size(); ++index) {
            const size_t offset = index % kScanGroupSize;
            if (!offset) {
                if (folder.empty() && paths.size() == 1) group = {RunExtendedDiagnosticScan(paths[index], cliCancel.address())};
                else group = RunIsolatedDiagnosticGroup(paths.subspan(index,
                    std::min(kScanGroupSize, paths.size() - index)), cliCancel.address());
            }
            if (offset >= group.size()) return 5;
            ScanResult result = std::move(group[offset]);
            // A cancellation during optional post-scan enrichment must not
            // be represented as a complete observation.
            if (Canceled()) { result.canceled = true; result.partial = true; }
            if (result.canceled && TimedOut()) result.timeout = true;
            if (!folder.empty()) ReconcileFolderObservation(result, enumeration.wire, index);
            int duplicateOf = -1;
            if (DiagnosticIdentityKnown(result) && !result.win32Error && !result.ntstatus &&
                !result.timeout && !result.canceled) {
                const TargetIdentity id{result.targetVolume, result.targetFileId};
                const auto existing = std::find_if(seen.begin(), seen.end(), [&](const Seen& entry) {
                    return entry.id == id;
                });
                if (existing != seen.end()) duplicateOf = static_cast<int>(existing->index);
                else seen.push_back({id, index});
            }
            complete = complete && DiagnosticComplete(result);
            if (!WriteLine(output, DiagnosticJsonLine(index, paths[index], result, duplicateOf))) return 4;
        }
        return complete ? 0 : 1;
    } catch (...) { return 5; }
}
} // namespace lockpeek
