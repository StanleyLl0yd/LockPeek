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
volatile LONG cliCancel = 0;
volatile LONG cliTimeout = 0;

bool Canceled() noexcept { return InterlockedCompareExchange(&cliCancel, 0, 0) != 0; }
bool TimedOut() noexcept { return InterlockedCompareExchange(&cliTimeout, 0, 0) != 0; }

BOOL WINAPI DiagnosticControl(DWORD type) {
    if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) return FALSE;
    InterlockedExchange(&cliCancel, 1);
    return TRUE;
}
class Budget {
    HANDLE done_ = nullptr;
    std::thread timer_;
public:
    Budget() {
        done_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!done_) return;
        try {
            timer_ = std::thread([this] {
                if (WaitForSingleObject(done_, kDiagnosticBudgetMs) != WAIT_OBJECT_0) {
                    InterlockedExchange(&cliTimeout, 1);
                    InterlockedExchange(&cliCancel, 1);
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
    out += ",\"lock_release_guaranteed\":false,\"holders\":[";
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

int RunDiagnosticCli(std::span<const std::wstring> paths, const std::wstring& folder) {
    if (folder.empty() ? !ValidDiagnosticPaths(paths) :
        (!paths.empty() || !RevealPathEligible(folder))) return 2;
    if (RequireOrdinaryToken() != ERROR_SUCCESS) return 3;
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!OutputValid(output)) {
        if (!AttachConsole(ATTACH_PARENT_PROCESS)) return 4;
        output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!OutputValid(output)) return 4;
    }
    InterlockedExchange(&cliCancel, 0);
    InterlockedExchange(&cliTimeout, 0);
    ControlGuard control;
    Budget budget;
    if (!budget.ready()) return 5;
    try {
        FolderResult enumeration{};
        std::vector<std::wstring> folderPaths;
        bool complete = true;
        if (!folder.empty()) {
            enumeration = RunIsolatedFolder(folder, &cliCancel);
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
        for (size_t index = 0; index < paths.size(); ++index) {
            ScanResult result{};
            if (!Canceled()) result = RunIsolatedScan(paths[index], &cliCancel);
            else { result.canceled = true; result.partial = true; }
            // A cancellation during optional post-scan enrichment must not
            // be represented as a complete observation.
            if (Canceled()) { result.canceled = true; result.partial = true; }
            if (result.canceled && TimedOut()) result.timeout = true;
            // Do not attribute a later scan of a replaced pathname to the
            // enumerated child. A file ID is still only point-in-time evidence.
            if (!folder.empty() && !result.canceled && !result.timeout &&
                !result.win32Error && !result.ntstatus &&
                (!DiagnosticIdentityKnown(result) || result.targetVolume != enumeration.wire.volume ||
                 result.targetFileId != enumeration.wire.entries[index].fileId)) {
                result.hits.clear();
                result.targetIdentityAvailable = false;
                result.targetVolume = 0;
                result.targetFileId = {};
                result.win32Error = ERROR_INVALID_DATA;
                result.partial = true;
            }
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
