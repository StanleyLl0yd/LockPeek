#pragma once
#include "scanner.h"

namespace lockpeek {
// Bounded direct-child enumeration; no directory traversal or action authority.
// The fixed reply fits the existing isolated worker pipe.
inline constexpr uint32_t kFolderMagic = 0x31464b4c; // LKF1
inline constexpr unsigned kFolderMaxFiles = 14;
inline constexpr unsigned kFolderMaxEntries = 2048;
inline constexpr DWORD kFolderDeadlineMs = 8000;
struct FolderEntry {
    std::array<uint8_t, 16> fileId{};
    wchar_t name[MAX_PATH]{};
};
struct WireFolder {
    uint32_t magic = kFolderMagic;
    uint32_t size = 0;
    uint32_t error = ERROR_SUCCESS;
    uint32_t flags = 0; // bit 0: enumeration limit reached
    uint32_t count = 0;
    uint32_t visited = 0;
    uint32_t subdirectories = 0;
    uint32_t skipped = 0; // reparse, unsupported path/identity, offline
    uint64_t volume = 0;
    FolderEntry entries[kFolderMaxFiles]{};
};
static_assert(sizeof(WireFolder) <= 8192);
bool ValidFolderWire(const WireFolder& wire, const std::wstring& folder);
int RunFolderWorker(const std::wstring& folder);
struct FolderResult {
    WireFolder wire{};
    bool canceled = false;
    bool timeout = false;
};
FolderResult RunIsolatedFolder(const std::wstring& folder, const volatile LONG* cancel);

// Only attribute a child scan to its enumerated volume/File ID. Preserve an
// existing error or cancellation, but never present holders of an unmatched
// or unverifiable pathname as evidence about that directory entry.
inline void ReconcileFolderObservation(ScanResult& result, const WireFolder& wire, size_t index) {
    const bool validIndex = index < wire.count && index < kFolderMaxFiles;
    const TargetIdentity expected = validIndex ? TargetIdentity{wire.volume, wire.entries[index].fileId} :
        TargetIdentity{};
    const bool historicalMatches = validIndex && result.provisionalIdentity &&
        *result.provisionalIdentity == expected;
    if (validIndex && result.targetIdentityAvailable &&
        result.targetVolume == expected.volume && result.targetFileId == expected.fileId) {
        if (result.provisionalIdentity && !historicalMatches) {
            result.provisional.clear();
            result.provisionalIdentity.reset();
            result.partial = true;
        }
        return;
    }
    result.hits.clear();
    if (!historicalMatches) {
        result.provisional.clear();
        result.provisionalIdentity.reset();
    }
    result.targetIdentityAvailable = false;
    result.targetVolume = 0;
    result.targetFileId = {};
    if (!result.win32Error && !result.ntstatus && !result.canceled && !result.timeout)
        result.win32Error = ERROR_INVALID_DATA;
    result.partial = true;
}
}
