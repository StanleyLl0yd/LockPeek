#pragma once
#include "scanner.h"

namespace lockpeek {
enum class WaitObservation {
    None, Replaced, MissingPinned, MissingUnpinned, PartialPinned, PartialUnpinned
};

struct WaitIdentityHistory {
    bool pinned = false;
    bool unverifiedMatches = false;
    uint64_t volume = 0;
    std::array<uint8_t, 16> fileId{};

    void ObserveMatches(const ScanResult& result) noexcept {
        if (result.hits.empty()) return;
        if (!result.targetIdentityAvailable) {
            if (!pinned) unverifiedMatches = true;
        } else if (!pinned) {
            pinned = true;
            volume = result.targetVolume;
            fileId = result.targetFileId;
        }
    }
    void Begin(const ScanResult& result) noexcept {
        *this = {};
        if (result.targetIdentityAvailable) {
            pinned = true;
            volume = result.targetVolume;
            fileId = result.targetFileId;
        }
        ObserveMatches(result);
    }
    bool OriginalVerified() const noexcept { return pinned && !unverifiedMatches; }
};

// A later pin detects subsequent replacement but cannot verify earlier path-only matches.
inline WaitObservation EvaluateWaitObservation(bool waiting, bool hadMatches, const WaitIdentityHistory& history,
    const ScanResult& result) noexcept {
    if (!waiting) return WaitObservation::None;
    if (history.pinned && result.targetIdentityAvailable &&
        (history.volume != result.targetVolume || history.fileId != result.targetFileId))
        return WaitObservation::Replaced;
    if (!hadMatches || !NoMatchingHandlesObserved(result) || result.ntstatus)
        return WaitObservation::None;
    if (result.partial || result.inaccessible || result.uninspectable || result.skippedPathQueries)
        return history.OriginalVerified() ? WaitObservation::PartialPinned : WaitObservation::PartialUnpinned;
    return history.OriginalVerified() ? WaitObservation::MissingPinned : WaitObservation::MissingUnpinned;
}
constexpr bool NotifyWaitObservation(bool enabled, WaitObservation observation) noexcept {
    return enabled && observation != WaitObservation::None && observation != WaitObservation::Replaced;
}
}
