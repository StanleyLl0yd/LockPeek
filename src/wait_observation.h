#pragma once
#include "scanner.h"

namespace lockpeek {
enum class WaitObservation {
    None, Replaced, MissingPinned, MissingUnpinned, PartialPinned, PartialUnpinned
};

// Preserve the existing wait state semantics. This is only an observation,
// never proof that the original file is released or safe to delete.
inline WaitObservation EvaluateWaitObservation(bool waiting, bool hadMatches, bool pinned,
    uint64_t volume, const std::array<uint8_t, 16>& fileId, const ScanResult& result) noexcept {
    if (!waiting) return WaitObservation::None;
    if (pinned && result.targetIdentityAvailable &&
        (volume != result.targetVolume || fileId != result.targetFileId))
        return WaitObservation::Replaced;
    if (!hadMatches || !NoMatchingHandlesObserved(result) || result.ntstatus)
        return WaitObservation::None;
    if (result.partial || result.inaccessible || result.uninspectable)
        return pinned ? WaitObservation::PartialPinned : WaitObservation::PartialUnpinned;
    return pinned ? WaitObservation::MissingPinned : WaitObservation::MissingUnpinned;
}
constexpr bool NotifyWaitObservation(bool enabled, WaitObservation observation) noexcept {
    return enabled && observation != WaitObservation::None && observation != WaitObservation::Replaced;
}
}
