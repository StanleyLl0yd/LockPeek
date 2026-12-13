#pragma once
#include "scanner.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <span>

namespace lockpeek {
inline constexpr uint32_t kScanProgressMagic = 0x3150504c; // LPP1
struct WireScanProgress {
    uint32_t magic = kScanProgressMagic, size = 0;
    WireHit hit{};
};
static_assert(sizeof(WireScanProgress) == 24);
static_assert(sizeof(WireScanProgress) < sizeof(WireResult));

// Generation-local framing only. The caller must separately establish the
// worker exit outcome; provisional records never enter confirmed hit lists.
class ScanProgressReader {
    std::array<std::byte, sizeof(WireResult)> buffer_{};
    std::array<WireHit, kMaxHits> observations_{};
    WireResult terminal_{};
    size_t used_ = 0, expected_ = 8, count_ = 0;
    bool invalid_ = false, final_ = false;

    bool fail() noexcept { invalid_ = true; return false; }
    bool record() noexcept {
        uint32_t magic = 0;
        std::memcpy(&magic, buffer_.data(), sizeof(magic));
        if (magic == kScanProgressMagic) {
            WireScanProgress item{};
            std::memcpy(&item, buffer_.data(), sizeof(item));
            if (count_ == kMaxHits || !item.hit.pid || !item.hit.creation ||
                (item.hit.match != static_cast<uint32_t>(Match::FileId) &&
                 item.hit.match != static_cast<uint32_t>(Match::Path))) return fail();
            for (size_t i = 0; i < count_; ++i)
                if (observations_[i].pid == item.hit.pid) return fail();
            observations_[count_++] = item.hit;
        } else {
            std::memcpy(&terminal_, buffer_.data(), sizeof(terminal_));
            if (!ValidWire(terminal_)) return fail();
            final_ = true;
        }
        used_ = 0;
        expected_ = 8;
        return true;
    }
public:
    bool append(std::span<const std::byte> bytes) noexcept {
        if (invalid_) return false;
        while (!bytes.empty()) {
            if (final_) return fail();
            const auto take = (std::min)(bytes.size(), expected_ - used_);
            std::memcpy(buffer_.data() + used_, bytes.data(), take);
            used_ += take;
            bytes = bytes.subspan(take);
            if (used_ != expected_) continue;
            if (expected_ == 8) {
                uint32_t header[2]{};
                std::memcpy(header, buffer_.data(), sizeof(header));
                if (header[0] == kScanProgressMagic && header[1] == sizeof(WireScanProgress))
                    expected_ = sizeof(WireScanProgress);
                else if (header[0] == kMagic && header[1] == sizeof(WireResult))
                    expected_ = sizeof(WireResult);
                else return fail();
            } else if (!record()) return false;
        }
        return true;
    }
    void invalidate() noexcept { invalid_ = true; }
    bool invalid() const noexcept { return invalid_; }
    bool incompleteRecord() const noexcept { return used_ != 0; }
    std::span<const WireHit> provisional() const noexcept {
        return invalid_ ? std::span<const WireHit>{} : std::span<const WireHit>{observations_.data(), count_};
    }
    const WireResult* terminal() const noexcept {
        return final_ && !invalid_ && !used_ ? &terminal_ : nullptr;
    }
};
}
