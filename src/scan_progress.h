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
    static constexpr size_t kMaxStreamBytes = sizeof(WireResult) + kMaxHits * sizeof(WireScanProgress) + 1;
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
inline constexpr uint32_t kGroupAdmissionMagic = 0x3141474c; // LGA1
inline constexpr uint32_t kGroupProgressMagic = 0x3150474c; // LGP1
struct WireGroupAdmission {
    uint32_t magic = kGroupAdmissionMagic, size = 0, count = 0, mask = 0;
    TargetIdentity identities[kScanGroupSize]{};
};
struct WireGroupProgress {
    uint32_t magic = kGroupProgressMagic, size = 0, mask = 0, reserved = 0;
    WireHit hit{};
};
static_assert(sizeof(WireGroupAdmission) == 88 && sizeof(WireGroupProgress) == 32);

// Admission binds every row to its original pinned File ID; aliases must
// receive exactly the same observations. Corrupt streams expose nothing.
class GroupProgressReader {
    std::array<std::byte, sizeof(WireGroup)> buffer_{};
    std::array<std::array<WireHit, kMaxHits>, kScanGroupSize> observations_{};
    std::array<size_t, kScanGroupSize> counts_{};
    WireGroupAdmission admission_{};
    WireGroup terminal_{};
    size_t requested_, used_ = 0, expected_ = 8;
    bool invalid_ = false, admitted_ = false, final_ = false;

    bool fail() noexcept { invalid_ = true; return false; }
    bool record() noexcept {
        uint32_t magic = 0;
        std::memcpy(&magic, buffer_.data(), sizeof(magic));
        if (magic == kGroupAdmissionMagic) {
            std::memcpy(&admission_, buffer_.data(), sizeof(admission_));
            if (admitted_ || admission_.count != requested_ ||
                (admission_.mask & ~((1u << requested_) - 1u))) return fail();
            for (size_t i = 0; i < kScanGroupSize; ++i) {
                const auto& id = admission_.identities[i];
                const bool present = (admission_.mask & (1u << i)) != 0;
                const bool usable = std::any_of(id.fileId.begin(), id.fileId.end(),
                    [](uint8_t b) { return b != 0; });
                if (present ? !usable : id != TargetIdentity{}) return fail();
            }
            admitted_ = true;
        } else if (magic == kGroupProgressMagic) {
            WireGroupProgress item{};
            std::memcpy(&item, buffer_.data(), sizeof(item));
            if (!admitted_ || !item.mask || (item.mask & ~admission_.mask) || item.reserved ||
                !item.hit.pid || !item.hit.creation ||
                item.hit.match != static_cast<uint32_t>(Match::FileId)) return fail();
            const TargetIdentity* first = nullptr;
            for (size_t i = 0; i < requested_; ++i)
                if (item.mask & (1u << i)) { first = &admission_.identities[i]; break; }
            if (!first) return fail();
            uint32_t aliases = 0;
            for (size_t i = 0; i < requested_; ++i)
                if ((admission_.mask & (1u << i)) && admission_.identities[i] == *first)
                    aliases |= 1u << i;
            if (aliases != item.mask) return fail();
            for (size_t i = 0; i < requested_; ++i) {
                if (!(item.mask & (1u << i))) continue;
                if (counts_[i] == kMaxHits) return fail();
                for (size_t j = 0; j < counts_[i]; ++j)
                    if (observations_[i][j].pid == item.hit.pid) return fail();
            }
            for (size_t i = 0; i < requested_; ++i)
                if (item.mask & (1u << i)) observations_[i][counts_[i]++] = item.hit;
        } else {
            std::memcpy(&terminal_, buffer_.data(), sizeof(terminal_));
            if (!admitted_ || !ValidGroupWire(terminal_, requested_)) return fail();
            for (size_t i = 0; i < requested_; ++i)
                if (terminal_.rows[i].identity != admission_.identities[i] ||
                    bool(terminal_.rows[i].flags & 4u) != bool(admission_.mask & (1u << i))) return fail();
            final_ = true;
        }
        used_ = 0;
        expected_ = 8;
        return true;
    }
public:
    static constexpr size_t kMaxStreamBytes = sizeof(WireGroupAdmission) +
        kScanGroupSize * kMaxHits * sizeof(WireGroupProgress) + sizeof(WireGroup) + 1;
    explicit GroupProgressReader(size_t requested) noexcept : requested_(requested),
        invalid_(requested < 2 || requested > kScanGroupSize) {}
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
                if (!admitted_ && header[0] == kGroupAdmissionMagic && header[1] == sizeof(WireGroupAdmission))
                    expected_ = sizeof(WireGroupAdmission);
                else if (admitted_ && header[0] == kGroupProgressMagic && header[1] == sizeof(WireGroupProgress))
                    expected_ = sizeof(WireGroupProgress);
                else if (admitted_ && header[0] == kGroupMagic && header[1] == sizeof(WireGroup))
                    expected_ = sizeof(WireGroup);
                else return fail();
            } else if (!record()) return false;
        }
        return true;
    }
    void invalidate() noexcept { invalid_ = true; }
    bool invalid() const noexcept { return invalid_; }
    bool incompleteRecord() const noexcept { return used_ != 0; }
    const TargetIdentity* identity(size_t row) const noexcept {
        return !invalid_ && admitted_ && row < requested_ && (admission_.mask & (1u << row))
            ? &admission_.identities[row] : nullptr;
    }
    std::span<const WireHit> provisional(size_t row) const noexcept {
        return identity(row) ? std::span<const WireHit>{observations_[row].data(), counts_[row]} :
            std::span<const WireHit>{};
    }
    const WireGroup* terminal() const noexcept {
        return final_ && !invalid_ && !used_ ? &terminal_ : nullptr;
    }
};

}
