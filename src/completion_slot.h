#pragma once
#include <cstdint>
#include <optional>
#include <type_traits>
#include <utility>

namespace lockpeek {
// Single in-flight operation; caller holds its mutex for every access.
// A failed allocation while constructing a value can be published as a
// scalar error without allocating another result object.
template<class T>
class CompletionSlot {
    static_assert(std::is_nothrow_move_assignable_v<T>);
    std::optional<T> value_;
    uint64_t generation_ = 0;
    uint32_t error_ = 0;
public:
    void Publish(uint64_t generation, T&& value) {
        value_.emplace(std::move(value));
        generation_ = generation;
        error_ = 0;
    }
    void PublishFailure(uint64_t generation, uint32_t error) noexcept {
        value_.reset();
        generation_ = generation;
        error_ = error;
    }
    // Only the matching generation consumes a result. Superseded evidence
    // is discarded without touching the currently selected file's result.
    bool Take(uint64_t generation, bool discard, T& result, uint32_t& error) noexcept {
        if (generation_ != generation || (!value_ && !error_)) return false;
        error = error_;
        if (!discard && value_) result = std::move(*value_);
        value_.reset();
        error_ = 0;
        return true;
    }
};
} // namespace lockpeek
