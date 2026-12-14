#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <type_traits>

namespace lockpeek::qa {
struct Random {
    uint32_t state = 0x4c504631u;
    uint32_t next() noexcept {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        return state;
    }
    size_t index(size_t limit) noexcept { return next() % limit; }
};

inline void Mutate(std::span<std::byte> bytes, Random& rng, size_t iteration) noexcept {
    if (bytes.empty()) return;
    if (iteration < bytes.size() && iteration < 128) {
        bytes[iteration] ^= std::byte{0xff};
        return;
    }
    const size_t changes = 1 + rng.index(8);
    for (size_t j = 0; j < changes; ++j) {
        const auto offset = rng.index(bytes.size());
        bytes[offset] ^= static_cast<std::byte>(1 + rng.index(255));
    }
}

template<class T, class Check>
bool Mutations(const T& seed, Check check, uint32_t key) {
    static_assert(std::is_trivially_copyable_v<T>);
    Random rng{key};
    for (size_t i = 0; i < 2048; ++i) {
        T value{};
        std::memcpy(&value, &seed, sizeof(value));
        Mutate(std::as_writable_bytes(std::span{&value, size_t{1}}), rng, i);
        if (!check(value)) return false;
    }
    return true;
}
}
