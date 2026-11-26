#pragma once

#include "clrs/types.hpp"

#include <compare>
#include <cstddef>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace clrs {

// CLRS ring size bounds
inline constexpr std::size_t kMinRingSize = 2;
inline constexpr std::size_t kMaxRingSize = 300;

enum class [[nodiscard]] RingStatus {
    Ok,
    TooSmall,        // < kMinRingSize
    TooLarge,        // > kMaxRingSize
    DuplicateKey,
    InvalidPublicKey // Not a valid compressed secp256k1 point
};

// Canonical set of unique, valid member public keys sorted lexicographically.
class Ring {
public:
    static Result<Ring, RingStatus> Create(std::span<const PublicKey> keys);

    std::size_t size() const noexcept { return keys_.size(); }
    const std::vector<PublicKey>& keys() const noexcept { return keys_; }
    auto begin() const noexcept { return keys_.begin(); }
    auto end() const noexcept { return keys_.end(); }
    const PublicKey& operator[](std::size_t i) const noexcept { return keys_[i]; }

    std::optional<std::size_t> IndexOf(const PublicKey& key) const noexcept;
    bool Contains(const PublicKey& key) const noexcept;

    auto operator<=>(const Ring&) const = default;

private:
    explicit Ring(std::vector<PublicKey> canonical_keys) noexcept
        : keys_(std::move(canonical_keys)) {}

    std::vector<PublicKey> keys_;
};

} // namespace clrs
