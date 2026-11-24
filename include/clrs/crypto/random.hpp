#pragma once

#include "clrs/types.hpp"

#include <cstdint>
#include <span>

namespace clrs::crypto {

// Constant-time byte comparison when a.size() == b.size() (length mismatch returns early).
[[nodiscard]] bool ConstantTimeEqual(
    std::span<const std::uint8_t> a,
    std::span<const std::uint8_t> b) noexcept;

void RandomBytes(std::span<std::uint8_t> out);

// Generates a uniform random valid secp256k1 scalar in [1, n - 1].
// Use RandomScalar() for public scalars (e.g., simulated ring responses s_j) and
// RandomSecretScalar() for secret scalars (e.g., ephemeral nonces alpha or private keys).
[[nodiscard]] Scalar RandomScalar();
[[nodiscard]] SecretScalar RandomSecretScalar();

} // namespace clrs::crypto
