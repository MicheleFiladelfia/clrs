#pragma once

#include <array>
#include <cstdint>
#include <initializer_list>
#include <span>

namespace clrs::crypto {

using Hash256 = std::array<std::uint8_t, 32>;

[[nodiscard]] Hash256 Sha256(std::span<const std::uint8_t> data);

// Multi-part SHA-256 without intermediate copies (fixed or dynamic part counts).
[[nodiscard]] Hash256 Sha256(std::initializer_list<std::span<const std::uint8_t>> parts);
[[nodiscard]] Hash256 Sha256(std::span<const std::span<const std::uint8_t>> parts);

} // namespace clrs::crypto
