#pragma once

#include "clrs/types.hpp"

#include <array>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>

namespace clrs::crypto {

using Point = std::array<std::uint8_t, 33>; // Compressed secp256k1 point

[[nodiscard]] bool IsValidPoint(std::span<const std::uint8_t, 33> point) noexcept;
[[nodiscard]] bool IsValidScalar(std::span<const std::uint8_t, 32> scalar) noexcept;

// Computes k * G (compressed 33-byte point). Returns std::nullopt if scalar is invalid.
[[nodiscard]] std::optional<Point> ScalarMulBase(std::span<const std::uint8_t, 32> scalar);

// Computes k * P (compressed 33-byte point). Returns std::nullopt if point or scalar is invalid.
[[nodiscard]] std::optional<Point> ScalarMul(
    std::span<const std::uint8_t, 33> point,
    std::span<const std::uint8_t, 32> scalar);

// Computes A + B on secp256k1. Returns std::nullopt on invalid inputs or point at infinity.
[[nodiscard]] std::optional<Point> PointAdd(
    std::span<const std::uint8_t, 33> a,
    std::span<const std::uint8_t, 33> b);

// Scalar arithmetic modulo curve order n over symmetric domain [1, n - 1] for both operands.
// Returns std::nullopt if either input is outside [1, n - 1] or the result is 0 mod n.
[[nodiscard]] std::optional<Scalar> ScalarAdd(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b);
[[nodiscard]] std::optional<Scalar> ScalarSub(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b);
[[nodiscard]] std::optional<Scalar> ScalarMulMod(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b);
// Secret-preserving variant of ScalarMulMod (e.g., for computing c_i * x_i).
[[nodiscard]] std::optional<SecretScalar> SecretScalarMulMod(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b);

// Deterministic hash-to-point H_p(data) onto secp256k1 via try-and-increment:
// finds first valid x = SHA-256("CLRS-Hp:" || uint32_be(ctr) || parts...), then derives
// an unbiased parity byte (0x02 or 0x03) from SHA-256("CLRS-Hp-sign:" || x)[0] & 1.
// Variable-time in the retry loop; callers must pass only public inputs (e.g., H(Ring) || P_j || ctx).
[[nodiscard]] Point HashToPoint(std::span<const std::uint8_t> data);
[[nodiscard]] Point HashToPoint(std::initializer_list<std::span<const std::uint8_t>> parts);
[[nodiscard]] Point HashToPoint(std::span<const std::span<const std::uint8_t>> parts);

// Deterministic hash-to-scalar H_s(data) in [1, n - 1] via try-and-increment:
// first valid scalar SHA-256("CLRS-Hs:" || uint32_be(ctr) || parts...).
[[nodiscard]] Scalar HashToScalar(std::span<const std::uint8_t> data);
[[nodiscard]] Scalar HashToScalar(std::initializer_list<std::span<const std::uint8_t>> parts);
[[nodiscard]] Scalar HashToScalar(std::span<const std::span<const std::uint8_t>> parts);

} // namespace clrs::crypto
