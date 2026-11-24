#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace clrs {

using Bytes = std::vector<std::uint8_t>;

// Cryptographically scrubs `buffer` (backed by OPENSSL_cleanse to resist dead-store elimination).
void SecureZero(std::span<std::uint8_t> buffer) noexcept;

template <typename T, typename Status>
struct [[nodiscard]] Result {
    Status status{};
    std::optional<T> value;

    bool has_value() const noexcept { return value.has_value(); }
    explicit operator bool() const noexcept { return value.has_value(); }

    static Result Ok(Status st, T val) noexcept(
        std::is_nothrow_move_constructible_v<T> &&
        std::is_nothrow_move_constructible_v<Status>) {
        return Result{std::move(st), std::optional<T>(std::move(val))};
    }

    static Result Err(Status st) noexcept(
        std::is_nothrow_move_constructible_v<Status>) {
        return Result{std::move(st), std::nullopt};
    }
};

// Strong-typed fixed-size byte buffer
template <std::size_t N, typename Tag>
struct FixedBytes {
    static constexpr std::size_t kSize = N;

    std::array<std::uint8_t, N> bytes{};

    constexpr std::span<const std::uint8_t, N> view() const noexcept { return bytes; }
    constexpr std::span<std::uint8_t, N> view() noexcept { return bytes; }

    auto operator<=>(const FixedBytes&) const = default;
};

// Move-only fixed-size secret buffer; zeroes memory on move and destruction
template <std::size_t N, typename Tag>
struct SecretBytes {
    static constexpr std::size_t kSize = N;

    std::array<std::uint8_t, N> bytes{};

    SecretBytes() = default;
    // Copies from `init` and zeroes the source array
    explicit SecretBytes(std::array<std::uint8_t, N>&& init) noexcept : bytes(init) {
        SecureZero(init);
    }

    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;

    SecretBytes(SecretBytes&& other) noexcept : bytes(other.bytes) { other.Wipe(); }
    SecretBytes& operator=(SecretBytes&& other) noexcept {
        if (this != &other) {
            Wipe();
            bytes = other.bytes;
            other.Wipe();
        }
        return *this;
    }

    ~SecretBytes() { Wipe(); }

    constexpr std::span<const std::uint8_t, N> view() const noexcept { return bytes; }
    constexpr std::span<std::uint8_t, N> view() noexcept { return bytes; }

    void Wipe() noexcept { SecureZero(bytes); }
};

using PublicKey    = FixedBytes<33, struct PublicKeyTag>;     // Compressed secp256k1 point
using SecretKey    = SecretBytes<32, struct SecretKeyTag>;    // secp256k1 private key scalar
using SecretScalar = SecretBytes<32, struct SecretScalarTag>; // Secret ephemeral/intermediate scalar
using KeyImage     = FixedBytes<33, struct KeyImageTag>;      // Context-bound linking tag
using Scalar       = FixedBytes<32, struct ScalarTag>;        // Public secp256k1 scalar

struct ContextId {
    std::string value; // Linkability scope
    auto operator<=>(const ContextId&) const = default;
};

struct KeyPair {
    PublicKey public_key;
    SecretKey secret_key;
};

} // namespace clrs
