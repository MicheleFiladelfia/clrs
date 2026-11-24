#include "crypto/secp256k1.hpp"
#include "crypto/random.hpp"
#include "crypto/sha256_internal.hpp"

#include <secp256k1.h>

#include <algorithm>
#include <array>
#include <limits>
#include <memory>
#include <stdexcept>

namespace clrs::crypto {
namespace {

using SecpCtxPtr = std::unique_ptr<secp256k1_context, decltype(&secp256k1_context_destroy)>;

// Static context verified once via selftest for public-only / noexcept curve operations.
const secp256k1_context* StaticSecpContext() noexcept {
    static const bool self_tested = [] {
        secp256k1_selftest();
        return true;
    }();
    (void)self_tested;
    return secp256k1_context_static;
}

// Randomized full context for operations involving secret scalars.
const secp256k1_context* SecpContext() {
    static const SecpCtxPtr ctx = [] {
        SecpCtxPtr c(secp256k1_context_create(SECP256K1_CONTEXT_NONE), &secp256k1_context_destroy);
        if (!c) {
            throw std::runtime_error("Failed to create secp256k1 context");
        }
        SecretBytes<32, struct SecpSeedTag> seed{};
        RandomBytes(seed.bytes);
        if (secp256k1_context_randomize(c.get(), seed.bytes.data()) != 1) {
            throw std::runtime_error("Failed to randomize secp256k1 context");
        }
        return c;
    }();
    return ctx.get();
}

Point SerializeCompressed(const secp256k1_context* ctx, const secp256k1_pubkey& pk) {
    Point out{};
    std::size_t out_len = out.size();
    if (secp256k1_ec_pubkey_serialize(ctx, out.data(), &out_len, &pk, SECP256K1_EC_COMPRESSED) != 1 ||
        out_len != out.size()) {
        throw std::runtime_error("secp256k1_ec_pubkey_serialize failed");
    }
    return out;
}

std::optional<secp256k1_pubkey> ParsePoint(
    const secp256k1_context* ctx,
    std::span<const std::uint8_t, 33> point) noexcept {
    secp256k1_pubkey pk{};
    if (secp256k1_ec_pubkey_parse(ctx, &pk, point.data(), point.size()) != 1) {
        return std::nullopt;
    }
    return pk;
}

} // namespace

bool IsValidPoint(std::span<const std::uint8_t, 33> point) noexcept {
    return ParsePoint(StaticSecpContext(), point).has_value();
}

bool IsValidScalar(std::span<const std::uint8_t, 32> scalar) noexcept {
    return secp256k1_ec_seckey_verify(StaticSecpContext(), scalar.data()) == 1;
}

std::optional<Point> ScalarMulBase(std::span<const std::uint8_t, 32> scalar) {
    const auto* ctx = SecpContext();
    secp256k1_pubkey pk{};
    if (secp256k1_ec_pubkey_create(ctx, &pk, scalar.data()) != 1) {
        return std::nullopt;
    }
    return SerializeCompressed(ctx, pk);
}

std::optional<Point> ScalarMul(
    std::span<const std::uint8_t, 33> point,
    std::span<const std::uint8_t, 32> scalar) {
    const auto* ctx = SecpContext();
    auto pk = ParsePoint(ctx, point);
    if (!pk || secp256k1_ec_pubkey_tweak_mul(ctx, &*pk, scalar.data()) != 1) {
        return std::nullopt;
    }
    return SerializeCompressed(ctx, *pk);
}

std::optional<Point> PointAdd(
    std::span<const std::uint8_t, 33> a,
    std::span<const std::uint8_t, 33> b) {
    const auto* ctx = SecpContext();
    const auto pk_a = ParsePoint(ctx, a);
    const auto pk_b = ParsePoint(ctx, b);
    if (!pk_a || !pk_b) {
        return std::nullopt;
    }
    const secp256k1_pubkey* ins[2] = {&*pk_a, &*pk_b};
    secp256k1_pubkey sum{};
    if (secp256k1_ec_pubkey_combine(ctx, &sum, ins, 2) != 1) {
        return std::nullopt;
    }
    return SerializeCompressed(ctx, sum);
}

std::optional<Scalar> ScalarAdd(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b) {
    if (!IsValidScalar(b)) {
        return std::nullopt;
    }
    Scalar out{};
    std::copy(a.begin(), a.end(), out.bytes.begin());
    if (secp256k1_ec_seckey_tweak_add(SecpContext(), out.bytes.data(), b.data()) != 1) {
        SecureZero(out.bytes);
        return std::nullopt;
    }
    return out;
}

std::optional<Scalar> ScalarSub(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b) {
    SecretScalar neg_b{};
    std::copy(b.begin(), b.end(), neg_b.bytes.begin());
    if (secp256k1_ec_seckey_negate(SecpContext(), neg_b.bytes.data()) != 1) {
        return std::nullopt;
    }
    return ScalarAdd(a, neg_b.bytes);
}

std::optional<SecretScalar> SecretScalarMulMod(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b) {
    SecretScalar out{};
    std::copy(a.begin(), a.end(), out.bytes.begin());
    if (secp256k1_ec_seckey_tweak_mul(SecpContext(), out.bytes.data(), b.data()) != 1) {
        return std::nullopt;
    }
    return out;
}

std::optional<Scalar> ScalarMulMod(
    std::span<const std::uint8_t, 32> a,
    std::span<const std::uint8_t, 32> b) {
    auto product = SecretScalarMulMod(a, b);
    if (!product) {
        return std::nullopt;
    }
    Scalar out{};
    out.bytes = product->bytes;
    return out;
}

Point HashToPoint(std::span<const std::uint8_t> data) {
    return HashToPoint(std::span<const std::span<const std::uint8_t>>{&data, 1});
}

Point HashToPoint(std::initializer_list<std::span<const std::uint8_t>> parts) {
    return HashToPoint(std::span<const std::span<const std::uint8_t>>{parts.begin(), parts.size()});
}

Point HashToPoint(std::span<const std::span<const std::uint8_t>> parts) {
    static constexpr std::array<std::uint8_t, 8> kDomainTag = {
        'C', 'L', 'R', 'S', '-', 'H', 'p', ':'
    };
    static constexpr std::array<std::uint8_t, 13> kSignDomainTag = {
        'C', 'L', 'R', 'S', '-', 'H', 'p', '-', 's', 'i', 'g', 'n', ':'
    };
    const auto* ctx = StaticSecpContext();
    detail::Sha256Ctx hasher;
    secp256k1_pubkey pk{};
    Point candidate{};

    for (std::uint64_t counter = 0;
         counter <= static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max());
         ++counter) {
        hasher.Update(kDomainTag);
        hasher.UpdateU32Be(static_cast<std::uint32_t>(counter));
        for (const auto& part : parts) {
            hasher.Update(part);
        }
        const Hash256 x = hasher.FinalizeAndReset();
        candidate[0] = 0x02;
        std::copy(x.begin(), x.end(), candidate.begin() + 1);
        if (secp256k1_ec_pubkey_parse(ctx, &pk, candidate.data(), candidate.size()) == 1) {
            hasher.Update(kSignDomainTag);
            hasher.Update(x);
            const Hash256 sign_hash = hasher.FinalizeAndReset();
            candidate[0] = static_cast<std::uint8_t>(0x02U | (sign_hash[0] & 0x01U));
            if (secp256k1_ec_pubkey_parse(ctx, &pk, candidate.data(), candidate.size()) == 1) {
                return SerializeCompressed(ctx, pk);
            }
        }
    }
    throw std::runtime_error("HashToPoint counter exhausted");
}

Scalar HashToScalar(std::span<const std::uint8_t> data) {
    return HashToScalar(std::span<const std::span<const std::uint8_t>>{&data, 1});
}

Scalar HashToScalar(std::initializer_list<std::span<const std::uint8_t>> parts) {
    return HashToScalar(std::span<const std::span<const std::uint8_t>>{parts.begin(), parts.size()});
}

Scalar HashToScalar(std::span<const std::span<const std::uint8_t>> parts) {
    static constexpr std::array<std::uint8_t, 8> kDomainTag = {
        'C', 'L', 'R', 'S', '-', 'H', 's', ':'
    };
    detail::Sha256Ctx hasher;

    for (std::uint64_t counter = 0;
         counter <= static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max());
         ++counter) {
        hasher.Update(kDomainTag);
        hasher.UpdateU32Be(static_cast<std::uint32_t>(counter));
        for (const auto& part : parts) {
            hasher.Update(part);
        }
        const Hash256 h = hasher.FinalizeAndReset();
        if (IsValidScalar(h)) {
            Scalar out{};
            out.bytes = h;
            return out;
        }
    }
    throw std::runtime_error("HashToScalar counter exhausted");
}

} // namespace clrs::crypto
