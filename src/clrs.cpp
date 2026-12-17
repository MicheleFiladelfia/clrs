#include "clrs/clrs.hpp"
#include "crypto/random.hpp"
#include "crypto/secp256k1.hpp"
#include "crypto/sha256_internal.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>

namespace clrs {
namespace {

struct Commitments {
    crypto::Point l;
    crypto::Point r;
};

std::array<std::uint8_t, 8> EncodeU64Be(std::uint64_t value) noexcept {
    return {
        static_cast<std::uint8_t>((value >> 56) & 0xFFU),
        static_cast<std::uint8_t>((value >> 48) & 0xFFU),
        static_cast<std::uint8_t>((value >> 40) & 0xFFU),
        static_cast<std::uint8_t>((value >> 32) & 0xFFU),
        static_cast<std::uint8_t>((value >> 24) & 0xFFU),
        static_cast<std::uint8_t>((value >> 16) & 0xFFU),
        static_cast<std::uint8_t>((value >> 8) & 0xFFU),
        static_cast<std::uint8_t>(value & 0xFFU),
    };
}

crypto::Hash256 ComputeRingDigest(const Ring& ring) {
    static constexpr std::array<std::uint8_t, 10> kRingDomainTag = {
        'C', 'L', 'R', 'S', '-', 'R', 'i', 'n', 'g', ':'
    };
    crypto::detail::Sha256Ctx hasher;
    hasher.Update(kRingDomainTag);
    hasher.UpdateU32Be(static_cast<std::uint32_t>(ring.size()));
    for (const PublicKey& key : ring) {
        hasher.Update(key.view());
    }
    return hasher.FinalizeAndReset();
}

crypto::Point HashKeyWithContext(
    const crypto::Hash256& ring_digest,
    const PublicKey& key,
    const ContextId& context) {
    const std::array<std::uint8_t, 8> ctx_len = EncodeU64Be(context.value.size());
    const std::span<const std::uint8_t> ctx_bytes(
        reinterpret_cast<const std::uint8_t*>(context.value.data()),
        context.value.size());
    return crypto::HashToPoint({ring_digest, key.view(), ctx_len, ctx_bytes});
}

Scalar ComputeChallenge(
    const crypto::Hash256& ring_digest,
    const ContextId& context,
    const KeyImage& key_image,
    std::span<const std::uint8_t> message,
    const crypto::Point& l,
    const crypto::Point& r) {
    const std::array<std::uint8_t, 8> ctx_len = EncodeU64Be(context.value.size());
    const std::span<const std::uint8_t> ctx_bytes(
        reinterpret_cast<const std::uint8_t*>(context.value.data()),
        context.value.size());
    const std::array<std::uint8_t, 8> msg_len = EncodeU64Be(message.size());
    return crypto::HashToScalar({
        ring_digest,
        ctx_len,
        ctx_bytes,
        key_image.view(),
        msg_len,
        message,
        l,
        r,
    });
}

// Computes L_j = s_j * G + c_j * P_j and R_j = s_j * H_p(H(Ring) || P_j || len(ctx) || ctx) + c_j * I.
std::optional<Commitments> ComputeCommitments(
    const crypto::Hash256& ring_digest,
    const PublicKey& member_key,
    const KeyImage& key_image,
    const Scalar& response,
    const Scalar& challenge,
    const ContextId& context) {
    const crypto::Point hp = HashKeyWithContext(ring_digest, member_key, context);

    const std::optional<crypto::Point> s_g = crypto::ScalarMulBase(response.view());
    const std::optional<crypto::Point> c_p = crypto::ScalarMul(member_key.view(), challenge.view());
    const std::optional<crypto::Point> s_hp = crypto::ScalarMul(hp, response.view());
    const std::optional<crypto::Point> c_i = crypto::ScalarMul(key_image.view(), challenge.view());
    if (!s_g || !c_p || !s_hp || !c_i) {
        return std::nullopt;
    }

    const std::optional<crypto::Point> l = crypto::PointAdd(*s_g, *c_p);
    const std::optional<crypto::Point> r = crypto::PointAdd(*s_hp, *c_i);
    if (!l || !r) {
        return std::nullopt;
    }

    return Commitments{.l = *l, .r = *r};
}

std::pair<crypto::Point, KeyImage> ComputeSignerKeyImage(
    const crypto::Hash256& ring_digest,
    const PublicKey& signer_key,
    const SecretKey& secret_key,
    const ContextId& context) {
    const crypto::Point hp_signer = HashKeyWithContext(ring_digest, signer_key, context);
    const std::optional<crypto::Point> key_image_point =
        crypto::ScalarMul(hp_signer, secret_key.view());
    if (!key_image_point) {
        throw std::runtime_error("Failed to compute context-bound key image");
    }
    return {hp_signer, KeyImage{*key_image_point}};
}

Commitments ComputeInitialCommitments(const crypto::Point& hp_signer, const SecretScalar& alpha) {
    const std::optional<crypto::Point> l_signer = crypto::ScalarMulBase(alpha.view());
    const std::optional<crypto::Point> r_signer = crypto::ScalarMul(hp_signer, alpha.view());
    if (!l_signer || !r_signer) {
        throw std::runtime_error("Failed to compute signer commitments");
    }
    return Commitments{.l = *l_signer, .r = *r_signer};
}

} // namespace

bool IsValidKeyPair(const KeyPair& keys) {
    if (!crypto::IsValidScalar(keys.secret_key.view())) {
        return false;
    }
    const std::optional<crypto::Point> derived = crypto::ScalarMulBase(keys.secret_key.view());
    return derived.has_value() && *derived == keys.public_key.bytes;
}

KeyPair GenerateKeyPair() {
    SecretScalar secret = crypto::RandomSecretScalar();
    const std::optional<crypto::Point> public_point = crypto::ScalarMulBase(secret.view());
    if (!public_point) {
        throw std::runtime_error("Failed to derive secp256k1 public key");
    }
    return KeyPair{
        .public_key = PublicKey{*public_point},
        .secret_key = SecretKey(std::move(secret.bytes)),
    };
}

Result<Signature, SignStatus> Sign(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const KeyPair& signer_keys) {
    // 1. Validate signer key pair (x_i, P_i = x_i * G) and locate index i in {P_0, ..., P_{N-1}}.
    if (!IsValidKeyPair(signer_keys)) {
        return Result<Signature, SignStatus>::Err(SignStatus::InvalidKey);
    }
    const std::optional<std::size_t> signer_index = ring.IndexOf(signer_keys.public_key);
    if (!signer_index) {
        return Result<Signature, SignStatus>::Err(SignStatus::SignerNotInRing);
    }

    // 2. Compute canonical ring digest H(Ring) and context/ring-bound key image.
    const crypto::Hash256 ring_digest = ComputeRingDigest(ring);
    const auto [hp_signer, key_image] =
        ComputeSignerKeyImage(ring_digest, ring[*signer_index], signer_keys.secret_key, context);

    // 3. Sample one-time nonce alpha and compute initial commitments (L_i, R_i).
    const SecretScalar alpha = crypto::RandomSecretScalar();
    const Commitments init = ComputeInitialCommitments(hp_signer, alpha);

    Signature signature{};
    signature.key_image = key_image;
    signature.responses.resize(ring.size());

    // 4. Seed the challenge chain and simulate every other ring member j != i.
    const std::size_t ring_size = ring.size();
    Scalar challenge = ComputeChallenge(ring_digest, context, key_image, message, init.l, init.r);
    if ((*signer_index + 1) % ring_size == 0) {
        signature.c0 = challenge;
    }
    for (std::size_t offset = 1; offset < ring_size; ++offset) {
        const std::size_t index = (*signer_index + offset) % ring_size;
        signature.responses[index] = crypto::RandomScalar();

        const std::optional<Commitments> step = ComputeCommitments(
            ring_digest, ring[index], signature.key_image,
            signature.responses[index], challenge, context);
        if (!step) {
            throw std::runtime_error("Failed to compute simulated ring step");
        }

        challenge = ComputeChallenge(
            ring_digest, context, signature.key_image, message, step->l, step->r);
        if ((index + 1) % ring_size == 0) {
            signature.c0 = challenge;
        }
    }

    // 5. Close both chains at signer index i: s_i = alpha - c_i * x_i (mod n).
    const std::optional<SecretScalar> cx =
        crypto::SecretScalarMulMod(challenge.view(), signer_keys.secret_key.view());
    const std::optional<Scalar> closing_response =
        cx ? crypto::ScalarSub(alpha.view(), cx->view()) : std::nullopt;
    if (!closing_response) {
        throw std::runtime_error("Failed to compute closing response");
    }
    signature.responses[*signer_index] = *closing_response;

    return Result<Signature, SignStatus>::Ok(SignStatus::Ok, std::move(signature));
}

bool Verify(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const Signature& signature) {
    // 1. Validate signature shape, key image point I, and initial challenge c_0.
    const std::size_t ring_size = ring.size();
    if (signature.responses.size() != ring_size) {
        return false;
    }
    if (!crypto::IsValidPoint(signature.key_image.view()) ||
        !crypto::IsValidScalar(signature.c0.view())) {
        return false;
    }

    // 2. Recompute the challenge chain starting from c_0:
    //    L_j = s_j * G + c_j * P_j
    //    R_j = s_j * H_p(H(Ring) || P_j || len(ctx) || ctx) + c_j * I
    //    c_{j+1} = H_s(H(Ring) || len(ctx) || ctx || I || len(m) || m || L_j || R_j)
    const crypto::Hash256 ring_digest = ComputeRingDigest(ring);
    Scalar challenge = signature.c0;
    for (std::size_t index = 0; index < ring_size; ++index) {
        const std::optional<Commitments> step = ComputeCommitments(
            ring_digest, ring[index], signature.key_image, signature.responses[index], challenge, context);
        if (!step) {
            return false;
        }
        challenge =
            ComputeChallenge(ring_digest, context, signature.key_image, message, step->l, step->r);
    }

    // 3. Accept if and only if the ring closes on the initial challenge: c_N == c_0.
    return crypto::ConstantTimeEqual(challenge.view(), signature.c0.view());
}

} // namespace clrs
