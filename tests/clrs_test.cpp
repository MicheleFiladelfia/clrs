#include "clrs/clrs.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace clrs {
namespace {

std::span<const std::uint8_t> AsBytes(std::string_view text) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

std::vector<KeyPair> MakeKeyPairs(std::size_t count) {
    std::vector<KeyPair> pairs;
    pairs.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        pairs.push_back(GenerateKeyPair());
    }
    return pairs;
}

std::vector<PublicKey> ExtractPublicKeys(const std::vector<KeyPair>& pairs) {
    std::vector<PublicKey> keys;
    keys.reserve(pairs.size());
    for (const KeyPair& pair : pairs) {
        keys.push_back(pair.public_key);
    }
    return keys;
}

TEST(RingTest, RejectsTooSmallAndTooLarge) {
    const std::vector<KeyPair> one = MakeKeyPairs(1);
    const std::vector<PublicKey> one_pk = ExtractPublicKeys(one);

    const Result<Ring, RingStatus> empty_res = Ring::Create({});
    EXPECT_FALSE(empty_res.has_value());
    EXPECT_EQ(empty_res.status, RingStatus::TooSmall);

    const Result<Ring, RingStatus> one_res = Ring::Create(one_pk);
    EXPECT_FALSE(one_res.has_value());
    EXPECT_EQ(one_res.status, RingStatus::TooSmall);

    const std::vector<KeyPair> too_many = MakeKeyPairs(kMaxRingSize + 1);
    const std::vector<PublicKey> too_many_pk = ExtractPublicKeys(too_many);
    const Result<Ring, RingStatus> large_res = Ring::Create(too_many_pk);
    EXPECT_FALSE(large_res.has_value());
    EXPECT_EQ(large_res.status, RingStatus::TooLarge);
}

TEST(RingTest, RejectsInvalidPublicKeyAndDuplicates) {
    const std::vector<KeyPair> pairs = MakeKeyPairs(2);

    std::vector<PublicKey> with_invalid = {pairs[0].public_key, PublicKey{}};
    const Result<Ring, RingStatus> invalid_res = Ring::Create(with_invalid);
    EXPECT_FALSE(invalid_res.has_value());
    EXPECT_EQ(invalid_res.status, RingStatus::InvalidPublicKey);

    std::vector<PublicKey> with_dup = {pairs[0].public_key, pairs[1].public_key, pairs[0].public_key};
    const Result<Ring, RingStatus> dup_res = Ring::Create(with_dup);
    EXPECT_FALSE(dup_res.has_value());
    EXPECT_EQ(dup_res.status, RingStatus::DuplicateKey);
}

TEST(RingTest, CanonicalOrderingAndLookup) {
    const std::vector<KeyPair> pairs = MakeKeyPairs(5);
    const std::vector<PublicKey> keys = ExtractPublicKeys(pairs);
    std::vector<PublicKey> reversed(keys.rbegin(), keys.rend());

    const Result<Ring, RingStatus> r1 = Ring::Create(keys);
    const Result<Ring, RingStatus> r2 = Ring::Create(reversed);
    ASSERT_TRUE(r1.has_value());
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(*r1.value, *r2.value);
    EXPECT_TRUE(std::is_sorted(r1.value->begin(), r1.value->end()));

    for (const PublicKey& key : keys) {
        EXPECT_TRUE(r1.value->Contains(key));
        const std::optional<std::size_t> idx = r1.value->IndexOf(key);
        ASSERT_TRUE(idx.has_value());
        EXPECT_EQ((*r1.value)[*idx], key);
    }

    const KeyPair outsider = GenerateKeyPair();
    EXPECT_FALSE(r1.value->Contains(outsider.public_key));
    EXPECT_FALSE(r1.value->IndexOf(outsider.public_key).has_value());
}

TEST(ClrsTest, SignAndVerifyAllSignerPositions) {
    const std::vector<KeyPair> pairs = MakeKeyPairs(5);
    const std::vector<PublicKey> keys = ExtractPublicKeys(pairs);
    const Result<Ring, RingStatus> ring_res = Ring::Create(keys);
    ASSERT_TRUE(ring_res.has_value());

    const ContextId ctx{"thread-42"};
    const std::span<const std::uint8_t> msg = AsBytes("hello context-aware ring");

    for (const KeyPair& signer : pairs) {
        const Result<Signature, SignStatus> sig_res = Sign(msg, *ring_res.value, ctx, signer);
        ASSERT_TRUE(sig_res.has_value());
        EXPECT_EQ(sig_res.status, SignStatus::Ok);
        EXPECT_EQ(sig_res.value->responses.size(), ring_res.value->size());
        EXPECT_TRUE(Verify(msg, *ring_res.value, ctx, *sig_res.value));
    }
}

TEST(ClrsTest, BoundaryRingSizesAndEmptyInputs) {
    for (const std::size_t ring_size : {kMinRingSize, kMaxRingSize}) {
        const std::vector<KeyPair> pairs = MakeKeyPairs(ring_size);
        const std::vector<PublicKey> keys = ExtractPublicKeys(pairs);
        const Result<Ring, RingStatus> ring_res = Ring::Create(keys);
        ASSERT_TRUE(ring_res.has_value());

        const ContextId empty_ctx{""};
        const Result<Signature, SignStatus> sig_res =
            Sign({}, *ring_res.value, empty_ctx, pairs.back());
        ASSERT_TRUE(sig_res.has_value());
        EXPECT_TRUE(Verify({}, *ring_res.value, empty_ctx, *sig_res.value));
    }
}

TEST(ClrsTest, ContextBoundLinkabilityAndUnlinkability) {
    const std::vector<KeyPair> pairs = MakeKeyPairs(4);
    const std::vector<PublicKey> keys = ExtractPublicKeys(pairs);
    const Result<Ring, RingStatus> ring_res = Ring::Create(keys);
    ASSERT_TRUE(ring_res.has_value());

    const ContextId ctx_a{"thread-alpha"};
    const ContextId ctx_b{"thread-beta"};

    const Result<Signature, SignStatus> sig_a1 =
        Sign(AsBytes("message 1"), *ring_res.value, ctx_a, pairs[0]);
    const Result<Signature, SignStatus> sig_a2 =
        Sign(AsBytes("message 2"), *ring_res.value, ctx_a, pairs[0]);
    const Result<Signature, SignStatus> sig_b1 =
        Sign(AsBytes("message 1"), *ring_res.value, ctx_b, pairs[0]);
    const Result<Signature, SignStatus> sig_other =
        Sign(AsBytes("message 1"), *ring_res.value, ctx_a, pairs[1]);

    ASSERT_TRUE(sig_a1.has_value());
    ASSERT_TRUE(sig_a2.has_value());
    ASSERT_TRUE(sig_b1.has_value());
    ASSERT_TRUE(sig_other.has_value());

    // Same signer + same context -> identical key image (linkable), but distinct randomized signature
    EXPECT_EQ(sig_a1.value->key_image, sig_a2.value->key_image);
    EXPECT_NE(sig_a1.value->c0, sig_a2.value->c0);

    // Same signer + different context -> distinct key images (unlinkable across contexts)
    EXPECT_NE(sig_a1.value->key_image, sig_b1.value->key_image);

    // Different signers + same context -> distinct key images
    EXPECT_NE(sig_a1.value->key_image, sig_other.value->key_image);

    // Same signer + same context across distinct rings -> distinct key images (cross-ring unlinkability)
    const KeyPair extra_member = GenerateKeyPair();
    const std::vector<PublicKey> ring_b_keys = {pairs[0].public_key, pairs[1].public_key, extra_member.public_key};
    const Result<Ring, RingStatus> ring_b = Ring::Create(ring_b_keys);
    ASSERT_TRUE(ring_b.has_value());

    const Result<Signature, SignStatus> sig_other_ring =
        Sign(AsBytes("message 1"), *ring_b.value, ctx_a, pairs[0]);
    ASSERT_TRUE(sig_other_ring.has_value());
    EXPECT_TRUE(Verify(AsBytes("message 1"), *ring_b.value, ctx_a, *sig_other_ring.value));
    EXPECT_NE(sig_a1.value->key_image, sig_other_ring.value->key_image);
    EXPECT_FALSE(Verify(AsBytes("message 1"), *ring_res.value, ctx_a, *sig_other_ring.value));
}

TEST(ClrsTest, SignRejectsOutsiderAndInvalidKeys) {
    const std::vector<KeyPair> pairs = MakeKeyPairs(3);
    const std::vector<PublicKey> keys = ExtractPublicKeys(pairs);
    const Result<Ring, RingStatus> ring_res = Ring::Create(keys);
    ASSERT_TRUE(ring_res.has_value());

    const ContextId ctx{"ctx"};
    const std::span<const std::uint8_t> msg = AsBytes("payload");

    const KeyPair outsider = GenerateKeyPair();
    const Result<Signature, SignStatus> outsider_res = Sign(msg, *ring_res.value, ctx, outsider);
    EXPECT_FALSE(outsider_res.has_value());
    EXPECT_EQ(outsider_res.status, SignStatus::SignerNotInRing);

    KeyPair zero_secret{
        .public_key = pairs[0].public_key,
        .secret_key = SecretKey{},
    };
    const Result<Signature, SignStatus> zero_res = Sign(msg, *ring_res.value, ctx, zero_secret);
    EXPECT_FALSE(zero_res.has_value());
    EXPECT_EQ(zero_res.status, SignStatus::InvalidKey);

    KeyPair mismatched{
        .public_key = pairs[0].public_key,
        .secret_key = SecretKey(std::array<std::uint8_t, 32>(pairs[1].secret_key.bytes)),
    };
    const Result<Signature, SignStatus> mismatch_res = Sign(msg, *ring_res.value, ctx, mismatched);
    EXPECT_FALSE(mismatch_res.has_value());
    EXPECT_EQ(mismatch_res.status, SignStatus::InvalidKey);
}

TEST(ClrsTest, VerifyRejectsTamperingAndWrongInputs) {
    const std::vector<KeyPair> pairs = MakeKeyPairs(4);
    const std::vector<PublicKey> keys = ExtractPublicKeys(pairs);
    const Result<Ring, RingStatus> ring_res = Ring::Create(keys);
    ASSERT_TRUE(ring_res.has_value());

    const ContextId ctx{"thread-1"};
    const std::span<const std::uint8_t> msg = AsBytes("authentic message");
    const Result<Signature, SignStatus> sig_res = Sign(msg, *ring_res.value, ctx, pairs[2]);
    ASSERT_TRUE(sig_res.has_value());

    // Wrong message
    EXPECT_FALSE(Verify(AsBytes("tampered message"), *ring_res.value, ctx, *sig_res.value));

    // Wrong context
    EXPECT_FALSE(Verify(msg, *ring_res.value, ContextId{"thread-2"}, *sig_res.value));

    // Wrong ring (replace one non-signer member)
    std::vector<PublicKey> other_keys = keys;
    other_keys[0] = GenerateKeyPair().public_key;
    const Result<Ring, RingStatus> other_ring = Ring::Create(other_keys);
    ASSERT_TRUE(other_ring.has_value());
    EXPECT_FALSE(Verify(msg, *other_ring.value, ctx, *sig_res.value));

    // Tampered key_image
    {
        Signature bad = *sig_res.value;
        bad.key_image.bytes[1] ^= 0x01;
        EXPECT_FALSE(Verify(msg, *ring_res.value, ctx, bad));
    }

    // Invalid key_image point (all zeros)
    {
        Signature bad = *sig_res.value;
        bad.key_image = KeyImage{};
        EXPECT_FALSE(Verify(msg, *ring_res.value, ctx, bad));
    }

    // Tampered c0
    {
        Signature bad = *sig_res.value;
        bad.c0.bytes[0] ^= 0x01;
        EXPECT_FALSE(Verify(msg, *ring_res.value, ctx, bad));
    }

    // Zero c0 scalar
    {
        Signature bad = *sig_res.value;
        bad.c0 = Scalar{};
        EXPECT_FALSE(Verify(msg, *ring_res.value, ctx, bad));
    }

    // Tampered response
    {
        Signature bad = *sig_res.value;
        bad.responses[0].bytes[0] ^= 0x01;
        EXPECT_FALSE(Verify(msg, *ring_res.value, ctx, bad));
    }

    // Truncated responses
    {
        Signature bad = *sig_res.value;
        bad.responses.pop_back();
        EXPECT_FALSE(Verify(msg, *ring_res.value, ctx, bad));
    }
}

TEST(ClrsTest, IsValidKeyPairValidatesKeys) {
    const KeyPair kp1 = GenerateKeyPair();
    const KeyPair kp2 = GenerateKeyPair();
    EXPECT_TRUE(IsValidKeyPair(kp1));

    KeyPair swapped = GenerateKeyPair();
    swapped.public_key = kp2.public_key;
    EXPECT_FALSE(IsValidKeyPair(swapped));

    KeyPair zero_sec = GenerateKeyPair();
    zero_sec.secret_key = SecretKey{};
    EXPECT_FALSE(IsValidKeyPair(zero_sec));

    KeyPair zero_pub = GenerateKeyPair();
    zero_pub.public_key = PublicKey{};
    EXPECT_FALSE(IsValidKeyPair(zero_pub));
}

} // namespace
} // namespace clrs
