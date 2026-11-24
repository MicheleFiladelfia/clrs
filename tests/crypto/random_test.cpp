#include "clrs/crypto/random.hpp"
#include "crypto/secp256k1.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>

namespace clrs::crypto {
namespace {

constexpr std::array<std::uint8_t, 32> kScalarZero{};

TEST(CryptoConstantTimeTest, ConstantTimeEqualBehavior) {
    EXPECT_TRUE(ConstantTimeEqual({}, {}));

    const Bytes a = {0x10, 0x20, 0x30, 0x40};
    const Bytes b = {0x10, 0x20, 0x30, 0x40};
    const Bytes shorter = {0x10, 0x20, 0x30};
    EXPECT_TRUE(ConstantTimeEqual(a, b));
    EXPECT_FALSE(ConstantTimeEqual(a, shorter));
    EXPECT_FALSE(ConstantTimeEqual(a, {}));

    for (std::size_t i = 0; i < a.size(); ++i) {
        Bytes flipped = a;
        flipped[i] ^= 0x01;
        EXPECT_FALSE(ConstantTimeEqual(a, flipped));
    }
}

TEST(CryptoRandomTest, RandomBytesEmptySpan) {
    std::span<std::uint8_t> empty{};
    EXPECT_NO_THROW(RandomBytes(empty));
}

TEST(CryptoRandomTest, RandomBytesDistinctAndNonZero) {
    std::array<std::uint8_t, 32> a{};
    std::array<std::uint8_t, 32> b{};
    RandomBytes(a);
    RandomBytes(b);

    EXPECT_NE(a, kScalarZero);
    EXPECT_NE(b, kScalarZero);
    EXPECT_NE(a, b);
}

TEST(CryptoRandomTest, RandomScalarValidAndDistinct) {
    for (int i = 0; i < 64; ++i) {
        const Scalar s = RandomScalar();
        EXPECT_TRUE(IsValidScalar(s.bytes));
    }
    const Scalar s1 = RandomScalar();
    const Scalar s2 = RandomScalar();
    EXPECT_NE(s1, s2);
}

TEST(CryptoRandomTest, RandomSecretScalarValidAndDistinct) {
    for (int i = 0; i < 64; ++i) {
        const SecretScalar s = RandomSecretScalar();
        EXPECT_TRUE(IsValidScalar(s.view()));
    }
    const SecretScalar s1 = RandomSecretScalar();
    const SecretScalar s2 = RandomSecretScalar();
    EXPECT_NE(s1.bytes, s2.bytes);
}

} // namespace
} // namespace clrs::crypto
