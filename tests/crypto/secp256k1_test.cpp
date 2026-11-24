#include "crypto/secp256k1.hpp"
#include "crypto/random.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace clrs::crypto {
namespace {

std::span<const std::uint8_t> AsBytes(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

constexpr std::array<std::uint8_t, 32> kScalarZero{};

constexpr std::array<std::uint8_t, 32> kScalarOne = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
};

constexpr std::array<std::uint8_t, 32> kScalarTwo = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
};

// secp256k1 group order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
constexpr std::array<std::uint8_t, 32> kCurveOrder = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
};

constexpr std::array<std::uint8_t, 32> kCurveOrderMinusOne = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40
};

// Compressed secp256k1 generator G
constexpr Point kGeneratorG = {
    0x02,
    0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
    0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
    0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
    0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
};

// Compressed 2 * G
constexpr Point kGenerator2G = {
    0x02,
    0xC6, 0x04, 0x7F, 0x94, 0x41, 0xED, 0x7D, 0x6D,
    0x30, 0x45, 0x40, 0x6E, 0x95, 0xC0, 0x7C, 0xD8,
    0x5C, 0x77, 0x8E, 0x4B, 0x8C, 0xEF, 0x3C, 0xA7,
    0xAB, 0xAC, 0x09, 0xB9, 0x5C, 0x70, 0x9E, 0xE5
};

TEST(CryptoSecp256k1Test, IsValidScalarBoundaries) {
    std::array<std::uint8_t, 32> all_ff{};
    all_ff.fill(0xFF);

    EXPECT_FALSE(IsValidScalar(kScalarZero));
    EXPECT_TRUE(IsValidScalar(kScalarOne));
    EXPECT_TRUE(IsValidScalar(kCurveOrderMinusOne));
    EXPECT_FALSE(IsValidScalar(kCurveOrder));
    EXPECT_FALSE(IsValidScalar(all_ff));
}

TEST(CryptoSecp256k1Test, IsValidPointValidAndInvalid) {
    EXPECT_TRUE(IsValidPoint(kGeneratorG));
    EXPECT_TRUE(IsValidPoint(kGenerator2G));

    Point wrong_prefix = kGeneratorG;
    wrong_prefix[0] = 0x04;
    EXPECT_FALSE(IsValidPoint(wrong_prefix));

    Point all_zero{};
    EXPECT_FALSE(IsValidPoint(all_zero));

    Point x_gt_p{};
    x_gt_p.fill(0xFF);
    x_gt_p[0] = 0x02;
    EXPECT_FALSE(IsValidPoint(x_gt_p));
}

TEST(CryptoSecp256k1Test, ScalarMulBaseKnownVectorsAndInvalid) {
    const auto p1 = ScalarMulBase(kScalarOne);
    ASSERT_TRUE(p1.has_value());
    EXPECT_EQ(*p1, kGeneratorG);

    const auto p2 = ScalarMulBase(kScalarTwo);
    ASSERT_TRUE(p2.has_value());
    EXPECT_EQ(*p2, kGenerator2G);

    EXPECT_FALSE(ScalarMulBase(kScalarZero).has_value());
    EXPECT_FALSE(ScalarMulBase(kCurveOrder).has_value());
}

TEST(CryptoSecp256k1Test, ScalarMulAssociativityAndInvalid) {
    const Scalar a = RandomScalar();
    const Scalar b = RandomScalar();

    const auto bG = ScalarMulBase(b.bytes);
    ASSERT_TRUE(bG.has_value());

    const auto a_bG = ScalarMul(*bG, a.bytes);
    const auto ab   = ScalarMulMod(a.bytes, b.bytes);
    ASSERT_TRUE(a_bG.has_value());
    ASSERT_TRUE(ab.has_value());

    const auto abG = ScalarMulBase(ab->bytes);
    ASSERT_TRUE(abG.has_value());
    EXPECT_EQ(*a_bG, *abG);

    Point invalid_point{};
    EXPECT_FALSE(ScalarMul(invalid_point, a.bytes).has_value());
    EXPECT_FALSE(ScalarMul(kGeneratorG, kScalarZero).has_value());
    EXPECT_FALSE(ScalarMul(kGeneratorG, kCurveOrder).has_value());
}

TEST(CryptoSecp256k1Test, PointAddIdentitiesAndInfinity) {
    const auto two_g = PointAdd(kGeneratorG, kGeneratorG);
    ASSERT_TRUE(two_g.has_value());
    EXPECT_EQ(*two_g, kGenerator2G);

    const Scalar a = RandomScalar();
    const Scalar b = RandomScalar();
    const auto sum_s = ScalarAdd(a.bytes, b.bytes);
    ASSERT_TRUE(sum_s.has_value());

    const auto aG    = ScalarMulBase(a.bytes);
    const auto bG    = ScalarMulBase(b.bytes);
    const auto sum_G = ScalarMulBase(sum_s->bytes);
    ASSERT_TRUE(aG.has_value() && bG.has_value() && sum_G.has_value());

    const auto added = PointAdd(*aG, *bG);
    ASSERT_TRUE(added.has_value());
    EXPECT_EQ(*added, *sum_G);

    // P + (-P) == O (point at infinity -> nullopt)
    Point neg_g = kGeneratorG;
    neg_g[0] ^= 0x01; // Flip parity 0x02 <-> 0x03
    EXPECT_FALSE(PointAdd(kGeneratorG, neg_g).has_value());

    Point invalid{};
    EXPECT_FALSE(PointAdd(invalid, kGeneratorG).has_value());
    EXPECT_FALSE(PointAdd(kGeneratorG, invalid).has_value());
}

TEST(CryptoSecp256k1Test, ScalarArithmeticSymmetricDomainAndWrapAround) {
    const Scalar a = RandomScalar();
    const Scalar b = RandomScalar();

    const auto sum = ScalarAdd(a.bytes, b.bytes);
    ASSERT_TRUE(sum.has_value());
    const auto back = ScalarSub(sum->bytes, b.bytes);
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(*back, a);

    // Symmetric domain [1, n - 1] rejects zero in either operand position
    EXPECT_FALSE(ScalarAdd(kScalarOne, kScalarZero).has_value());
    EXPECT_FALSE(ScalarAdd(kScalarZero, kScalarOne).has_value());
    EXPECT_FALSE(ScalarSub(kScalarOne, kScalarZero).has_value());
    EXPECT_FALSE(ScalarSub(kScalarZero, kScalarOne).has_value());

    // a - a == 0 mod n -> nullopt
    EXPECT_FALSE(ScalarSub(a.bytes, a.bytes).has_value());

    // (n - 1) + 1 == 0 mod n -> nullopt
    EXPECT_FALSE(ScalarAdd(kCurveOrderMinusOne, kScalarOne).has_value());

    // (n - 1) + 2 == 1 mod n
    const auto wrapped = ScalarAdd(kCurveOrderMinusOne, kScalarTwo);
    ASSERT_TRUE(wrapped.has_value());
    EXPECT_EQ(wrapped->bytes, kScalarOne);

    // Multiplication identity, commutativity, SecretScalarMulMod equivalence, and invalid inputs
    const auto a_mul_1 = ScalarMulMod(a.bytes, kScalarOne);
    ASSERT_TRUE(a_mul_1.has_value());
    EXPECT_EQ(*a_mul_1, a);

    const auto ab        = ScalarMulMod(a.bytes, b.bytes);
    const auto ba        = ScalarMulMod(b.bytes, a.bytes);
    const auto secret_ab = SecretScalarMulMod(a.bytes, b.bytes);
    ASSERT_TRUE(ab.has_value() && ba.has_value() && secret_ab.has_value());
    EXPECT_EQ(*ab, *ba);
    EXPECT_EQ(secret_ab->bytes, ab->bytes);

    EXPECT_FALSE(ScalarMulMod(a.bytes, kScalarZero).has_value());
    EXPECT_FALSE(ScalarMulMod(kScalarZero, a.bytes).has_value());
    EXPECT_FALSE(SecretScalarMulMod(a.bytes, kScalarZero).has_value());
    EXPECT_FALSE(SecretScalarMulMod(a.bytes, kCurveOrder).has_value());
    EXPECT_FALSE(ScalarMulMod(a.bytes, kCurveOrder).has_value());
    EXPECT_FALSE(ScalarAdd(a.bytes, kCurveOrder).has_value());
    EXPECT_FALSE(ScalarSub(a.bytes, kCurveOrder).has_value());
}

TEST(CryptoSecp256k1Test, BlsagRingVerificationEquations) {
    const SecretScalar x     = RandomSecretScalar();
    const SecretScalar alpha = RandomSecretScalar();
    const Scalar c           = RandomScalar();

    const auto P = ScalarMulBase(x.bytes);
    const auto L = ScalarMulBase(alpha.bytes);
    ASSERT_TRUE(P.has_value() && L.has_value());

    const Point Hp = HashToPoint({std::span<const std::uint8_t>(*P), AsBytes("context")});
    const auto I   = ScalarMul(Hp, x.bytes);
    const auto R   = ScalarMul(Hp, alpha.bytes);
    ASSERT_TRUE(I.has_value() && R.has_value());

    const auto cx = SecretScalarMulMod(c.bytes, x.bytes);
    ASSERT_TRUE(cx.has_value());
    const auto s = ScalarSub(alpha.bytes, cx->bytes);
    ASSERT_TRUE(s.has_value());

    const auto sG  = ScalarMulBase(s->bytes);
    const auto cP  = ScalarMul(*P, c.bytes);
    const auto sHp = ScalarMul(Hp, s->bytes);
    const auto cI  = ScalarMul(*I, c.bytes);
    ASSERT_TRUE(sG.has_value() && cP.has_value() && sHp.has_value() && cI.has_value());

    const auto L_check = PointAdd(*sG, *cP);
    const auto R_check = PointAdd(*sHp, *cI);
    ASSERT_TRUE(L_check.has_value() && R_check.has_value());
    EXPECT_EQ(*L_check, *L);
    EXPECT_EQ(*R_check, *R);
}

TEST(CryptoHashToCurveTest, HashToPointDeterministicValidAndMultipart) {
    const Point p_empty = HashToPoint({});
    EXPECT_TRUE(IsValidPoint(p_empty));
    EXPECT_EQ(p_empty, HashToPoint({}));

    const Point p1a = HashToPoint(AsBytes("ctx-alpha"));
    const Point p1b = HashToPoint(AsBytes("ctx-alpha"));
    const Point p2  = HashToPoint(AsBytes("ctx-beta"));

    EXPECT_TRUE(IsValidPoint(p1a));
    EXPECT_TRUE(IsValidPoint(p2));
    EXPECT_EQ(p1a, p1b);
    EXPECT_NE(p1a, p2);
    EXPECT_NE(p1a, p_empty);

    EXPECT_EQ(
        HashToPoint({AsBytes("a"), std::span<const std::uint8_t>{}, AsBytes("bc")}),
        HashToPoint(AsBytes("abc")));

    const std::vector<std::span<const std::uint8_t>> dyn = {AsBytes("a"), AsBytes("b"), AsBytes("c")};
    EXPECT_EQ(HashToPoint(std::span<const std::span<const std::uint8_t>>{dyn}), HashToPoint(AsBytes("abc")));

    // Unbiased parity: across 64 distinct inputs, both 0x02 (even y) and 0x03 (odd y) must appear
    bool saw_even = false;
    bool saw_odd  = false;
    for (int i = 0; i < 64; ++i) {
        const std::string label = "parity-sample-" + std::to_string(i);
        const Point pt = HashToPoint(AsBytes(label));
        ASSERT_TRUE(IsValidPoint(pt));
        saw_even = saw_even || (pt[0] == 0x02);
        saw_odd  = saw_odd  || (pt[0] == 0x03);
    }
    EXPECT_TRUE(saw_even);
    EXPECT_TRUE(saw_odd);
}

TEST(CryptoHashToCurveTest, HashToScalarDeterministicValidAndDomainSeparated) {
    const Scalar s_empty = HashToScalar({});
    EXPECT_TRUE(IsValidScalar(s_empty.bytes));
    EXPECT_EQ(s_empty, HashToScalar({}));

    const Scalar s1a = HashToScalar(AsBytes("challenge-1"));
    const Scalar s1b = HashToScalar(AsBytes("challenge-1"));
    const Scalar s2  = HashToScalar(AsBytes("challenge-2"));

    EXPECT_TRUE(IsValidScalar(s1a.bytes));
    EXPECT_TRUE(IsValidScalar(s2.bytes));
    EXPECT_EQ(s1a, s1b);
    EXPECT_NE(s1a, s2);
    EXPECT_NE(s1a, s_empty);

    EXPECT_EQ(
        HashToScalar({AsBytes("a"), std::span<const std::uint8_t>{}, AsBytes("bc")}),
        HashToScalar(AsBytes("abc")));

    const std::vector<std::span<const std::uint8_t>> dyn = {AsBytes("a"), AsBytes("b"), AsBytes("c")};
    EXPECT_EQ(HashToScalar(std::span<const std::span<const std::uint8_t>>{dyn}), HashToScalar(AsBytes("abc")));

    // Distinct domain tags ("CLRS-Hp:" vs "CLRS-Hs:") keep point x-coord and scalar independent
    const Point pt  = HashToPoint(AsBytes("same-input"));
    const Scalar sc = HashToScalar(AsBytes("same-input"));
    EXPECT_FALSE(std::equal(sc.bytes.begin(), sc.bytes.end(), pt.begin() + 1));
}

} // namespace
} // namespace clrs::crypto
