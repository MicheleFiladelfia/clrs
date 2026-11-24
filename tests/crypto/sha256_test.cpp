#include "crypto/sha256_internal.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace clrs::crypto {
namespace {

Hash256 Sha256(std::span<const std::uint8_t> data) {
    detail::Sha256Ctx ctx;
    ctx.Update(data);
    return ctx.FinalizeAndReset();
}

Hash256 Sha256(std::span<const std::span<const std::uint8_t>> parts) {
    detail::Sha256Ctx ctx;
    for (const auto& part : parts) {
        ctx.Update(part);
    }
    return ctx.FinalizeAndReset();
}

Hash256 Sha256(std::initializer_list<std::span<const std::uint8_t>> parts) {
    return Sha256(std::span<const std::span<const std::uint8_t>>{parts.begin(), parts.size()});
}

std::span<const std::uint8_t> AsBytes(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

TEST(CryptoSha256Test, EmptyVector) {
    // FIPS 180-4 SHA-256("")
    constexpr Hash256 kExpected = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    EXPECT_EQ(Sha256(std::span<const std::uint8_t>{}), kExpected);
    EXPECT_EQ(Sha256({}), kExpected);
}

TEST(CryptoSha256Test, AbcVector) {
    // FIPS 180-4 SHA-256("abc")
    constexpr Hash256 kExpected = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    EXPECT_EQ(Sha256(AsBytes("abc")), kExpected);
}

TEST(CryptoSha256Test, MultipartDynamicSpanAndDomainSeparation) {
    const Hash256 single = Sha256(AsBytes("abc"));
    const Hash256 multi  = Sha256({AsBytes("a"), std::span<const std::uint8_t>{}, AsBytes("bc")});
    EXPECT_EQ(multi, single);

    const std::vector<std::span<const std::uint8_t>> dynamic_parts = {
        AsBytes("a"), std::span<const std::uint8_t>{}, AsBytes("b"), AsBytes("c")
    };
    EXPECT_EQ(Sha256(std::span<const std::span<const std::uint8_t>>{dynamic_parts}), single);

    const Hash256 tag1 = Sha256({AsBytes("CLRS-tagA:"), AsBytes("payload")});
    const Hash256 tag2 = Sha256({AsBytes("CLRS-tagB:"), AsBytes("payload")});
    EXPECT_NE(tag1, tag2);
}

} // namespace
} // namespace clrs::crypto
