#include "clrs/crypto/sha256.hpp"
#include "crypto/sha256_internal.hpp"

namespace clrs::crypto {

Hash256 Sha256(std::span<const std::uint8_t> data) {
    return Sha256(std::span<const std::span<const std::uint8_t>>{&data, 1});
}

Hash256 Sha256(std::initializer_list<std::span<const std::uint8_t>> parts) {
    return Sha256(std::span<const std::span<const std::uint8_t>>{parts.begin(), parts.size()});
}

Hash256 Sha256(std::span<const std::span<const std::uint8_t>> parts) {
    detail::Sha256Ctx ctx;
    for (const auto& part : parts) {
        ctx.Update(part);
    }
    return ctx.FinalizeAndReset();
}

} // namespace clrs::crypto
