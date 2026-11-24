#pragma once

// Internal streaming SHA-256 context shared by crypto translation units.

#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>

namespace clrs::crypto {

using Hash256 = std::array<std::uint8_t, 32>;

namespace detail {

class Sha256Ctx {
public:
    Sha256Ctx() {
        if (!ctx_) {
            throw std::runtime_error("EVP_MD_CTX_new failed");
        }
        Reset();
    }

    Sha256Ctx(const Sha256Ctx&) = delete;
    Sha256Ctx& operator=(const Sha256Ctx&) = delete;

    void Reset() {
        if (EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr) != 1) {
            throw std::runtime_error("EVP_DigestInit_ex(SHA-256) failed");
        }
    }

    void Update(std::span<const std::uint8_t> data) {
        if (!data.empty() && EVP_DigestUpdate(ctx_.get(), data.data(), data.size()) != 1) {
            throw std::runtime_error("EVP_DigestUpdate failed");
        }
    }

    void UpdateU32Be(std::uint32_t value) {
        const std::array<std::uint8_t, 4> buf = {
            static_cast<std::uint8_t>((value >> 24) & 0xFFU),
            static_cast<std::uint8_t>((value >> 16) & 0xFFU),
            static_cast<std::uint8_t>((value >> 8) & 0xFFU),
            static_cast<std::uint8_t>(value & 0xFFU),
        };
        Update(buf);
    }

    Hash256 FinalizeAndReset() {
        Hash256 digest{};
        unsigned int digest_len = 0;
        if (EVP_DigestFinal_ex(ctx_.get(), digest.data(), &digest_len) != 1 ||
            digest_len != digest.size()) {
            throw std::runtime_error("EVP_DigestFinal_ex failed");
        }
        Reset();
        return digest;
    }

private:
    using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    EvpMdCtxPtr ctx_{EVP_MD_CTX_new(), &EVP_MD_CTX_free};
};

} // namespace detail
} // namespace clrs::crypto
