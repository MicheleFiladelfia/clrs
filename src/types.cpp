#include "clrs/types.hpp"

#include <openssl/crypto.h>

namespace clrs {

void SecureZero(std::span<std::uint8_t> buffer) noexcept {
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
    }
}

} // namespace clrs
