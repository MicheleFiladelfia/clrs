#include "clrs/crypto/random.hpp"
#include "crypto/secp256k1.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <limits>
#include <stdexcept>

namespace clrs::crypto {
namespace {

template <typename OutScalar>
OutScalar GenerateRandomValidScalar() {
    constexpr int kMaxAttempts = 64;
    OutScalar s{};
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        RandomBytes(s.bytes);
        if (IsValidScalar(s.bytes)) {
            return s;
        }
    }
    if constexpr (requires { s.Wipe(); }) {
        s.Wipe();
    } else {
        SecureZero(s.bytes);
    }
    throw std::runtime_error("CSPRNG failed to produce a valid secp256k1 scalar");
}

} // namespace

bool ConstantTimeEqual(
    std::span<const std::uint8_t> a,
    std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

void RandomBytes(std::span<std::uint8_t> out) {
    if (out.empty()) {
        return;
    }
    if (out.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument("RandomBytes size exceeds OpenSSL int limit");
    }
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
}

Scalar RandomScalar() {
    return GenerateRandomValidScalar<Scalar>();
}

SecretScalar RandomSecretScalar() {
    return GenerateRandomValidScalar<SecretScalar>();
}

} // namespace clrs::crypto
