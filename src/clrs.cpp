#include "clrs/clrs.hpp"
#include "clrs/crypto/random.hpp"
#include "crypto/secp256k1.hpp"

#include <optional>
#include <stdexcept>
#include <utility>

namespace clrs {

KeyPair GenerateKeyPair() {
    SecretScalar secret = crypto::RandomSecretScalar();
    const std::optional<crypto::Point> pub = crypto::ScalarMulBase(secret.view());
    if (!pub) {
        throw std::runtime_error("Failed to derive secp256k1 public key");
    }
    return KeyPair{
        .public_key = PublicKey{*pub},
        .secret_key = SecretKey(std::move(secret.bytes)),
    };
}

Result<Signature, SignStatus> Sign(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const KeyPair& signer_keys) {
    (void)message;
    (void)ring;
    (void)context;
    (void)signer_keys;

    
    
    throw std::logic_error("clrs::Sign not implemented");
}

bool Verify(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const Signature& signature) {
    (void)message;
    (void)ring;
    (void)context;
    (void)signature;
    // TODO: Verify context-aware linkable ring signature (CLRS) over message.
    throw std::logic_error("clrs::Verify not implemented");
}

} // namespace clrs
