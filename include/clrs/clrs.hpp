#pragma once

#include "clrs/ring.hpp"
#include "clrs/types.hpp"

#include <cstdint>
#include <span>
#include <vector>

namespace clrs {

// Context-aware Linkable Ring Signature (CLRS)
struct Signature {
    KeyImage key_image;
    Scalar c0;
    std::vector<Scalar> responses; // Aligned with canonical Ring order

    bool operator==(const Signature&) const = default;
};

enum class [[nodiscard]] SignStatus {
    Ok,
    SignerNotInRing,
    InvalidKey // Invalid secret scalar or public/secret keypair mismatch
};

// Generates a fresh secp256k1 KeyPair.
[[nodiscard]] KeyPair GenerateKeyPair();

// Returns true iff `keys.secret_key` is a valid secp256k1 scalar and `keys.public_key == secret_key * G`.
[[nodiscard]] bool IsValidKeyPair(const KeyPair& keys);

// Produces a context-aware linkable ring signature over `message` under `ring` and `context`.
Result<Signature, SignStatus> Sign(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const KeyPair& signer_keys);

// Verifies a context-aware linkable ring signature over `message` under `ring` and `context`.
[[nodiscard]] bool Verify(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const Signature& signature);

} // namespace clrs
