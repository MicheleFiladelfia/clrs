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

// Returns true if two signatures share the same context-bound key image.
[[nodiscard]] bool AreLinked(
    const Signature& lhs,
    const Signature& rhs);

} // namespace clrs
