#include "clrs/clrs.hpp"

#include <stdexcept>

namespace clrs {

Result<Signature, SignStatus> Sign(
    std::span<const std::uint8_t> message,
    const Ring& ring,
    const ContextId& context,
    const KeyPair& signer_keys) {
    (void)message;
    (void)ring;
    (void)context;
    (void)signer_keys;
    // TODO: Produce context-aware linkable ring signature (CLRS) over message.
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

bool AreLinked(
    const Signature& lhs,
    const Signature& rhs) {
    (void)lhs;
    (void)rhs;
    // TODO: Compare lhs.key_image and rhs.key_image.
    throw std::logic_error("clrs::AreLinked not implemented");
}

} // namespace clrs
