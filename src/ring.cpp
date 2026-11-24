#include "clrs/ring.hpp"

#include <algorithm>
#include <iterator>
#include <stdexcept>

namespace clrs {

Result<Ring, RingStatus> Ring::Create(std::span<const PublicKey> keys) {
    (void)keys;
    // TODO: Validate ring size (kMinRingSize..kMaxRingSize), curve points,
    //       sort lexicographically, and reject duplicates.
    throw std::logic_error("clrs::Ring::Create not implemented");
}

std::optional<std::size_t> Ring::IndexOf(const PublicKey& key) const noexcept {
    const std::vector<PublicKey>::const_iterator it =
        std::lower_bound(keys_.begin(), keys_.end(), key);
    if (it != keys_.end() && *it == key) {
        return static_cast<std::size_t>(std::distance(keys_.begin(), it));
    }
    return std::nullopt;
}

bool Ring::Contains(const PublicKey& key) const noexcept {
    return IndexOf(key).has_value();
}

} // namespace clrs
