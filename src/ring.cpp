#include "clrs/ring.hpp"
#include "crypto/secp256k1.hpp"

#include <algorithm>
#include <iterator>
#include <utility>
#include <vector>

namespace clrs {

Result<Ring, RingStatus> Ring::Create(std::span<const PublicKey> keys) {
    if (keys.size() < kMinRingSize) {
        return Result<Ring, RingStatus>::Err(RingStatus::TooSmall);
    }
    if (keys.size() > kMaxRingSize) {
        return Result<Ring, RingStatus>::Err(RingStatus::TooLarge);
    }

    for (const PublicKey& key : keys) {
        if (!crypto::IsValidPoint(key.view())) {
            return Result<Ring, RingStatus>::Err(RingStatus::InvalidPublicKey);
        }
    }

    std::vector<PublicKey> sorted(keys.begin(), keys.end());
    std::sort(sorted.begin(), sorted.end());

    for (std::size_t i = 0; i + 1 < sorted.size(); ++i) {
        if (sorted[i] == sorted[i + 1]) {
            return Result<Ring, RingStatus>::Err(RingStatus::DuplicateKey);
        }
    }

    return Result<Ring, RingStatus>::Ok(RingStatus::Ok, Ring(std::move(sorted)));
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
