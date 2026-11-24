# clrs

Minimal C++20 library for **Context-aware Linkable Ring Signatures (CLRS)** over `secp256k1`.

Signatures are anonymously verifiable against a canonical `Ring` of public keys and produce a deterministic, ring- and context-bound key image `I = x_i * H_p(H(Ring) || P_i || len(ctx) || ctx)`: messages signed by the same key within the same `Ring` and `ContextId` share the same `key_image`, while different contexts or different rings remain unlinkable.

## Build & Test

Requires a C++20 compiler, CMake >= 3.22, and OpenSSL >= 3.0 (`libsecp256k1` and GoogleTest are fetched automatically by CMake).

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## Usage

```cpp
#include "clrs/clrs.hpp"

clrs::KeyPair alice = clrs::GenerateKeyPair();
clrs::KeyPair bob   = clrs::GenerateKeyPair();

auto ring = clrs::Ring::Create({alice.public_key, bob.public_key});
clrs::ContextId ctx{"thread-1"};
std::vector<std::uint8_t> msg{'h', 'i'};

auto sig = clrs::Sign(msg, *ring.value, ctx, alice);
bool ok  = clrs::Verify(msg, *ring.value, ctx, *sig.value); // true
```
