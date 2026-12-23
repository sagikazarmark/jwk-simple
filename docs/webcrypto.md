# Import a verification key into WebCrypto

Core parsing needs no feature flags. To import a key, target single-threaded
`wasm32-unknown-unknown` and use a secure context with `crypto.subtle`, such
as an HTTPS page. Add the dependencies for wasm32:

```bash
cargo add --target 'cfg(target_arch = "wasm32")' jwk-simple --features web-crypto
cargo add --target 'cfg(target_arch = "wasm32")' serde_json
```

## Parse a set in the browser

Fetch a trusted JWKS with browser APIs and pass the response text as
`json_string`. Alternatively, enable `reqwest` for the
[Fetch transport](remote-fetching.md) or `tower` for a compatible service.

```rust
use jwk_simple::KeySet;

let jwks: KeySet = serde_json::from_str(&json_string)?;
let candidate = jwks.get_by_kid("key-id");
```

`candidate` is an optional lookup result. Before verification, use
[strict selection](key-selection.md) on the set instead.

## Import with an explicit algorithm

In an async function, use your application’s algorithm allowlist and the
requested key ID. This example expects RS256:

```rust
use jwk_simple::{Algorithm, KeyMatcher, KeyOperation};

let matcher = KeyMatcher::new(KeyOperation::Verify, Algorithm::Rs256)
    .with_kid("key-id");
let key = jwks.selector(&[Algorithm::Rs256]).select(matcher)?;
let crypto_key = key.import_as_verify_key_for_alg(&Algorithm::Rs256).await?;
```

WebCrypto binds the hash at import time. For RSA or HMAC keys without `alg`,
use `import_as_verify_key_for_alg` with the algorithm you selected. With a
declared `alg`, `import_as_verify_key()` also works. For EC keys, the curve
determines the import parameters.

`Key::is_web_crypto_compatible()` checks whether the adapter supports the
key type and curve. It accepts RSA, symmetric keys and EC keys on P-256,
P-384 or P-521. It excludes secp256k1 and all OKP keys.

## Verify the signature and claims

The [WebCrypto example](../examples/webcrypto_jwt_verify.rs) shows how to
build the verification parameters with `web_crypto::build_verify_algorithm`,
call `SubtleCrypto.verify()` and check claims. Its `main` is empty: use the
functions from your WASM entry point. In an application, supply a fixed
allowlist instead of deriving it from the token header as the example does.
Require the claims your application needs, including issuer, audience and
expiry. For handler `Send` requirements, see [Cloudflare Workers](cloudflare-workers.md).
