# Select a key from a JWKS

Use the [quick start](../README.md#quick-start) for a complete RS256 example.
The snippets below use its dependencies and a trusted JWKS string, `json`.
Malformed JSON or a missing `keys` array fails deserialization. Within the
array, `KeySet` silently skips keys that fail parsing or `Key::validate`.

## Inspect a key set

`get_by_kid` returns the first matching ID. `find` returns an iterator, and
`first_signing_key` can return a key with no declared `use` or `key_ops`.
Use these for discovery, not to decide which key may verify a token.

```rust
use jwk_simple::{KeyFilter, KeySet, KeyType, KeyUse};

// Parse from JSON string
let jwks: KeySet = serde_json::from_str(json)?;

// Find keys by various criteria
let key = jwks.get_by_kid("key-id");
let rsa_keys = jwks.find(KeyFilter::for_kty(KeyType::Rsa));
let signing_keys = jwks.find(KeyFilter::for_use(KeyUse::Signature));

// Inspect the first signing candidate
let first_signing = jwks.first_signing_key();

// Iterate over all keys
for key in &jwks {
    println!("Key: {:?}", key.kid());
}
```

## Require exactly one match

Supply a nonempty allowlist from your application’s verification policy.
The matcher can use the token’s requested algorithm and optional `kid`.
For example, with the parsed `jwks` above:

```rust
use jwk_simple::{Algorithm, KeyMatcher, KeyOperation};

let allowed = [Algorithm::Rs256, Algorithm::Es256];
let matcher = KeyMatcher::new(KeyOperation::Verify, Algorithm::Rs256)
    .with_kid("my-key-id");
let key = jwks.selector(&allowed).select(matcher)?;
```

The selector checks the operation, algorithm and verification allowlist before
examining candidates. It checks each candidate’s declared `alg` if present,
key type, `use` and `key_ops`, certificate metadata and key suitability.
The allowlist applies to verification, not signing.

- Multiple suitable keys produce `SelectionError::AmbiguousSelection`, even
  when the matcher specifies an ID.
- With a `kid`, a failed match can report a specific reason such as
  `AlgorithmMismatch` or `IntentMismatch`.
- Without a `kid`, omit `with_kid`. If no candidates survive, you get
  `NoMatchingKey` rather than a per-key error. Policy errors still surface.

Pass the selected key to [jwt-simple](jwt-simple.md) or
[WebCrypto](webcrypto.md) for verification. See the
[basic example](../examples/basic_usage.rs) for selection alongside filtering.

## Look up a thumbprint

`Key::thumbprint` returns the base64url-encoded SHA-256 thumbprint defined by
RFC 7638. Use it to find the same key independently of its `kid`.

```rust
use jwk_simple::KeySet;

let jwks: KeySet = serde_json::from_str(json)?;
let key = jwks.first().ok_or("no usable keys")?;

// Calculate thumbprint (base64url-encoded SHA-256)
let thumbprint = key.thumbprint();

// Find key by thumbprint
let key = jwks.get_by_thumbprint(&thumbprint);
```
