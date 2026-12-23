# Verify tokens and publish keys with `jwt-simple`

`jwk-simple` does not re-export `jwt-simple`. Add both to `Cargo.toml` and
enable a backend on `jwt-simple`. The `pure-rust` backend works on native
targets and `wasm32`.

```toml
[dependencies]
jwk-simple = { version = "0.9", features = ["jwt-simple"] }
jwt-simple = { version = "0.15.6", default-features = false, features = ["pure-rust"] }
serde_json = "1"
```

## Verify a token

Given a trusted issuer’s JWKS as `json` and an RS256 token as `token`, select
the expected key and convert it with `TryInto`. Replace the sample ID, issuer
and audience with your own values. For a runnable example that also creates
an HMAC test token, see [JWT verification](../examples/jwt_verify.rs).

```rust
use jwk_simple::{Algorithm, KeyMatcher, KeyOperation, KeySet};
use jwt_simple::prelude::*;

let jwks: KeySet = serde_json::from_str(json)?;
let jwk = jwks
    .selector(&[Algorithm::Rs256])
    .select(KeyMatcher::new(KeyOperation::Verify, Algorithm::Rs256).with_kid("my-key"))?;

let key: RS256PublicKey = jwk.try_into()?;
let options = VerificationOptions {
    allowed_issuers: Some(["https://issuer.example.com".to_owned()].into()),
    allowed_audiences: Some(["my-app".to_owned()].into()),
    ..Default::default()
};
let claims = key.verify_token::<NoCustomClaims>(&token, Some(options))?;
```

Conversion calls `Key::validate_for_use` to check structure, declared `alg`,
`use`/`key_ops` intent and key strength. For asymmetric keys, only the key
type, curve, key material and `kid` go to `jwt-simple`’s `from_jwk`. Its
checks include RSA moduli of 2048–4096 bits with `e = 65537`, EC points on
the curve and consistency with the public key derived from `d`.

Tokens signed with a converted key pair include its `kid`. A `kid` that pushes
the reduced JWK past the 8 KiB `MAX_JWK_LENGTH` limit causes
`JwtSimpleKeyConversionError::Encoding`. Ed25519 conversion accepts either
`EdDSA` (RFC 8037) or `Ed25519` (RFC 9864). Symmetric `HS*` keys use
`from_bytes` because `jwt-simple` has no symmetric JWK import.

## Publish a JWKS

Convert **only public keys** for a public JWKS. Converting a key pair or an
`HS*` key exports secret material. During rotation, you can serve both public
keys at `/.well-known/jwks.json`. This example generates two stand-ins for
your current and previous signing keys:

```rust
use jwk_simple::{Key, KeySet};
use jwt_simple::prelude::*;

let current = ES256KeyPair::generate().with_key_id("2026-10");
let previous = ES256KeyPair::generate().with_key_id("2026-04");

let mut jwks = KeySet::new();
jwks.add_key(Key::try_from(&current.public_key())?)?;
jwks.add_key(Key::try_from(&previous.public_key())?)?;
let body = serde_json::to_string(&jwks)?;
```

`Key::try_from` parses the `to_jwk()` export of `RS*`, `PS*`, `ES*` and
Ed25519 public keys and key pairs, preserving `alg`, `use: sig` and any `kid`.
The adapter does not cover `jwt-simple`’s JWE keys (X25519, RSA-OAEP) or ML-DSA.

## Convert HMAC keys for private use

`Key::try_from` builds an `HS*` key from its bytes, with two restrictions:

- Salted keys (`generate_with_salt`) return
  `JwtSimpleKeyConversionError::Unrepresentable`: JWK has no salt member.
- Keys shorter than the hash output fail with `InsufficientKeyStrength`
  (RFC 7518 §3.2). In `jwt-simple` 0.15.6, `HS384Key::generate()` and
  `HS512Key::generate()` produce 32-byte keys. Use `from_bytes` with 48 or
  64 cryptographically random bytes, respectively.
