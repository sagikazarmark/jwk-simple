# jwk-simple

[![CI](https://img.shields.io/github/actions/workflow/status/sagikazarmark/jwk-simple/ci.yaml?style=flat-square&label=CI)](https://github.com/sagikazarmark/jwk-simple/actions/workflows/ci.yaml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/sagikazarmark/jwk-simple/badge?style=flat-square)](https://securityscorecards.dev/viewer/?uri=github.com/sagikazarmark/jwk-simple)
[![crates.io](https://img.shields.io/crates/v/jwk-simple?style=flat-square)](https://crates.io/crates/jwk-simple)
[![docs.rs](https://img.shields.io/docsrs/jwk-simple?style=flat-square)](https://docs.rs/jwk-simple)
[![Rust version](https://img.shields.io/crates/msrv/jwk-simple?style=flat-square)](https://crates.io/crates/jwk-simple)

**Parse JSON Web Key Sets (JWKS) in Rust and select the right key for your JWT verifier.**

If your identity provider rotates signing keys, `jwk-simple` can fetch and cache
its public keys, then match a key to your algorithm policy. You can also publish
your own JSON Web Keys (JWKs). Use the same key model in native applications,
browsers and Cloudflare Workers.

[Examples](examples/) · [API reference](https://docs.rs/jwk-simple/0.8.0/jwk_simple/)

## Features

- 🔎 **Strict selection** — Require one key matching the operation, algorithm and optional key ID.
- 🔑 **Typed keys** — Read, write and fingerprint RSA, EC, symmetric and OKP keys.
- 🌐 **Remote fetching** — Limit response sizes with `reqwest`, a Tower service or your own transport.
- 🔄 **Key rotation** — Cache a whole set in memory or Workers KV and refresh on an unknown key ID.
- 🔌 **Verifier adapters** — Convert keys to and from [`jwt-simple`](https://github.com/jedisct1/rust-jwt-simple) or import them into WebCrypto on `wasm32`.
- ☁️ **Cloudflare Workers** — Share a key store in axum’s `State` with `Send` futures.

## Quick start

In a Rust binary project, add the 0.8 release line used here and `serde_json`.
Building this checkout requires Rust 1.93 or later.

```bash
cargo add jwk-simple@0.8 serde_json@1
```

In `src/main.rs`, parse a JWKS and select a public key for RS256 verification.
`KeySet` silently skips unsupported or invalid keys, so a successful parse can
yield an empty set. Choose the trusted key source and allowed algorithms in
your application. Selection alone does not [verify a JWT](#security-considerations).

```rust
use jwk_simple::{Algorithm, KeyMatcher, KeyOperation, KeySet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let json = r#"{
        "keys": [{
            "kty": "RSA",
            "kid": "my-key-id",
            "use": "sig",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB"
        }]
    }"#;

    let jwks: KeySet = serde_json::from_str(json)?;
    let matcher = KeyMatcher::new(KeyOperation::Verify, Algorithm::Rs256)
        .with_kid("my-key-id");
    let key = jwks.selector(&[Algorithm::Rs256]).select(matcher)?;
    assert!(key.is_public_key_only());
    println!("Selected {}", key.kid().unwrap_or("unnamed key"));
    Ok(())
}
```

```bash
cargo run
```

Expect `Selected my-key-id`. See the [basic example](examples/basic_usage.rs)
to select from a set with several key types.

## Examples

Run these commands from the repository root. The HTTP example needs network
access to Google’s public JWKS endpoint.

| Example | Description | Run |
|---|---|---|
| [Basic usage](examples/basic_usage.rs) | Filter keys, select one and calculate a thumbprint | `cargo run --example basic_usage` |
| [JWT verification](examples/jwt_verify.rs) | Convert an RSA key and verify an HMAC test token | `cargo run --example jwt_verify --features jwt-simple,jwt-simple/pure-rust` |
| [HTTP fetching](examples/http_fetch.rs) | Fetch and cache Google’s keys | `cargo run --example http_fetch --features reqwest,default-tls,moka` |

The [Fetch](examples/http_fetch_wasm.rs) and [WebCrypto](examples/webcrypto_jwt_verify.rs)
examples need a JavaScript host. With the `wasm32-unknown-unknown` target
installed, type-check both without running them:

```bash
cargo check --target wasm32-unknown-unknown --features reqwest,web-crypto --example http_fetch_wasm --example webcrypto_jwt_verify
```

## Feature flags

No features are enabled by default. Parsing, selection, thumbprints and the
`KeyStore` and `KeyCache` traits work without optional dependencies.

| Feature | Default | Description |
|---|:---:|---|
| `http` | | Fetch with `HttpKeyStore` and your own `HttpTransport`. |
| `reqwest` | | Enable `http` and `ReqwestTransport`. Native HTTPS needs a TLS backend. |
| `default-tls`, `rustls`, `native-tls` | | Select a native `reqwest` TLS backend. No effect without `reqwest` or on `wasm32`. |
| `tower` | | Enable `http` and adapt a compatible `tower::Service` with `TowerTransport`. |
| `moka` | | Cache sets in memory with a time to live (native only). |
| `cloudflare` | | Cache sets in Workers KV (`wasm32` only). Enable `tower` separately for fetching. |
| `jwt-simple` | | Convert keys on either target. Enable a backend such as `pure-rust` on your `jwt-simple` dependency. |
| `web-crypto` | | Import keys into WebCrypto (`wasm32` only). |

## Platform support

| Platform | Support | Notes |
|---|---|---|
| Native Rust | Supported | CI runs native tests and examples on Linux. |
| Browser (`wasm32-unknown-unknown`) | Supported | CI runs [WebCrypto tests](tests/web_crypto.rs) in Firefox. Use a secure context for `SubtleCrypto`. Fetch uses host TLS. |
| Cloudflare Workers | Unverified | CI [type-checks the axum integration](tests/workers.rs) with Fetch and KV, without running a Worker. |
| Threaded WebAssembly | Unsupported | `wasm32` with `atomics` fails to compile. `Send` futures rely on single-threaded execution. |

Enabling `moka` on `wasm32` or `cloudflare` or `web-crypto` on native targets
is a compile-time error. Choose features per target instead of enabling all of them.

## Usage Examples

Note: snippets below are focused examples and may omit surrounding async/runtime scaffolding and input setup.

### Basic JWKS Parsing

```rust
use jwk_simple::{KeyFilter, KeySet, KeyType, KeyUse};

// Parse from JSON string
let jwks: KeySet = serde_json::from_str(json)?;

// Find keys by various criteria
let key = jwks.get_by_kid("key-id");
let rsa_keys = jwks.find(KeyFilter::for_kty(KeyType::Rsa));
let signing_keys = jwks.find(KeyFilter::for_use(KeyUse::Signature));

// Get the first signing key (common pattern)
let first_signing = jwks.first_signing_key();

// Iterate over all keys
for key in &jwks {
    println!("Key: {:?}", key.kid());
}
```

### Converting to jwt-simple Keys

With the `jwt-simple` feature enabled:

Note: `jwt-simple` is not re-exported. Add it to your dependencies when using its key types directly, and enable a backend feature (for example `pure-rust`):

```toml
[dependencies]
jwk-simple = { version = "0.8", features = ["jwt-simple"] }
jwt-simple = { version = "0.15.6", default-features = false, features = ["pure-rust"] }
```

```rust
use jwk_simple::{Algorithm, KeyMatcher, KeyOperation, KeySet};
use jwt_simple::prelude::*;

let jwks: KeySet = serde_json::from_str(json)?;
let jwk = jwks
    .selector(&[Algorithm::Rs256])
    .select(KeyMatcher::new(KeyOperation::Verify, Algorithm::Rs256).with_kid("my-key"))?;

// Convert to jwt-simple key type using TryFrom/TryInto
let key: RS256PublicKey = jwk.try_into()?;

// Verify a JWT
let claims = key.verify_token::<NoCustomClaims>(&token, None)?;
```

A conversion runs this crate's validation first (`Key::validate_for_use`: structure, declared
`alg`, `use`/`key_ops` intent, key strength), then hands jwt-simple only the key type, curve,
key material and `kid` through its `from_jwk` constructor, which applies jwt-simple's own
cryptographic checks (RSA 2048–4096 bits with `e = 65537`, EC points on the curve, a private
key's public part derived from `d`). The converted key carries the JWK's `kid`, so tokens signed
with a converted key pair include it; since `kid` is part of the document jwt-simple parses, a
`kid` that pushes it past jwt-simple's 8 KiB `MAX_JWK_LENGTH` fails with
`JwtSimpleKeyConversionError::Encoding`. Ed25519 keys may declare either registered name, `EdDSA`
(RFC 8037) or `Ed25519` (RFC 9864). jwt-simple has no JWK import for symmetric keys; `HS*`
conversions use `from_bytes`.

### Publishing a JWKS from jwt-simple Keys

The other direction: `Key` implements `TryFrom` for jwt-simple's signing key types — the
RS\*/PS\*/ES\*/Ed25519 public keys and key pairs, parsed from their own `to_jwk()`, and the `HS*`
keys, built from their bytes. The result is what jwt-simple itself would publish — `alg`,
`use: sig`, and the key id as `kid` — in this crate's model, so it can go into a `KeySet` and be
served as `/.well-known/jwks.json`:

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

Converting a key pair or an `HS*` key exports private material; convert `public_key()` to
publish. Two HMAC cases are refused: a salted key (`generate_with_salt`), with
`JwtSimpleKeyConversionError::Unrepresentable`, since a JWK has no member for the salt; and a
key shorter than its algorithm's hash output (RFC 7518 §3.2), with `InsufficientKeyStrength` —
note that jwt-simple's `HS384Key::generate()` and `HS512Key::generate()` yield 32-byte keys, so
build those from 48 or 64 random bytes with `from_bytes`. jwt-simple's JWE key types (X25519,
RSA-OAEP) and ML-DSA keys are not covered.

### Fetching from HTTP

With the `reqwest` feature (and, on native targets, a TLS feature):

```toml
[dependencies]
jwk-simple = { version = "0.8", features = ["reqwest", "default-tls"] }
```

```rust
use jwk_simple::jwks::{HttpKeyStore, KeyStore};

// Native targets use a default 30s timeout.
// On wasm32, reqwest uses the browser/Fetch backend where
// client-level timeout configuration is not available.
let remote = HttpKeyStore::new("https://example.com/.well-known/jwks.json")?;

// Fetch the JWKS
let jwks = remote.get_keyset().await?;
```

Responses are capped at 1 MiB by default (`HttpKeyStore::with_max_body_size` changes it): a
response announcing or streaming more than that fails with `Error::Transport` of kind
`TransportErrorKind::TooLarge`, and the transport stops reading at the limit.

### Bring your own HTTP client

The store sends requests through the `jwk_simple::jwks::HttpTransport` trait: one
`http::Request<Bytes>` in, one buffered `http::Response<Bytes>` out. HTTPS enforcement, status
handling, JSON parsing and caching all happen above it. The default transport, `ReqwestTransport`
(feature `reqwest`), is a `reqwest::Client` with a 30 s timeout and nothing else configured; wrap
your own `reqwest::Client` if you need custom TLS roots, a `User-Agent`, a different timeout or
proxy settings:

```rust
use std::time::Duration;
use jwk_simple::jwks::{HttpKeyStore, ReqwestTransport};

// reqwest is not re-exported; add it to your own Cargo.toml.
let client = reqwest::Client::builder()
    .timeout(Duration::from_secs(10))
    .user_agent("my-app/1.0")
    .build()?;
let remote = HttpKeyStore::new_with_transport(
    "https://example.com/.well-known/jwks.json",
    ReqwestTransport::new(client),
)?;
// `HttpKeyStore::new_with_client(url, client)` is shorthand for the same thing.
```

For another backend (a JS host's `fetch`, a `tower` service, an in-memory fake in tests), implement
`HttpTransport` yourself and enable `http` without `reqwest`: reqwest is then not compiled at all.
`ReqwestTransport::new` is the only place `reqwest` appears in this crate's API, so a `reqwest`
upgrade only affects you if you pass one in.

#### tower services

With the `tower` feature, `TowerTransport` adapts any `tower::Service` that takes an
`http::Request<Full<Bytes>>` and returns an `http::Response` with a streaming `http_body::Body`.
`tower-worker-fetch` on Cloudflare Workers accepts any `http_body::Body`, so it fits as is;
`tower-reqwest` takes `Request<reqwest::Body>`, so it needs a `map_request` in front (below); so does
any other service with its own request body type. `TowerTransport` clones the service per request,
caps the body at the store's limit while reading, and reports the service's errors as
`TransportErrorKind::Other` (body read errors as `Body`) with the original error as the source;
`with_classifier` lets you downcast and refine the kind.

```rust
use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use jwk_simple::jwks::{HttpKeyStore, TowerTransport};
use tower::ServiceBuilder;
use tower_reqwest::HttpClientService;

let service = ServiceBuilder::new()
    .map_request(|req: Request<Full<Bytes>>| req.map(reqwest::Body::wrap))
    .service(HttpClientService::new(reqwest::Client::new()));
let remote = HttpKeyStore::new_with_transport(
    "https://example.com/.well-known/jwks.json",
    TowerTransport::new(service),
)?;
```

#### Cloudflare Workers

Enable `cloudflare` (KV cache) and `tower`, and add
[`tower-worker-fetch`](https://crates.io/crates/tower-worker-fetch) to your own dependencies; nothing
Workers-specific beyond `KvKeyCache` is in this crate. There is no tokio timer in a Worker, so
`tower::timeout` would panic; put a `tower_worker_fetch::Timeout` in the request extensions instead:

```rust
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use jwk_simple::jwks::{CachedKeyStore, HttpKeyStore, KeyStore, TowerTransport, cloudflare::KvKeyCache};
use tower::ServiceBuilder;
use tower_worker_fetch::{FetchService, Timeout};

let transport = TowerTransport::new(
    ServiceBuilder::new()
        .map_request(|mut req: Request<Full<Bytes>>| {
            req.extensions_mut().insert(Timeout(Duration::from_secs(5)));
            req
        })
        .service(FetchService::new()),
);
let remote = HttpKeyStore::new_with_transport("https://example.com/.well-known/jwks.json", transport)?;
let store = CachedKeyStore::new(KvKeyCache::new(env.kv("JWKS_CACHE")?), remote);

let key = store.get_key("my-key-id").await?;
```

`KeyStore`, `KeyCache` and `HttpTransport` are `Send + Sync` with `Send` futures on `wasm32` too,
so the store above can be an `Arc<dyn KeyStore>` in axum's `State` and awaited in a handler without
`#[worker::send]` (`tests/workers.rs` type-checks exactly that in CI). The one exception is
WebCrypto: `web_sys::CryptoKey` is not `Send`, so a handler that verifies with the `web-crypto`
integration still needs `#[worker::send]`; verifying with `jwt-simple` (`pure-rust`) on `wasm32`
is `Send` end to end. If you implement `KeyStore` or `KeyCache` over a JS API yourself, wrap the
future with `jwk_simple::jwks::assume_send`.

### Caching Keys

With the `reqwest` and `moka` features enabled:

```rust
use jwk_simple::jwks::{CachedKeyStore, HttpKeyStore, KeyCache, KeyStore, MokaKeyCache};
use std::time::Duration;

// For production, wrap a remote store with caching (5 minute TTL)
let cache = MokaKeyCache::new(Duration::from_secs(300));
let cached = CachedKeyStore::new(
    cache,
    HttpKeyStore::new("https://example.com/.well-known/jwks.json")?,
);

// Keys are automatically cached on first access
let key = cached.get_key("key-id").await?;

// Invalidate the entire cache when needed
cached.cache().clear().await?;
```

### JWK Thumbprints (RFC 7638)

```rust
use jwk_simple::KeySet;

let jwks: KeySet = serde_json::from_str(json)?;
let key = jwks.first().unwrap();

// Calculate thumbprint (base64url-encoded SHA-256)
let thumbprint = key.thumbprint();

// Find key by thumbprint
let key = jwks.get_by_thumbprint(&thumbprint);
```

## Supported key types

The key model covers RFC 7517 (JWK), RFC 7518 (algorithms), RFC 8037 (OKP),
RFC 9864 (Ed25519 and Ed448 algorithms) and RFC 7638 (thumbprints).

| `kty` | Public parameters | Private or secret parameters | Algorithm examples |
|---|---|---|---|
| RSA (`RSA`) | `n`, `e` | `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` for multi-prime keys | RS256, RS384, RS512, PS256, PS384, PS512 |
| Elliptic curve (`EC`) | `crv`, `x`, `y` | `d` | ES256 (P-256), ES384 (P-384), ES512 (P-521), ES256K (secp256k1) |
| Symmetric (`oct`) | None | `k` | HS256, HS384, HS512, A128KW, A192KW, A256KW |
| Octet key pair (`OKP`) | `crv`, `x` | `d` | Ed25519, Ed448, legacy EdDSA; ECDH-ES with X25519 or X448 |

Prefer `Ed25519` or `Ed448` over the deprecated `EdDSA` identifier for new
keys. Each verifier supports only a subset of the key model.

## Comparison to Other Libraries

Status below is based on crates.io releases as of 2026-10: jwks-client 0.2.0, jsonwebkey 0.4.0,
jwt-simple 0.15.0, jsonwebtoken 11.1.0. Rows describe each crate's **JWK** support: a crate may
handle a key type through PEM/DER or raw bytes without being able to read or write it as a JWK.

| Feature | jwk-simple | jwks-client | jsonwebkey | jwt-simple | jsonwebtoken |
|---------|-------------|-------------|------------|------------|--------------|
| JWK Set model (RFC 7517 §5) | ✅ | ❌ | ❌ | ❌ | ⚠️ |
| Key selection (`kid`, `alg`, `use`, `key_ops`) | ✅ | ⚠️ | ❌ | ❌ | ⚠️ |
| RSA keys | ✅ | ✅ | ✅ | ✅ | ✅ |
| EC keys (P-256/384/521) | ✅ | ❌ | ⚠️ | ⚠️ | ⚠️ |
| EdDSA (Ed25519) | ✅ | ❌ | ❌ | ✅ | ✅ |
| Symmetric keys (`oct`) | ✅ | ❌ | ✅ | ❌ | ✅ |
| OKP keys (X25519) | ✅ | ❌ | ❌ | ✅ | ❌ |
| AKP keys (RFC 9964, ML-DSA) | ❌ | ❌ | ❌ | ✅ | ⚠️ |
| `x5c` binding to the key | ✅ | ❌ | ❌ | ❌ | ❌ |
| WASM support | ✅ | ❌ | ⚠️ | ✅ | ⚠️ |
| HTTP fetching | ✅ | ✅ | ❌ | ❌ | ❌ |
| Caching | ✅ | ✅ | ❌ | ❌ | ❌ |
| Zeroize support | ✅ | ❌ | ✅ | ✅ | ✅ |
| Panic-free APIs* | ✅ | ✅ | ❌ | ❌ | ❌ |
| JWK thumbprint (RFC 7638) | ✅ | ❌ | ⚠️ | ✅ | ✅ |
| Private keys as JWK | ✅ | ❌ | ✅ | ✅ | ❌ |
| JWK export (publishing) | ✅ | ❌ | ✅ | ✅ | ✅ |
| Verifier adapters | jwt-simple, WebCrypto | built in (ring) | jsonwebtoken | N/A | N/A |

Legend for partial support (`⚠️`):
- `jwks-client` selection = by `kid` only
- `jsonwebkey` EC = P-256 only; thumbprints require the `thumbprint` feature; WASM = core parsing works, behavior can depend on enabled optional features
- `jwt-simple` EC = P-256/P-384/secp256k1 (not P-521); has no JWK Set type by design (pick the entry by `kid` yourself and pass its JSON to the key type you expect); `HS*` keys exist but have no JWK import or export
- `jsonwebtoken` JWK Set = `JwkSet` with `find(kid)`; one unparsable key fails the whole set; selection is by `kid` only; EC = P-256/P-384 (P-521 parses but the backends do not verify it); AKP = parsed into the `Other` variant, not usable for verification; WASM = works on `wasm32` with `rust_crypto` (or a custom `CryptoProvider`); the JWK model is public-only (private keys come from PEM/DER via `EncodingKey`)
- `jwk-simple` AKP = keys with `kty: "AKP"` are not modelled and are skipped when a `KeySet` is parsed

*"Panic-free APIs" excludes standard panic-prone trait semantics such as out-of-bounds indexing via `Index`.

### When to use jwk-simple

- **You need the JWKS layer around a verifier** - Typed set, strict `kid`/`alg` selection with an allowlist, fetch + cache + rotation; jwt-simple or WebCrypto does the cryptography
- **You publish a JWKS** - Generate keys with jwt-simple, convert them to `Key`, serve a `KeySet`
- **You're building Cloudflare Workers** - `Send` futures for axum/tower on Workers, native KV cache, `tower-worker-fetch` transport
- **You need WASM support** - Core parsing works in browser
- **You want broad JOSE/JWK RFC coverage** - All key types including OKP, `x5c` bound to the key
- **You want to control the HTTP stack** - Pluggable `HttpTransport` (reqwest, tower, or your own) with a bounded response size

### When to use alternatives

- **jwt-simple** - Its own `from_jwk`/`to_jwk` cover a single key you already trust; you need this crate for sets, selection, fetching, caching and `x5c`
- **jsonwebtoken** - If you want the most widely-used JWT library; its `jwk` module parses public JWKs and `DecodingKey::from_jwk` consumes them
- **jsonwebkey** - If you need key generation and PEM/DER conversion
- **jwks-client** - Last released in 2020; for a remote JWKS client built around `jsonwebtoken` look at `jwks_client_rs` or `jwtk` instead

## Security considerations

- **Trust the source.** Configure the issuer’s HTTPS endpoint and algorithm
  allowlist independently of the token. Treat `kid` as a lookup hint.
- **Select before verifying.** `Key::validate` checks structure, parameter
  sizes and metadata consistency. `Key::validate_for_use` adds algorithm
  suitability, strength and operation intent. `KeySet::selector` applies your
  verification policy and rejects ambiguous matches.
- **Verify the token.** Use a verifier to check the signature and enforce
  issuer, audience and time constraints. Authorize the requested action separately.
- **Validate certificate trust.** Binding the `x5c` leaf certificate to the
  JWK does not establish PKIX trust. Your application must validate the chain,
  trust anchors, validity, key usage, extended key usage and revocation.
- **Protect secrets.** Publish only public keys. Private parameters are zeroed
  on drop with `zeroize`, `Debug` redacts sensitive material and `base64ct`
  provides constant-time Base64 encoding. Protect serialized copies yourself.

Fallible validation and selection APIs return `Result`. Standard Rust traits
retain their usual behavior: out-of-bounds indexing can panic.

## WASM Usage

Core JWKS parsing works in WebAssembly environments.

- `http`, `reqwest` and `tower` are available on `wasm32`: reqwest uses its Fetch backend, and
  `tower-worker-fetch` is the transport for Cloudflare Workers (see above)
- `web-crypto` and `cloudflare` are `wasm32`-only features
- `moka` is not available on `wasm32`
- Threaded wasm (the `atomics` target feature) is rejected at compile time: the crate's `Send`
  futures rest on `wasm32-unknown-unknown` being single-threaded

Example for WASM:

```rust
use jwk_simple::KeySet;

// In WASM, fetch JWKS via browser APIs, then parse
let jwks: KeySet = serde_json::from_str(&json_string)?;
let key = jwks.get_by_kid("key-id").expect("key not found");
```

## Related projects

| Project | Description |
|---|---|
| [`dioxus-clerk`](https://github.com/sagikazarmark/dioxus-clerk) | Uses `jwk-simple` 0.9 for server-side selection of Clerk session token verification keys. |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
