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

[Examples](examples/) · [Documentation](docs/README.md) · [API reference](https://docs.rs/jwk-simple/0.9.0/jwk_simple/)

## Features

- 🔎 **Strict selection** — Require one key matching the operation, algorithm and optional key ID.
- 🔑 **Typed keys** — Read, write and fingerprint RSA, EC, symmetric and OKP keys.
- 🌐 **Remote fetching** — Limit response sizes with `reqwest`, a Tower service or your own transport.
- 🔄 **Key rotation** — Cache a whole set in memory or Workers KV and refresh on an unknown key ID.
- 🔌 **Verifier adapters** — Convert keys to and from [`jwt-simple`](https://github.com/jedisct1/rust-jwt-simple) or import them into WebCrypto on `wasm32`.
- ☁️ **Cloudflare Workers** — Share a key store in axum’s `State` with `Send` futures.

## Quick start

In a Rust binary project, add the 0.9 release line used here and `serde_json`.
Building this checkout requires Rust 1.93 or later.

```bash
cargo add jwk-simple@0.9 serde_json@1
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

## Documentation

| I want to… | Start here |
|---|---|
| Match a key to a JWT or diagnose a selection error | [Key selection](docs/key-selection.md) |
| Load keys from an identity provider | [Remote fetching](docs/remote-fetching.md) and [caching](docs/caching.md) |
| Verify tokens or publish public keys | [`jwt-simple` integration](docs/jwt-simple.md) |
| Use a browser or Worker runtime | [WebCrypto](docs/webcrypto.md) and [Cloudflare Workers](docs/cloudflare-workers.md) |
| Compare JWK support across Rust crates | [Library comparison](docs/comparison.md) |

See the [documentation index](docs/README.md) for all guides.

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
