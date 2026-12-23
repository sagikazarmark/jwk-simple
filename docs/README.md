# `jwk-simple` documentation

Start with the [quick start](../README.md#quick-start) to parse a key set and
select a verification key offline. These guides use the 0.9 API.

## Choose and use keys

- [Key selection](key-selection.md) — Inspect a set, match an operation and
  algorithm, handle selection errors or look up a thumbprint.
- [`jwt-simple`](jwt-simple.md) — Convert a selected key, verify a token and
  [publish a JWKS](jwt-simple.md#publish-a-jwks) during rotation.
- [WebCrypto](webcrypto.md) — Import a browser verification key even when the
  provider omits `alg`.

## Load and refresh a JWKS

- [Remote fetching](remote-fetching.md) — Configure HTTPS, body limits,
  a custom `reqwest` client or a [Tower service](remote-fetching.md#use-a-tower-service).
- [Caching](caching.md) — Set an expiry, refresh on a missing key ID and
  clear a cached set.
- [Cloudflare Workers](cloudflare-workers.md) — Use Fetch and KV in an axum
  handler with `Send` futures.

## Reference

- [Supported key types](../README.md#supported-key-types) and [library comparison](comparison.md)
- [Feature flags](../README.md#feature-flags) and [platform support](../README.md#platform-support)
- [Security considerations](../README.md#security-considerations)
- [Examples and commands](../README.md#examples) and [API reference](https://docs.rs/jwk-simple/0.9.0/jwk_simple/)
