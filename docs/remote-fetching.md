# Fetch a remote JWKS

Use an HTTPS URL configured for a trusted issuer. Replace the sample URL in
these snippets with that endpoint. The standard constructors check the URL
scheme; reserve `*_insecure` constructors for local development and tests.

## Use the default transport

For native applications, enable `reqwest` and a TLS backend in `Cargo.toml`.
You can substitute `rustls` or `native-tls` for `default-tls`.

```toml
[dependencies]
jwk-simple = { version = "0.9", features = ["reqwest", "default-tls"] }
```

In an async function, fetch the entire set. The native
[HTTP example](../examples/http_fetch.rs) uses Tokio:

```rust
use jwk_simple::jwks::{HttpKeyStore, KeyStore};

let remote = HttpKeyStore::new("https://example.com/.well-known/jwks.json")?;
let jwks = remote.get_keyset().await?;
```

`HttpKeyStore` makes a request on every `get_keyset()` or `get_key(kid)`.
Use [caching](caching.md) to reuse results. For verification, apply
[strict selection](key-selection.md) to the set.

`ReqwestTransport` uses a 30-second timeout on native targets. On `wasm32`,
enable just `reqwest`: the host handles TLS through Fetch and client-level
timeouts are unavailable. Call the [WASM example’s `run()`](../examples/http_fetch_wasm.rs)
from an async entry point in your WASM application.

Responses have a **1 MiB** default limit, configurable with
`HttpKeyStore::with_max_body_size`. Both built-in transports reject an
oversized `Content-Length` or stop reading when the stream exceeds the
limit. Even for error pages, this produces `Error::Transport` with
`TransportErrorKind::TooLarge`.

## Customize the native client

For custom TLS roots, proxy settings, timeouts or a `User-Agent`, pass your
own `reqwest::Client`. `jwk-simple` does not re-export `reqwest`. Add this
line to `[dependencies]` alongside `jwk-simple` to match its client type:

```toml
reqwest = { version = "0.13", default-features = false, features = ["default-tls"] }
```

```rust
use std::time::Duration;
use jwk_simple::jwks::{HttpKeyStore, ReqwestTransport};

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

## Use a Tower service

`TowerTransport` accepts a cloneable `tower::Service` that takes
`http::Request<Full<Bytes>>` and returns an `http::Response` with a streaming
`http_body::Body`. On [Cloudflare Workers](cloudflare-workers.md),
`tower-worker-fetch` accepts that body directly. On native targets,
`tower-reqwest` takes `Request<reqwest::Body>`, so adapt the request with
`map_request`. Use these dependencies for this alternative:

```toml
[dependencies]
jwk-simple = { version = "0.9", features = ["tower"] }
bytes = "1"
http = "1"
http-body-util = "0.1"
reqwest = { version = "0.13", default-features = false, features = ["default-tls"] }
tower = { version = "0.5", features = ["util"] }
tower-reqwest = { version = "0.6", default-features = false }
```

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

`TowerTransport` clones the service per request and reads the body up to the
store’s limit. It preserves the source error, mapping service failures to
`TransportErrorKind::Other` and body read failures to `TransportErrorKind::Body`.
Use `with_classifier` to downcast the error and refine its kind.

## Implement a transport

Enable `http` without `reqwest` to avoid pulling in `reqwest` through this
crate. Implement `jwk_simple::jwks::HttpTransport` for another backend, such
as a JavaScript host’s `fetch` or an in-memory fake. Its `send` method takes
an `http::Request<Bytes>` and a byte limit. Enforce the limit while reading
and return a buffered `http::Response<Bytes>`, including for non-2xx statuses.
The store handles the HTTPS scheme check, status classification and JSON
parsing. Caching is a separate wrapper.
