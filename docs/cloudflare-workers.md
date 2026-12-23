# Fetch and cache keys on Cloudflare Workers

Use `cloudflare` for `KvKeyCache` and `tower` for the HTTP transport. Fetch
comes from [`tower-worker-fetch`](https://crates.io/crates/tower-worker-fetch).
For a Worker targeting `wasm32-unknown-unknown`, include these dependencies
in `Cargo.toml`:

```toml
[target.'cfg(target_arch = "wasm32")'.dependencies]
jwk-simple = { version = "0.8", features = ["cloudflare", "tower"] }
bytes = "1"
http = "1"
http-body-util = "0.1"
tower = { version = "0.5", features = ["util"] }
tower-worker-fetch = "0.3"
worker = "0.9"
```

## Connect Fetch to Workers KV

Bind a KV namespace as `JWKS_CACHE` and replace the example URL with your
issuer’s trusted endpoint. In an async handler with `env: worker::Env`,
put `tower_worker_fetch::Timeout` in the request extensions. There is no
Tokio timer in a Worker, so `tower::timeout` would panic.

```rust
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use jwk_simple::jwks::{
    CachedKeyStore, HttpKeyStore, KeyStore, TowerTransport, cloudflare::KvKeyCache,
};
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

`KvKeyCache` stores the serialized set under `jwks` for five minutes by
default. Use `with_key` to separate issuers and `with_ttl` to change the KV
expiration. See [caching](caching.md) for when the store refetches. For
verification, call `store.get_keyset().await?` and [select a key](key-selection.md).

## Share the store in axum

`KeyStore`, `KeyCache` and `HttpTransport` are `Send + Sync` with `Send`
futures on single-threaded `wasm32`. Put `Arc<dyn KeyStore>` in axum’s `State`
and await the store without `#[worker::send]`. CI [type-checks this pattern](../tests/workers.rs)
without running a Worker.

`web_sys::CryptoKey` and WebCrypto futures are not `Send`. A handler using
[WebCrypto](webcrypto.md) still needs `#[worker::send]`. Verification with
[`jwt-simple`](jwt-simple.md) and `pure-rust` is `Send` end to end.

For a custom `KeyStore` or `KeyCache` over a JavaScript API, wrap the future
with `jwk_simple::jwks::assume_send`. Poll and drop it on the same thread.
The crate rejects threaded WASM (`atomics`) at compile time.
