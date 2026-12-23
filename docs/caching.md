# Cache a JWKS and handle rotation

`CachedKeyStore` wraps a `KeyStore` and caches the whole `KeySet`. Use a
separate cache per issuer so that a lookup cannot return another issuer’s
keys. Reuse the store between requests.

## Cache in memory

For a native application, enable Moka and the [HTTPS transport](remote-fetching.md):

```bash
cargo add jwk-simple@0.9 --features reqwest,default-tls,moka
```

In an async function, substitute your trusted issuer’s JWKS URL and key ID.
This example sets a five-minute time to live (TTL):

```rust
use jwk_simple::jwks::{CachedKeyStore, HttpKeyStore, KeyCache, KeyStore, MokaKeyCache};
use std::time::Duration;

let cache = MokaKeyCache::new(Duration::from_secs(300));
let cached = CachedKeyStore::new(
    cache,
    HttpKeyStore::new("https://example.com/.well-known/jwks.json")?,
);

// Keys are automatically cached on first access
let key = cached.get_key("key-id").await?;

// Retrieve the set for strict selection
let jwks = cached.get_keyset().await?;
```

## Refresh or invalidate the set

- `get_keyset()` uses the cached set until it expires or you clear it.
- `get_key(kid)` refetches the whole set if that ID is missing, even before
  expiry. A newly added ID becomes visible immediately on a successful
  refresh. Repeated unknown IDs can cause repeated network requests.
- If an issuer removes a key or changes its material under the same ID,
  cached lookups may still return the old key. To force a refresh on the
  next lookup, call `cached.cache().clear().await?` with `KeyCache` in scope.

For verification, use [strict selection](key-selection.md) on the set.
Selection itself does not trigger a network refresh. Choose a TTL and refresh
rate appropriate to the issuer. The wrapper propagates cache failures and
does not coordinate concurrent refreshes. If you implement `KeyCache`, handle
synchronization for `get`, `set` and `clear` in your backend.

See the [HTTP example](../examples/http_fetch.rs) with `moka` enabled for
two consecutive reads, or use [Workers KV](cloudflare-workers.md) on Cloudflare.
