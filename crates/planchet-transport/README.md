# planchet-transport

Host/std transport seam for Rust 2024 / MSRV 1.91. Project release license
is pending. Default features are empty. `http` enables pinned reqwest
0.12.28 with `default-features = false` and no additional reqwest features.
Tokio supplies asynchronous deadlines and concurrency permits. The default
dependency graph has no TLS backend. With `http`, the crate re-exports `reqwest`
for its public builder and URL types.

Implement `Transport::send(Request) -> TransportFuture<'_>` for application or
mock transports. `Arc<dyn Transport>` works with `Client<T>`/`Provider<T>` via the
Arc forwarding implementation. Implementations must enforce the request's
response-byte cap and must not replay requests. No type contains a domain RPC
method or depends on the provider.

`HttpTransport::new(endpoint, Option<BasicAuth>, HttpConfig)` accepts only
explicit HTTP endpoints with no userinfo/query/fragment. Wallet paths are
allowed. Basic auth is sent in a sensitive Authorization header, and its username
cannot contain a colon. Credentials, endpoint, and request/response bodies are
omitted from Debug. reqwest errors, which can contain endpoint URLs, are reduced
to redacted I/O/timeout categories. The library emits no logs.

The strict constructor uses POST with JSON content type, HTTP/1 only, no redirects, no proxy
discovery, and an explicit never-retry policy. Compression and TLS features are
not enabled. HTTPS is rejected before any request; it is never rewritten to HTTP.
The scheme check remains in force even if a downstream workspace unifies extra
reqwest features. See the upstream
[ClientBuilder documentation](https://docs.rs/reqwest/0.12.28/reqwest/struct.ClientBuilder.html)
for the reqwest redirect/retry controls this implementation configures explicitly.

`HttpTransport::with_client_builder(builder, endpoint, auth, config)` accepts an
application-configured `reqwest::ClientBuilder` and a `reqwest::Url`. It follows
the custom-client seam in Alloy 1.8.3's
[`Http::with_client`](https://docs.rs/alloy-transport-http/1.8.3/alloy_transport_http/struct.Http.html#method.with_client),
using a builder to enforce policies before creating the final client. HTTP URLs
with a host are accepted; HTTPS additionally requires a compiled reqwest TLS
backend. Without TLS, HTTPS fails at construction with a redacted
`InvalidConfiguration`, including when the builder configures proxies or a local
socket. Full paths and queries are retained, URL
userinfo follows reqwest's normal Basic auth behavior, and fragments are ignored
by reqwest. Explicit `BasicAuth` removes both URL userinfo components before
reqwest builds a request and sends a single Authorization header. Configured
Basic auth follows reqwest behavior, including usernames containing a colon;
the strict constructor retains its username validation.

The application chooses trusted TLS settings and proxy policy. Enable the
desired TLS backend/features through a compatible reqwest dependency that
unifies with the exact resolved/pinned **0.12.28**, and
configure trust roots, client identity or proxies on its builder. No TLS feature
or dependency is enabled by planchet. HTTP version, TLS, proxies, default headers,
DNS and other application builder settings are preserved. In particular, this
route does not force HTTP/1 or disable proxies. The final builder always disables
redirects and retries and sets `HttpConfig` connect/request timeouts, overriding
the supplied values. Users needing stricter connect or total timeouts must set
`HttpConfig`. Other stricter caller settings, such as a shorter read
timeout or HTTPS-only policy, can still apply. Both routes use the same executor
and the same redacted diagnostics, JSON POSTs, bounded body reads and concurrency
permits.

For example, an application beside a checkout named `planchet` can select TLS in
its own manifest (adjust the path for your checkout):

```toml
[package]
name = "rpc-application"
version = "0.1.0"
edition = "2024"

[dependencies]
planchet-transport = { path = "../planchet/crates/planchet-transport", features = ["http"] }
reqwest = { version = "=0.12.28", default-features = false, features = ["rustls-tls"] }
```

```rust
use planchet_transport::{BasicAuth, HttpConfig, HttpTransport, reqwest};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Configure trusted TLS roots and/or proxies on this application-owned builder.
    let builder = reqwest::Client::builder();
    let _transport = HttpTransport::with_client_builder(
        builder,
        reqwest::Url::parse("https://node.example/wallet/main?rpc=1")?,
        Some(BasicAuth::new("rpc-user", "rpc-password")),
        HttpConfig::default(),
    )?;
    Ok(())
}
```

The private capability check relies on the exact pinned reqwest 0.12.28 exposing
the public inherent `ClientBuilder::tls_info(bool)` only with its `__tls`
feature. Stable Rust method resolution gives that inherent method precedence
over a local fallback trait method on the same receiver. Its `ClientBuilder`
result becomes `Some` through `From<T> for Option<T>`; without TLS, the fallback
returns `None` and Option's identity conversion preserves it. Peer information is
enabled only on a disposable builder that is never built and is dropped locally;
the application builder is untouched. Recheck this contract when changing the
reqwest pin. This check uses no Cargo metadata, build script, or network probe.

CI runs no-network constructor tests in a
[standalone consumer workspace](../../tests/fixtures/http-tls/README.md) under
both actual resolver graphs: no TLS and application-selected rustls. That
fixture's separate lockfile keeps its TLS dependencies out of the main
workspace's all-features graph and lockfile. No library test assumes TLS is absent
when a downstream application enables it.

The default cap is 64 MiB with 8 concurrent requests, a 10-second connect timeout,
and a 60-second total timeout. Configuration must use positive limits/deadlines.
The total deadline covers semaphore queueing, connect, headers and the full body.
The smaller of request-specific and transport-wide body limits applies. Declared
Content-Length and streamed chunks are checked before extending the body buffer.
A cancellation or timeout cannot reverse an RPC already received by the node.
Applications own retries and reconciliation.

## Qualification recorded on 2026-11-24

For `aarch64-apple-darwin`, Rust 1.91.0, the selected
`planchet-provider --features http` graph including normal/build/dev edges had
**93 unique packages** (including the five workspace packages). Target-filtered
metadata/tree inspection found no native `links`, Git sources, native sys/TLS/
crypto packages or native build helpers, and no bundled C/C++/assembly/objects in
the selected package sources. All 11 selected build scripts were reviewed for
native build/link directives; command invocations were Rust compiler/version
probes on this target. No third-party TLS backend or native crypto is selected.
System ABI bindings such as libc/socket2/mio contain Rust referring to the target
platform runtime; they do not compile a third-party C implementation.

A fresh-target `cargo +1.91.0 build -p planchet-provider --features http
--example verify-block --locked --message-format=json` succeeded with
`CC=/usr/bin/false CXX=/usr/bin/false AR=/usr/bin/false`. Its 11 executed build
scripts emitted **zero native link libraries and zero native search paths**.
`otool -L` on the example showed only platform libSystem and libiconv, with no
third-party native libraries. The resulting binary successfully checked the
434-byte Core regtest AuxPoW fixture offline against its independently recorded
ID and Merkle root.

This records the examined host/profile; it is not a claim of TLS support,
all-target qualification, or a sandbox against malicious build scripts ignoring
compiler environment variables. Repeat the source/feature audit and clean build
when changing dependencies or supported targets. The root dependency-policy
script supplies the repository-wide repeatable static screen.

Provider's HTTP suite drives real localhost sockets and covers envelopes,
chunked/declared/exact-boundary body limits, timeouts, Basic auth/redaction,
redirect refusal, and no broadcast replay. Its fake servers restore blocking
mode explicitly on accepted macOS sockets and use finite I/O timeouts.
