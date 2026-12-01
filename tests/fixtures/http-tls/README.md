# HTTP constructor feature graphs

This standalone consumer workspace tests the exact resolved reqwest 0.12.28
without TLS and with application-selected rustls. It keeps TLS/ring dependencies
out of the main workspace's all-features graph and leaves its lockfile unchanged.
No test sends a request, resolves DNS, or opens a listener/socket. Proxy addresses
and Unix socket paths are inert builder configuration.

Run both graphs from the repository root (also run in CI):

```sh
cargo +1.91.0 test --locked --manifest-path tests/fixtures/http-tls/Cargo.toml --no-default-features
cargo +1.91.0 test --locked --manifest-path tests/fixtures/http-tls/Cargo.toml --no-default-features --features application-tls
```

Only this consumer's `application-tls` feature sets the expected constructor
outcome. Library/provider tests must not assume that downstream feature
unification leaves reqwest without TLS. Recheck the `ClientBuilder::tls_info`
capability contract and both graphs whenever the exact reqwest pin changes.
