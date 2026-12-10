# Contributing to planchet

Thanks for your interest in planchet. Issues and pull requests are welcome.
To report a security problem, follow [SECURITY.md](SECURITY.md) instead of
opening an issue.

## Design principles

- **General purpose.** planchet is a Dogecoin library for any application.
  Avoid assumptions specific to a single consumer.
- **Alloy-aligned APIs.** For new or changed public APIs, start from Alloy's
  corresponding crate boundaries, provider methods and request/response types,
  then adapt them to the Dogecoin protocol.
- **Pure Rust.** All crates use `#![forbid(unsafe_code)]`. Dependencies must
  come from crates.io and must not pull in C, C++, assembly or `-sys` crates;
  `scripts/check-dependency-policy.py` screens for this.
- **`no_std` first.** `planchet-primitives`, `planchet-crypto` and
  `planchet-consensus` must keep working without `std`, and without an
  allocator when default features are disabled.

## Pull requests

- Keep each pull request to one change.
- Use a scoped title in the form `type(scope): summary`, where the scope names
  the affected component, for example
  `fix(provider): preserve broadcast uncertainty on gateway faults`.
- Add tests for behaviour changes. Record the provenance of any new fixture or
  test vector next to it.
- Update the relevant README and `CHANGELOG.md` for user-visible changes.
- If you used AI tools, say so in the pull request description. You are
  responsible for understanding and verifying everything you submit.

## Local checks

Install the MSRV toolchain with the targets and components the checks use:

```sh
rustup toolchain install 1.91.0 --profile minimal \
  --component rustfmt,clippy \
  --target riscv32imac-unknown-none-elf,wasm32-unknown-unknown
```

### Enforced by CI

These are the checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```sh
cargo +1.91.0 test --locked --workspace --all-features
cargo +1.91.0 test --locked --manifest-path tests/fixtures/http-tls/Cargo.toml --no-default-features
cargo +1.91.0 test --locked --manifest-path tests/fixtures/http-tls/Cargo.toml --no-default-features --features application-tls
python3 scripts/test-provider-wallet-regtest.py   # Linux x86_64; downloads Dogecoin Core 1.14.9
cargo +1.91.0 test --locked -p planchet --no-default-features
cargo +1.91.0 test --locked -p planchet --no-default-features --features crypto-backend
cargo +1.91.0 test --locked -p planchet --no-default-features --features psbt,signer
cargo +1.91.0 test --locked -p planchet --no-default-features --features psbt,signer,crypto-backend
python3 scripts/check-dependency-policy.py --toolchain 1.91.0 --check-profiles
python3 scripts/check-dependency-policy.py --toolchain 1.91.0 --no-default-features --target riscv32imac-unknown-none-elf
python3 -m unittest discover -s scripts/tests -v
cargo +1.91.0 check --locked -p planchet --no-default-features --target riscv32imac-unknown-none-elf
cargo +1.91.0 check --locked -p planchet-signer --no-default-features --features verify,psbt,crypto-backend --target wasm32-unknown-unknown
```

### Recommended before opening a pull request

CI does not run these yet, but please keep them clean:

```sh
cargo +1.91.0 fmt --all -- --check
cargo +1.91.0 clippy --locked --workspace --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D rustdoc::broken_intra_doc_links" \
  cargo +1.91.0 doc --locked --workspace --all-features --no-deps
```

See [scripts/README.md](scripts/README.md) for what the helper scripts do.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in planchet by you, as defined in the Apache-2.0 license, shall be
dual licensed under MIT OR Apache-2.0, without any additional terms or
conditions.
