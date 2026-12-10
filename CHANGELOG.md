# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, a minor release (`0.x`) may contain breaking changes.

## [Unreleased]

### Added

- Initial public source release of the planchet workspace (version 0.1.0,
  Rust 2024, MSRV 1.91), licensed under MIT OR Apache-2.0:
  - `planchet`: facade crate that re-exports the leaf crates behind features.
  - `planchet-primitives`: allocation-free hashes, networks, addresses and
    exact amounts.
  - `planchet-crypto`: portable hashing and prehashed ECDSA verification with
    application-installed crypto providers.
  - `planchet-consensus`: bounded zero-copy transaction, AuxPoW header and
    block decoding, script templates and legacy sighash.
  - `planchet-rpc-types`: typed Dogecoin Core 1.14.9 RPC values with exact
    decimal amounts.
  - `planchet-transport`: bounded, credential-redacting RPC transport.
  - `planchet-provider`: typed Dogecoin Core JSON-RPC 1.0 client and anchored
    reader.
  - `planchet-psbt`: byte-preserving BIP174 v0 maps and checked offline legacy
    P2PKH payments.
  - `planchet-signer`: prehashed secp256k1 signing and explicit legacy
    signature verification.
