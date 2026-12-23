# planchet-primitives

Dogecoin amounts, fee rates, addresses, networks, outpoints and hash types for
`no_std` Rust. Amounts use integer koinu, with 100,000,000 koinu per DOGE.
Transaction and block IDs display in RPC order and store bytes in wire order.

```toml
[dependencies]
planchet-primitives = { version = "0.0.0-alpha.0", default-features = false }
```

```rust
use planchet_primitives::Amount;

let payment = Amount::from_doge_str("1.25").unwrap();
assert_eq!(payment.to_koinu(), 125_000_000);
```

See [Planchet](https://github.com/DogeOS69/planchet) for transaction decoding,
RPC and signing.
