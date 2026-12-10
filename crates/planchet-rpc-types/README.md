# planchet-rpc-types

Dogecoin Core 1.14.9 JSON DTOs. Rust 2024, MSRV 1.91. Licensed under MIT OR Apache-2.0.
This crate uses no_std + alloc and has no default features.

`BlockNumHash { number: u64, hash: BlockHash }` is re-exported from
`planchet-primitives`. Its const constructor and value shape are inspired by
Alloy's `BlockNumHash` in `alloy-eips`. `BlockchainInfo::tip()` returns
`blocks`/`bestblockhash`, never `headers`; `BlockHeader::num_hash()` returns
`height`/`hash`, including stale
headers. Both borrow the observation and require no optional features. The pair
reflects reported values without RPC calls, validation or hash recomputation;
it does not guarantee active-chain inclusion or finality.

The optional `consensus` feature adds
`BlockHeader::try_to_base_header(&self) -> Result<planchet_consensus::BaseHeader, BaseHeaderConversionError>`.
It enables `planchet-consensus` with `alloc`; direct RPC-only
consumers keep that dependency disabled. `planchet-provider` enables the feature.
Following Alloy RPC's
[`Header::into_consensus`](https://docs.rs/alloy-rpc-types-eth/1.8.3/alloy_rpc_types_eth/struct.Header.html#method.into_consensus)
boundary, this general-purpose conversion borrows the observation and checks it
instead of consuming an already-stored consensus header. It allocates nothing,
preserves the typed version (including AuxPoW flags), nonce and Merkle root,
checks that time fits u32, and verifies the SHA256d block ID against the reported
hash. Height zero accepts an absent or zero parent; positive heights require a
nonzero parent. It does not establish a network's genesis identity.

Compact `bits` is a raw u32 parsed from 1..=8 ASCII hex digits of either case,
with an optional single lowercase `0x` prefix for client compatibility. Signs,
whitespace, empty digits, and longer values are rejected. Conversion does not
validate the target, PoW, AuxPoW, chain inclusion, finality, or RPC metadata.
The result encodes only the 80-byte base header, including for merge-mined
blocks: no RPC calls, AuxPoW proof synthesis, or complete wire-header/block
reconstruction. Public typed errors distinguish timestamp overflow, invalid bits,
nonzero genesis parent, absent/zero non-genesis parent, and mismatched
reported/computed hashes. They implement `core::error::Error` in this no_std crate.

`JsonNumber` preserves the validated JSON number token, including exponent and
trailing zeroes, using `serde_json::value::RawValue`. `RpcAmount` validates that
raw token with `planchet_primitives::Amount::from_doge_str`, exposes exact u64
koinu and the domain Amount, and serializes the original token. It never passes
through f64. Negative amounts, excess precision (including `0.0000000100`),
out-of-i32 exponents, and results beyond u64::MAX are rejected. JSON grammar
validation precedes the primitives' more permissive legacy decimal text parser.
Wallet signed values live in `wallet.rs` and have their own signed contract.

With `consensus`, `TxOut` (`gettxout`), `TransactionOutput` (an entry in `vout`),
and `wallet::Unspent` (`listunspent`) expose `try_to_consensus(&self)`, returning an owned
`planchet_consensus::TxOut`. The conversion takes the exact u64 koinu value and
decodes the script content as ASCII hex pairs of either case: nested
`scriptPubKey.hex` for the first two DTOs, and the flat `scriptPubKey` string
for wallet entries. Empty scripts are valid. The shared converter preserves
script bytes and skips RPC metadata, including assembly, output index,
spendability, solvability, and redeem scripts, as well as script and payment
policy checks. Malformed hex returns the same `TxOutConversionError`, whose
display describes script content independently of the RPC field shape and
which implements `core::error::Error`.

`wallet::Unspent::outpoint()` is available without optional features and returns
a `planchet_primitives::OutPoint` by copying the reported typed txid and `vout`,
preserving wire byte order without allocation. The outpoint and optional
consensus conversion provide the reported output data without establishing
unspentness, chain inclusion, or wallet eligibility.

Hash fields use the primitives' canonical Display/FromStr boundary. Verbose
blocks with txids remain distinct from raw wire bytes; verbose transaction DTOs
never claim that missing signed bytes can be reconstructed. All decimal-valued
fields use exact amount or raw-number DTOs. Integer counters use checked serde
integer parsing. BlockInfo and the full block decoder share header/tail parsing
from the original raw JSON because serde flatten's intermediate representation
would lose raw numeric tokens.

`Block { header, size, transactions }` uses `BlockTransactions::Hashes(Vec<Txid>)`
or `Full(Vec<BlockTransaction>)`, with `as_hashes()`, `as_transactions()`, `len()`
and `is_empty()`. The provider selects the decoder from the requested mode;
`BlockInfo` decodes hashes and converts into `Block`, while
`Block::deserialize_full` decodes full transactions. Empty arrays retain their
requested variant. There is no shape-guessing `Deserialize` for `Block`.

`BlockTransaction`, shared by full blocks and standalone lookups, exposes
`txid: Txid`, Core-reported `hash: Wtxid`,
`size`, `vsize`, optional `weight`, `version`, `locktime`, ordered `vin`/`vout`,
and optional `hex` of Core-supplied serialized bytes, with no local reconstruction.
Outputs reuse `TransactionOutput` and `RpcAmount`.

With `consensus`, opt-in `BlockTransaction::verified_bytes(limits)` returns
`Result<Option<Vec<u8>>, TransactionBytesError>`. Absent `hex` returns `None`;
present hex must be unprefixed ASCII pairs of either case, without whitespace.
The decoded length is checked against `max_tx_bytes` before allocating. The
consensus `TransactionIds::decode_canonical_exact` API enforces complete consumption,
canonical structure and all budgets, and both computed IDs must match the
reported `txid` and `hash`. Success returns the original canonical bytes.
All-zero-element extended stacks are excluded with
`TransactionBytesError::NonCanonical(CanonicalTransactionError::SuperfluousWitness)`;
a stack containing one zero-length item is accepted. Core 1.14.9 accepts the
all-empty input but serves stripped legacy bytes with the same ID pair. The
[supplied real regtest evidence](../planchet-consensus/tests/fixtures/README.md#exact-wire-identity-oracle)
records that behavior for both mempool and mined lookups. Permissive input
semantics remain available separately in `TransactionIds::decode_exact`.
Typed errors distinguish invalid hex, wire/budget errors, canonical exclusions
(both with an error source), txid mismatch and witness hash mismatch. This does not
check other DTO fields, signatures, inclusion, or native block admission, and
does not change lookup or broadcast behavior.

`TransactionInput` has `kind`, `sequence`, optional `script_sig: ScriptSig`
(`asm`, `hex`), and optional `txinwitness: Vec<String>`. Its kind is
`TransactionInputKind::Coinbase { coinbase }` or `Spend { txid: Txid, vout: u32 }`.
Mixed coinbase/outpoint fields, incomplete outpoints, and explicit null category
fields are rejected. Core reports `hash` using `GetWitnessHash`; its bytes equal
`txid` for transactions without witness data. The fields remain independent;
deserialization does not recompute either from optional hex. The synthetic DTO
test deliberately uses different IDs to check that both reported values are
preserved.

`TransactionResponse` wraps the same complete `BlockTransaction` in its public
`transaction` field, alongside optional `blockhash: Option<BlockHash>`,
`confirmations: Option<i64>`, `time: Option<u64>` and `blocktime: Option<u64>`.
Its two-view decoder reads transaction and metadata from the original `RawValue`,
preserving exact output amount tokens without serde flatten. Missing or null
metadata stays `None`; signed confirmations are retained as reported. Metadata
does not guarantee active-chain inclusion or finality. Core lookup error `-5`
can reflect unavailable data or missing txindex, so it is not proof of absence.
The lightweight `TransactionInfo` contract remains separate and unchanged.

The three number tests cover exact source-token round trips, scientific notation,
values beyond f64 integer precision, 1 koinu, u64::MAX and overflow, strict excess
precision, negative values, invalid JSON number forms and exponent bounds. Provider
HTTP tests exercise these DTOs through real response envelopes rather than only
serde in isolation. Wallet DTOs/tests are maintained with the wallet provider.
