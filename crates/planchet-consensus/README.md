# planchet-consensus

Rust 2024, **MSRV 1.91**. Project release license pending. Dependencies use Rust
cryptographic implementations; SHA-256 defaults to the software backend. No C
cryptography, native build dependency, or nintondo dependency is used. Upstream
`sha2 0.10` still declares `cpufeatures` and, on some targets, Rust `libc`
bindings even with `force-soft`; these are visible in Cargo's dependency graph.

## Features

| Configuration | Available functionality |
| --- | --- |
| `default-features = false` | `no_std`, no allocator: CompactSize, borrowed transactions/headers/blocks, SHA256d IDs, checked whole-block Merkle roots, Script reading, inclusion/proof reading |
| `alloc` (default) | Also expose `transaction` and `sighash` modules, including `SignableTransaction` and `TxRef::signature_hash` for offline signing |
| `std` | Implies `alloc`, forwards primitives' `std` feature |
| `pow-scrypt` | Optional native scrypt tools, implies `alloc`; does not validate AuxPoW mining commitments |
| `keccak` | Forward primitives' portable `keccak256` API (Keccak-256, not SHA3-256) |
| `crypto-backend` | Forward application provider registration; enables no optional algorithms or allocator |

All consensus SHA256d operations use primitives' application provider, including
native and owned txids, header IDs, Merkle and inclusion hashes, signing hashes,
and stripped witness parent txids. Primitives expose `sha256`, `sha256_parts`,
`sha256d`, `hash160`, and `sha256d_parts`, plus `keccak256` with `keccak`.
`sha256_parts` computes a single digest; `sha256d_parts` routes both rounds through
the same provider. The software default streams all parts without allocation.
Borrowed decoding itself remains allocation-free.

Applications install a `planchet_crypto::CryptoProvider` with `crypto-backend`.
Registration is independent of optional `keccak`, `k256`, and `p256` features;
SHA-only applications need no optional algorithms. Every enabled provider method
has a portable Rust software default. Accelerator implementations and guest
initialization belong to the final application. On targets without atomics,
registration requires an application-provided `critical-section` implementation.

The fixed-stack Merkle calculator does not allocate a transaction-count-sized
vector. Borrowed decoders never allocate. Iterators re-read validated bytes,
retain block/transaction order, and implement `ExactSizeIterator` and
`FusedIterator`. Limits do not become capacities or reservations.

## Decode policies

Each decoder of block transactions and blocks takes an optional policy:
`TxRef::decode_exact_with`, `TxRef::decode_prefix_with`,
`TransactionIds::decode_exact_with` and `BlockRef::decode_exact_with` take
`DecodeOptions { policy, limits }`. The functions without `_with` keep their
signatures and their behaviour: they use `DecodePolicy::Strict(Strictness::default())`.

| Policy | Accepts | For |
| --- | --- | --- |
| `DecodePolicy::CoreExact` | Dogecoin Core 1.14.9's network format for transactions and block transaction lists, with Core's decoded fields and consumed length | A node |
| `DecodePolicy::Strict(s)` (default) | A documented subset of `CoreExact` | A wallet |

Each field of `Strictness` is one rule of the strict subset:

| Field | Strict rule | Core's reader |
| --- | --- | --- |
| `legacy_block_transactions` | A block transaction uses the legacy form (`WitnessNotAllowed`) | Also reads the extended form (marker and flags `00 01`, witness stacks) |
| `nonempty_lists` | A transaction has an input (`MissingInputs`), a block has a transaction (`EmptyBlock`) | Reads both empty lists, including flags `00` after an empty input list; `CheckTransaction` and `CheckBlock` reject them later |

`DecodeLimits::default()` holds wallet budgets. For transactions and block
transaction lists, `DecodeLimits::core()` allows each count up to `MAX_SIZE`
(`0x02000000`) and bounds the bytes by the input alone. The caller bounds the
input, for example to 4,000,000 bytes for a network message. Under `CoreExact`,
a count above `MAX_SIZE` is `DecodeError::SizeTooLarge`, including in the
AuxPoW trailer, even if the caller raises the corresponding budget.

Both policies pass the caller's limits to `WireHeader`. For AuxPoW,
`DecodeLimits::core()` retains the default header size, parent coinbase size
and Merkle branch limits. The parent shares the transaction output, script and
witness budgets. Both policies require a single null-outpoint input in the
parent, a stricter rule than Core's network reader applies.

`DecodeError::is_stricter_than_core()` is true for `WitnessNotAllowed`,
`MissingInputs`, `EmptyBlock`, `NotCoinbase` and `LimitExceeded`. Core's reader
may still accept those bytes. Every strict acceptance with budgets inside the
Core-exact envelope is a Core-exact acceptance with equal fields.

A Core-exact read is not a validity check, and a read error says nothing about
the validity of a block. The `check` module runs Core's checks after the read,
in Core's order, and returns Core's reject reason with its `corruptionPossible`
flag and misbehaviour score:

- `check_transaction`: `CheckTransaction` with the duplicate-input test.
- `check_block`: `CheckBlock` without proof of work. The Merkle root is
  compared before the mutation test (`bad-txnmrklroot`, then
  `bad-txns-duplicate`); `BlockRef::check_tx_merkle_root` uses the same order.
  The base size excludes witness encoding in both the block transactions and
  the AuxPoW parent transaction.
- `check_block_witness`: the `unexpected-witness` rule of `ContextualCheckBlock`
  where segwit is not active, as on mainnet and testnet.

`TxRef::txid` hashes the stripped serialization, as `CTransaction::GetHash`;
`TxRef::wtxid`, `has_witness`, `is_extended` and `stripped_len` describe the
extended form. The transaction scan lives in a small inner module of plain
loops over indices that returns offsets only.

## Borrowed API

`TransactionIds::decode_exact(bytes, limits) -> Result<TransactionIds, DecodeError>`
is an opt-in signed wire identity API, available without `std` or `alloc`.
Like Alloy's
[`Decodable2718::decode_2718_exact`](https://docs.rs/alloy-eips/2.6.1/alloy_eips/eip2718/trait.Decodable2718.html#method.decode_2718_exact)
and [`TxEnvelope::tx_hash`](https://github.com/alloy-rs/alloy/blob/main/crates/consensus/src/transaction/envelope.rs),
it binds identity to a complete signed envelope. It accepts legacy and marker/flag
`00 01` extended transactions with at least one input, reusing the shared body
scanner, canonical CompactSize, budgets, and application crypto provider.
It rejects trailing bytes. `max_tx_bytes` covers the entire buffer, including
locktime; witness item counts and serialized witness bytes (all stack counts and
item length prefixes included) are aggregate across inputs. Item lengths are
bounded individually. Parsing and default software hashing use O(1) space.

The public `txid: Txid` hashes the original stripped version, input/output body,
and locktime. `wtxid: Wtxid` hashes the full bytes if any stack has elements,
including a single empty item. Following
[Core v1.14.9 serialization](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/primitives/transaction.h#L178-L254),
extended encodings with all zero-element stacks are accepted and normalize
`wtxid` to `txid`. This models Core's input reader, not the serialization Core
serves: Core strips that superfluous witness encoding on output.

`TransactionIds::decode_canonical_exact(bytes, limits)` is the independent
strict boundary for consumers authenticating retained bytes. It shares the
single structural scan and budgets, then rejects all-zero-element extended
stacks before hashing. A stack containing one zero-length item remains valid.
It returns `CanonicalTransactionError::SuperfluousWitness` for that exclusion;
`CanonicalTransactionError::Decode(DecodeError)` preserves structural errors
and their `core::error::Error` source. `DecodeError` is unchanged. Successful
canonical decoding performs the same hash rounds as permissive decoding, with
no reserialization or digest-based canonicality heuristic.

The supplied real Core 1.14.9 regtest evidence records a fresh signed transaction
submitted only in all-empty extended form (161 bytes): Core accepted it, then
served exactly the stripped legacy form (158 bytes) with equal txid and hash
from both mempool and mined lookups. See the retained
[evidence and provenance](tests/fixtures/README.md#exact-wire-identity-oracle).
Both APIs establish wire identity, not signature or chain validation.
Native `TxRef`/block admission stays legacy-only, `ParentCoinbaseRef` keeps its
one-null-outpoint contract, and PSBT unsigned decoding still permits zero inputs.

```rust
use planchet_consensus::{BlockRef, DecodeLimits};

fn inspect(raw_block: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let block = BlockRef::decode_exact(raw_block, DecodeLimits::default())?;
    let block_id = block.header().block_id(); // SHA256d child-header ID
    block.check_tx_merkle_root()?;
    for (tx, txid) in block.transactions().zip(block.txids()) {
        for out in tx.outputs() {
            let value_bits = out.value(); // unsigned wire bits, not Amount validation
            let script = out.script_pubkey();
            let range = out.script_pubkey_range(); // relative to tx.bytes()
            assert_eq!(script, &tx.bytes()[range]);
        }
    }
    Ok(())
}
```

- `TxRef::decode_exact(bytes, limits)` rejects trailing bytes;
  `decode_prefix` returns `(TxRef, consumed_bytes)`. A prefix budget covers only
  the consumed transaction, so a block suffix may exceed `max_tx_bytes`.
- `bytes`, `version`, `version_bits`, `lock_time`, `input_count`, `output_count`,
  `inputs`, `outputs`, `is_coinbase`, and `txid` provide borrowed inspection.
  Transaction `version` is signed `i32`; `version_bits` retains its `u32` bits.
- With `alloc`, `TxRef::signature_hash(input_index, script_code, SighashType)`
  returns `Result<Sighash, SighashError>` for the six defined legacy modes.
  Like [Alloy 1.8.3's consensus `SignableTransaction::signature_hash`](https://github.com/alloy-rs/alloy/blob/v1.8.3/crates/consensus/src/transaction/mod.rs),
  this is a signing digest API, adapted to Dogecoin's per-input scriptCode and SHA256d.
  It encodes a signing preimage directly from the validated borrowed fields,
  without converting to an owned transaction or cloning a transaction.
  Original scriptSigs are ignored; `txid()` independently hashes the complete
  original signed wire bytes. Missing input indices and SINGLE without the
  corresponding output are errors. Supply scriptCode after the last executed
  CODESEPARATOR and any required legacy FindAndDelete(signature); remaining
  separator opcodes are removed while successfully decoded pushes are preserved.
  For malformed pushes, the declared CompactSize is the full original script
  length minus separators encountered before parsing fails. The emitted bytes
  stop at Core's partially advanced GetOp2 cursor: the opcode and any fully
  present length field are included, but no partial pushed data is written.
  This corrects the earlier serialization of the entire malformed suffix.
  The public `remove_code_separators` byte cleaner still retains that suffix;
  its result alone is not the serialized signing script. The owned
  `legacy_sighash_for_signing` shares the same encoder.
  Historical `legacy_sighash` retains arbitrary `u32` modes and uint256::ONE
  for missing inputs/SINGLE outputs. None of these APIs executes Script.
- With `alloc`, `sighash::SignableTransaction` exposes the same default
  `signature_hash(input_index, script_code, SighashType)` for native `Transaction`,
  `TxRef`, and external already-decoded host types through a local newtype.
  Implement `signing_version() -> i32`, `signing_lock_time() -> u32`,
  `signing_inputs() -> impl ExactSizeIterator<Item = (OutPoint, u32)>`, and
  `signing_outputs() -> impl ExactSizeIterator<Item = (u64, &[u8])>`.
  Iterators must expose all fields in transaction order with exact counts,
  stable throughout a signing call. The default obtains each iterator once,
  validates indices from their lengths, then uses the shared legacy encoder;
  ANYONECANPAY stops after the selected input. Output scripts are borrowed,
  with no transaction serialization/reparse or scriptSig/witness cloning.
  The caller supplies prechecked scriptCode and enforces prevout and signing
  policy. This consensus digest contract is independent of any PSBT or signer
  implementation; the third-party newtype example is in
  [`tests/signable_transaction.rs`](tests/signable_transaction.rs).
- Input accessors: `bytes`, `previous_txid`, `vout`, `script_sig`,
  `script_sig_range`, `sequence`, `is_coinbase` (null outpoint). Output accessors:
  `bytes`, `value`, `value_wire_bytes`, `script_pubkey`, `script_pubkey_range`.
  Script ranges exclude the length prefix and are relative to the original
  transaction, including for a parent coinbase's own `bytes()`.
- Native transactions require a nonempty input vector, allow zero outputs at
  the structural layer, reject witness encoding, and hash **the signed raw wire
  bytes** for `Txid`. Script pushes are never normalized. Negative output bits
  remain readable; monetary and script validation are separate operations.
- `TxRef::decode_unsigned_exact` is the explicit PSBT/non-witness mode. It
  permits empty inputs and always interprets the next byte as the legacy output
  count, never as a witness flag. PSBT's empty-scriptSig rule is checked by the
  PSBT layer. This mode is not used for block transactions or AuxPoW parents.
- CompactSize rejects nonminimal encodings and values over explicit maxima.
  Every vector count, script, transaction, block, header, parent transaction,
  branch, and witness has an explicit budget. Counts are also checked against
  the minimum bytes required before iteration. `DecodeLimits::default()` is an
  application profile, not a declaration of Dogecoin consensus limits.

## P2PK and multisig script templates

`script::match_p2pk`, `script::match_multisig`, and the allocating
`script::multisig_script` builder accept compressed (`02/03`, 33-byte),
uncompressed (`04`, 65-byte), and historical hybrid (`06/07`, 65-byte) public-key
shapes. Hybrid prefixes must agree with the low bit of the final Y byte. These are encoding-shape checks only: off-curve and
out-of-field coordinates are not rejected here. Keys retain their original
bytes and order; no curve validation, Script execution, or relay policy is
implied. P2PK matching requires an exact minimal key push followed by `CHECKSIG`,
rejects trailing bytes, and returns the original borrowed key bytes unchanged.
Signer and PSBT public-key inputs remain compressed/uncompressed only.

## Headers, AuxPoW, and Merkle roots

`BaseHeader` has public native fields: `version`, `prev_blockhash`,
`merkle_root`, `time`, `bits`, `nonce`. `encode()` always returns 80 bytes;
`block_id()` returns `planchet_primitives::BlockHash`, including when the
version flags AuxPoW. It does not compute a scrypt PoW hash.

`WireHeader::{decode_exact,decode_prefix}` require the complete AuxPoW trailer
when bit 8 is set. `base()` and `auxpow()` inspect it; `bytes()` retains the
original full header, and `encode_into()` serializes the native fields and
copies the validated auxiliary wire payload, including witness. An 80-byte
AuxPoW child prefix alone is a valid `BaseHeader`, not a complete `WireHeader`.

`AuxPowRef` exposes the parent `coinbase()`, retained `parent_block_hash()`,
`coinbase_branch()` / `coinbase_index()`, `chain_branch()` / `chain_index()`,
and `parent_header()`. Each branch borrows its hash bytes and has a fixed-width
`hashes()` iterator. Indices keep their signed `i32` wire bits. The parent
header is always 80 bytes even if its version happens to contain bit 8.

`ParentCoinbaseRef` requires exactly one null-outpoint input, permits zero
outputs (as Core's AuxPoW fixtures do), and accepts optional marker/flag `00 01`
encoding. Its witness items and serialized witness bytes are bounded and
borrowed; unknown flags are rejected. Core 1.14.9 accepts an empty encoded
witness stack, so this parser retains it too. The parent `txid()` excludes
marker, flag, and witness while `bytes()` retains them.

`BlockRef::txids()` yields ordered raw txids. `tx_merkle_root()` computes a
nonempty tree and rejects equal real siblings at any level. Odd-tail
duplication is permitted. `check_tx_merkle_root() -> Result<(), MerkleError>`
also compares against the header. Decoding alone does not run this check.

These types establish byte structure and resource limits. They do not establish
Script validity, amounts, valid PoW, difficulty adjustment, parent/child AuxPoW
commitments, chain identity, or canonical chain membership. Inclusion checking
alone cannot establish completeness or exclude mutations hidden in a supplied
subtree. See `inclusion` and `pow` module documentation for their contracts.

## Verification and provenance

```sh
cargo +1.91.0 test -p planchet-consensus --no-default-features
cargo +1.91.0 test -p planchet-consensus
cargo +1.91.0 test -p planchet-consensus --all-features
```

The byte fixtures and independent expected values are documented in
[`tests/fixtures/README.md`](tests/fixtures/README.md). The implementation was
written independently against [Dogecoin Core 1.14.9 serialization](https://github.com/dogecoin/dogecoin/tree/v1.14.9/src/primitives),
[AuxPoW layout](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/auxpow.h),
[CompactSize](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/serialize.h),
and [Merkle rules](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/consensus/merkle.cpp).
Core source is MIT licensed. No legacy Rust decoder or native dependency is
linked into tests; fixed data and independent expected values are used instead.
