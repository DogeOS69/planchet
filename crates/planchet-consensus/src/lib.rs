//! Bounded, byte-preserving Dogecoin wire views. Rust 2024, MSRV 1.91.
//!
//! Borrowed decoding, iteration, transaction IDs and Merkle checks work without
//! `std` or `alloc`. `alloc` (default) enables owned transactions and legacy
//! signing through `sighash::SignableTransaction` and `TxRef::signature_hash`;
//! `std` implies `alloc`. Dependencies use
//! pure Rust implementations. All hashes use the application crypto provider,
//! defaulting to portable software. `crypto-backend` forwards provider registration;
//! `keccak` independently exposes primitives' optional Keccak-256 API.
//!
//! Decoding establishes wire structure and resource bounds, not script validity,
//! difficulty, parent-chain commitments, or complete AuxPoW/chain consensus.
//! Limits are application budgets, not network consensus constants.
//!
//! Each decoder of block transactions and blocks has a `_with` sibling that
//! takes [`DecodeOptions`]. The default [`DecodePolicy::Strict`] is what the
//! decoders without `_with` use. [`DecodePolicy::CoreExact`] with
//! [`DecodeLimits::core`] follows Dogecoin Core 1.14.9's network reader for
//! transactions and block transaction lists. Both policies keep the AuxPoW
//! parent requirements of [`WireHeader`]. See [`check`] for checks after the read.
//!
//! ```
//! use planchet_consensus::{BlockRef, DecodeLimits};
//! use planchet_primitives::BlockHash;
//! # let raw = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/regtest-genesis.bin"));
//! let block = BlockRef::decode_exact(raw, DecodeLimits::default()).unwrap();
//! let id: BlockHash = block.header().block_id();
//! block.check_tx_merkle_root().unwrap();
//! let mut encoded = [0u8; 80];
//! assert_eq!(block.header().encode_into(&mut encoded).unwrap(), 80);
//! assert_eq!(&encoded, &raw[..80]);
//! for tx in block.transactions() {
//!     for output in tx.outputs() {
//!         assert_eq!(output.script_pubkey(), &tx.bytes()[output.script_pubkey_range()]);
//!     }
//! }
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod block;
pub mod borrowed;
pub mod check;
pub mod compact_size;
pub mod decode;
pub mod header;
pub mod inclusion;
pub mod merkle;
pub mod pow;
mod scan;
pub mod script;
#[cfg(feature = "alloc")]
pub mod sighash;
#[cfg(feature = "alloc")]
pub mod transaction;
pub mod wire;

pub use block::{BlockIntegrityError, BlockRef, Transactions, Txids};
pub use borrowed::{Inputs, Outputs, TxInRef, TxOutRef, TxRef, Witness, Witnesses};
pub use check::{
    BlockCheckError, RejectReason, check_block, check_block_witness, check_transaction,
};
pub use decode::{DecodeError, DecodeLimits, DecodeOptions, DecodePolicy, MAX_SIZE, Strictness};
pub use header::{AuxPowRef, BaseHeader, MerkleBranch, ParentCoinbaseRef, WireHeader};
pub use inclusion::{
    InclusionError, MatchedTransactions, MerkleBlockRef, PartialMerkleError, PartialMerkleTreeRef,
    VerifiedPartialMerkleTree, verify_inclusion,
};
pub use merkle::{MerkleError, merkle_root_and_mutation, merkle_root_checked};
#[cfg(feature = "alloc")]
pub use transaction::TxOut;
pub use wire::{CanonicalTransactionError, TransactionIds};

/// Exact legacy wire length from script lengths, without allocation or validation.
/// Includes canonical CompactSize counts and lengths, with no witness accounting.
/// Returns `None` if a count, script length or total size is unrepresentable.
pub fn legacy_transaction_encoded_len(
    input_script_sig_lengths: impl IntoIterator<Item = usize>,
    output_script_pubkey_lengths: impl IntoIterator<Item = usize>,
) -> Option<usize> {
    fn fields_len(lengths: impl IntoIterator<Item = usize>, fixed: usize) -> Option<usize> {
        let mut count = 0u64;
        let mut size = 0usize;
        for length in lengths {
            count = count.checked_add(1)?;
            let prefix = compact_size::compact_size_len(u64::try_from(length).ok()?);
            size = size
                .checked_add(fixed)?
                .checked_add(prefix)?
                .checked_add(length)?;
        }
        size.checked_add(compact_size::compact_size_len(count))
    }

    // Version and locktime, then prevout + sequence per input and amount per output.
    8usize
        .checked_add(fields_len(input_script_sig_lengths, 36 + 4)?)?
        .checked_add(fields_len(output_script_pubkey_lengths, 8)?)
}
