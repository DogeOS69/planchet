//! The checks that Dogecoin Core 1.14.9 runs after it reads a transaction or
//! a block, with Core's reject reasons.
//!
//! A decode under [`crate::DecodePolicy::CoreExact`] reads more than a node
//! may accept. These functions add the context-free checks of Core's
//! `CheckTransaction` and `CheckBlock`, and the witness rule of
//! `ContextualCheckBlock`, in Core's order. They do not check proof of work,
//! AuxPoW, scripts, signatures, finality or any rule that needs the chain.
use crate::{BlockRef, TxRef, script::Instruction, script::Instructions};
use core::fmt;

/// Core's `MAX_BLOCK_BASE_SIZE`.
pub const MAX_BLOCK_BASE_SIZE: usize = 1_000_000;
/// Core's `MAX_BLOCK_SIGOPS_COST`.
pub const MAX_BLOCK_SIGOPS_COST: u64 = 80_000;
/// Core's `WITNESS_SCALE_FACTOR`.
pub const WITNESS_SCALE_FACTOR: u32 = 4;
/// Dogecoin Core's `MAX_MONEY`, in koinu: 10,000,000,000 DOGE.
pub const MAX_MONEY: i64 = 10_000_000_000 * 100_000_000;
/// Core's `MAX_PUBKEYS_PER_MULTISIG`, counted for each inexact multisig.
const MAX_PUBKEYS_PER_MULTISIG: u32 = 20;

/// A reject reason of Core's checks after the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RejectReason {
    /// `bad-txns-vin-empty`
    VinEmpty,
    /// `bad-txns-vout-empty`
    VoutEmpty,
    /// `bad-txns-oversize`
    Oversize,
    /// `bad-txns-vout-negative`
    VoutNegative,
    /// `bad-txns-vout-toolarge`
    VoutTooLarge,
    /// `bad-txns-txouttotal-toolarge`
    TxOutTotalTooLarge,
    /// `bad-txns-inputs-duplicate`
    InputsDuplicate,
    /// `bad-cb-length`
    CoinbaseLength,
    /// `bad-txns-prevout-null`
    PrevoutNull,
    /// `bad-txnmrklroot`
    MerkleRoot,
    /// `bad-txns-duplicate`
    DuplicateTransactions,
    /// `bad-blk-length`
    BlockLength,
    /// `bad-cb-missing`
    CoinbaseMissing,
    /// `bad-cb-multiple`
    CoinbaseMultiple,
    /// `bad-blk-sigops`
    BlockSigops,
    /// `unexpected-witness`
    UnexpectedWitness,
}

impl RejectReason {
    /// Core's reject reason string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VinEmpty => "bad-txns-vin-empty",
            Self::VoutEmpty => "bad-txns-vout-empty",
            Self::Oversize => "bad-txns-oversize",
            Self::VoutNegative => "bad-txns-vout-negative",
            Self::VoutTooLarge => "bad-txns-vout-toolarge",
            Self::TxOutTotalTooLarge => "bad-txns-txouttotal-toolarge",
            Self::InputsDuplicate => "bad-txns-inputs-duplicate",
            Self::CoinbaseLength => "bad-cb-length",
            Self::PrevoutNull => "bad-txns-prevout-null",
            Self::MerkleRoot => "bad-txnmrklroot",
            Self::DuplicateTransactions => "bad-txns-duplicate",
            Self::BlockLength => "bad-blk-length",
            Self::CoinbaseMissing => "bad-cb-missing",
            Self::CoinbaseMultiple => "bad-cb-multiple",
            Self::BlockSigops => "bad-blk-sigops",
            Self::UnexpectedWitness => "unexpected-witness",
        }
    }

    /// Core's `corruptionPossible` flag. When true, the same header may have
    /// a valid block with other transaction bytes, so a node must not mark
    /// the block hash invalid.
    pub const fn corruption_possible(self) -> bool {
        matches!(
            self,
            Self::MerkleRoot | Self::DuplicateTransactions | Self::UnexpectedWitness
        )
    }

    /// Core's misbehaviour score (`state.DoS` level).
    pub const fn dos_score(self) -> u32 {
        match self {
            Self::VinEmpty | Self::VoutEmpty | Self::PrevoutNull => 10,
            _ => 100,
        }
    }
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl core::error::Error for RejectReason {}

/// A block check failure, with the index of the failing transaction when a
/// transaction check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockCheckError {
    pub reason: RejectReason,
    pub tx_index: Option<usize>,
}

impl BlockCheckError {
    const fn block(reason: RejectReason) -> Self {
        Self {
            reason,
            tx_index: None,
        }
    }
}

impl fmt::Display for BlockCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.tx_index {
            Some(index) => write!(f, "{} (transaction {index})", self.reason),
            None => write!(f, "{}", self.reason),
        }
    }
}
impl core::error::Error for BlockCheckError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.reason)
    }
}

/// Core's `CheckTransaction` with the duplicate-input test, in Core's order.
///
/// # Errors
///
/// The first [`RejectReason`] that Core reports.
pub fn check_transaction(tx: &TxRef<'_>) -> Result<(), RejectReason> {
    if tx.input_count() == 0 {
        return Err(RejectReason::VinEmpty);
    }
    if tx.output_count() == 0 {
        return Err(RejectReason::VoutEmpty);
    }
    if tx.stripped_len() > MAX_BLOCK_BASE_SIZE {
        return Err(RejectReason::Oversize);
    }
    let mut total: i64 = 0;
    for output in tx.outputs() {
        let value = output.value() as i64;
        if value < 0 {
            return Err(RejectReason::VoutNegative);
        }
        if value > MAX_MONEY {
            return Err(RejectReason::VoutTooLarge);
        }
        // Each term is at most MAX_MONEY and the sum is checked after each
        // term, so the sum stays far below i64::MAX.
        total += value;
        if !(0..=MAX_MONEY).contains(&total) {
            return Err(RejectReason::TxOutTotalTooLarge);
        }
    }
    if has_duplicate_inputs(tx) {
        return Err(RejectReason::InputsDuplicate);
    }
    if tx.is_coinbase() {
        let len = tx
            .inputs()
            .next()
            .map_or(0, |input| input.script_sig().len());
        if !(2..=100).contains(&len) {
            return Err(RejectReason::CoinbaseLength);
        }
    } else if tx.inputs().any(|input| input.is_coinbase()) {
        // `is_coinbase` of an input is Core's `prevout.IsNull()`.
        return Err(RejectReason::PrevoutNull);
    }
    Ok(())
}

#[cfg(feature = "alloc")]
fn has_duplicate_inputs(tx: &TxRef<'_>) -> bool {
    let mut outpoints: alloc::vec::Vec<&[u8]> =
        tx.inputs().map(|input| &input.bytes()[..36]).collect();
    outpoints.sort_unstable();
    outpoints.windows(2).any(|pair| pair[0] == pair[1])
}

/// Without `alloc`, a quadratic comparison in constant space.
#[cfg(not(feature = "alloc"))]
fn has_duplicate_inputs(tx: &TxRef<'_>) -> bool {
    let mut later = tx.inputs();
    while let Some(input) = later.next() {
        let outpoint = &input.bytes()[..36];
        if later.clone().any(|other| &other.bytes()[..36] == outpoint) {
            return true;
        }
    }
    false
}

/// Core's legacy signature-operation count of one script
/// (`CScript::GetSigOpCount(false)`): the count stops at a malformed push.
pub fn legacy_sigop_count(script: &[u8]) -> u32 {
    let mut count = 0u32;
    for instruction in Instructions::new(script) {
        match instruction {
            Ok(Instruction::Op(0xac | 0xad)) => count = count.wrapping_add(1),
            Ok(Instruction::Op(0xae | 0xaf)) => {
                count = count.wrapping_add(MAX_PUBKEYS_PER_MULTISIG);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    count
}

/// Core's `GetLegacySigOpCount` of a transaction, in Core's 32-bit arithmetic.
pub fn transaction_legacy_sigop_count(tx: &TxRef<'_>) -> u32 {
    let mut count = 0u32;
    for input in tx.inputs() {
        count = count.wrapping_add(legacy_sigop_count(input.script_sig()));
    }
    for output in tx.outputs() {
        count = count.wrapping_add(legacy_sigop_count(output.script_pubkey()));
    }
    count
}

/// Core's `CheckBlock` without the proof-of-work test (`fCheckPOW = false`)
/// and with the Merkle test (`fCheckMerkleRoot = true`), in Core's order.
///
/// The Merkle root is compared before the mutation test: `bad-txnmrklroot`
/// comes before `bad-txns-duplicate`, and both have
/// [`RejectReason::corruption_possible`]. The block size is that of the
/// serialization without witness data, including in the AuxPoW parent.
///
/// # Errors
///
/// The first [`BlockCheckError`] that Core reports.
pub fn check_block(block: &BlockRef<'_>) -> Result<(), BlockCheckError> {
    let (root, mutated) = crate::merkle_root_and_mutation(block.txids())
        .map_err(|_| BlockCheckError::block(RejectReason::BlockLength))?;
    if root != block.header().base().merkle_root {
        return Err(BlockCheckError::block(RejectReason::MerkleRoot));
    }
    if mutated {
        return Err(BlockCheckError::block(RejectReason::DuplicateTransactions));
    }
    let tx_count = block.tx_count();
    if tx_count == 0 || tx_count > MAX_BLOCK_BASE_SIZE || stripped_size_exceeds(block) {
        return Err(BlockCheckError::block(RejectReason::BlockLength));
    }
    let mut transactions = block.transactions();
    if !transactions.next().is_some_and(|tx| tx.is_coinbase()) {
        return Err(BlockCheckError::block(RejectReason::CoinbaseMissing));
    }
    if transactions.any(|tx| tx.is_coinbase()) {
        return Err(BlockCheckError::block(RejectReason::CoinbaseMultiple));
    }
    let mut sigops = 0u32;
    for (index, tx) in block.transactions().enumerate() {
        check_transaction(&tx).map_err(|reason| BlockCheckError {
            reason,
            tx_index: Some(index),
        })?;
    }
    for tx in block.transactions() {
        sigops = sigops.wrapping_add(transaction_legacy_sigop_count(&tx));
    }
    if u64::from(sigops.wrapping_mul(WITNESS_SCALE_FACTOR)) > MAX_BLOCK_SIGOPS_COST {
        return Err(BlockCheckError::block(RejectReason::BlockSigops));
    }
    Ok(())
}

fn stripped_size_exceeds(block: &BlockRef<'_>) -> bool {
    let count_len = crate::compact_size::compact_size_len(block.tx_count() as u64);
    let header = block.header();
    let mut size = header.bytes().len().saturating_add(count_len);
    if let Some(auxpow) = header.auxpow() {
        let parent = auxpow.coinbase();
        if parent.has_witness_encoding() {
            // The header retains the marker, flags and serialized stack,
            // even when the stack contains zero items.
            size -= 2 + parent.witness_bytes().len();
        }
    }
    for tx in block.transactions() {
        size = size.saturating_add(tx.stripped_len());
        if size > MAX_BLOCK_BASE_SIZE {
            return true;
        }
    }
    size > MAX_BLOCK_BASE_SIZE
}

/// The witness rule of Core's `ContextualCheckBlock` for a chain on which the
/// segwit deployment is not active, as on Dogecoin mainnet and testnet
/// (`nTimeout = 0`): no transaction of the block has witness data
/// ([`TxRef::has_witness`]). An extended form with only empty stacks has no
/// witness data.
///
/// # Errors
///
/// [`RejectReason::UnexpectedWitness`], with the first such transaction.
pub fn check_block_witness(block: &BlockRef<'_>) -> Result<(), BlockCheckError> {
    for (index, tx) in block.transactions().enumerate() {
        if tx.has_witness() {
            return Err(BlockCheckError {
                reason: RejectReason::UnexpectedWitness,
                tx_index: Some(index),
            });
        }
    }
    Ok(())
}
