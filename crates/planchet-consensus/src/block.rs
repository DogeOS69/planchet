//! Bounded borrowed blocks and ordered, allocation-free transaction iteration.
use crate::{
    DecodeError, DecodeLimits, DecodeOptions, DecodePolicy, MerkleError, TxRef, WireHeader,
    decode::{TxRules, bound, exact},
    merkle::merkle_root_and_mutation,
    merkle_root_checked,
    scan::Reader,
};
use core::{fmt, iter::FusedIterator};
use planchet_primitives::{BlockHash, MerkleRoot, Txid};

/// Failure of a decoded block's ID or transaction Merkle integrity check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockIntegrityError {
    HashMismatch {
        expected: BlockHash,
        actual: BlockHash,
    },
    Merkle(MerkleError),
}
impl fmt::Display for BlockIntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashMismatch { expected, actual } => {
                write!(f, "expected block {expected}, decoded {actual}")
            }
            Self::Merkle(_) => f.write_str("block transaction Merkle integrity check failed"),
        }
    }
}
impl core::error::Error for BlockIntegrityError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Merkle(error) => Some(error),
            Self::HashMismatch { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef<'a> {
    bytes: &'a [u8],
    header: WireHeader<'a>,
    tx_start: usize,
    tx_count: usize,
    limits: DecodeLimits,
    rules: TxRules,
}
impl<'a> BlockRef<'a> {
    /// Decode exactly one block under the strict policy.
    /// Equals [`Self::decode_exact_with`] with [`DecodeOptions::strict`].
    pub fn decode_exact(bytes: &'a [u8], limits: DecodeLimits) -> Result<Self, DecodeError> {
        Self::decode_exact_with(bytes, DecodeOptions::strict(limits))
    }
    /// Decode exactly one block under `options`.
    ///
    /// Under [`crate::DecodePolicy::CoreExact`] this accepts what Core 1.14.9's
    /// block reader accepts with no byte left over: a block with no
    /// transactions, transactions with no inputs, and transactions in the
    /// extended form. Core's checks after the read are separate
    /// ([`crate::check::check_block`]). The header, with any AuxPoW trailer,
    /// is decoded by [`WireHeader::decode_prefix`] in every policy; under
    /// `CoreExact` its budgets are at most those of [`DecodeLimits::default`].
    pub fn decode_exact_with(bytes: &'a [u8], options: DecodeOptions) -> Result<Self, DecodeError> {
        let limits = options.limits;
        let rules = TxRules::block(options.policy);
        bound(bytes.len(), limits.max_block_bytes, "block bytes")?;
        let header_limits = match options.policy {
            DecodePolicy::CoreExact => header_envelope(limits),
            DecodePolicy::Strict(_) => limits,
        };
        let (header, header_len) = WireHeader::decode_prefix(bytes, header_limits)?;
        let mut r = Reader::new(
            bytes,
            limits.max_block_bytes,
            "block bytes",
            rules.core_sizes,
        );
        r.skip(header_len)?;
        let tx_count = r.count(limits.max_block_txs, "block transactions")?;
        if tx_count == 0 && rules.nonempty_inputs {
            return Err(DecodeError::EmptyBlock);
        }
        // Smallest legacy transaction with an input: 4+1+41+1+4 = 51 bytes.
        // Without that rule, Core's smallest: version, 00, flags 00, locktime.
        let minimum = if rules.nonempty_inputs { 51 } else { 10 };
        r.possible(tx_count, minimum)?;
        let tx_start = r.pos;
        let mut i = 0;
        while i < tx_count {
            let (_, consumed) = TxRef::decode_prefix_rules(&bytes[r.pos..], limits, rules)?;
            r.skip(consumed)?;
            i += 1;
        }
        exact(r.pos, bytes.len())?;
        Ok(Self {
            bytes,
            header,
            tx_start,
            tx_count,
            limits,
            rules,
        })
    }
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn header(&self) -> &WireHeader<'a> {
        &self.header
    }
    pub fn tx_count(&self) -> usize {
        self.tx_count
    }
    pub fn transactions(&self) -> Transactions<'a> {
        Transactions {
            bytes: &self.bytes[self.tx_start..],
            remaining: self.tx_count,
            limits: self.limits,
            rules: self.rules,
        }
    }
    /// Txids in the same order as the original block, with no cached allocation.
    pub fn txids(&self) -> Txids<'a> {
        Txids {
            transactions: self.transactions(),
        }
    }
    pub fn tx_merkle_root(&self) -> Result<MerkleRoot, MerkleError> {
        merkle_root_checked(self.txids())
    }
    /// Checks data integrity and returns the child header's block ID.
    ///
    /// Hashes the child header once, checks an optional external ID first, then
    /// checks the transaction Merkle root including mutation detection. The
    /// complete header and ordered raw transactions remain borrowed and accessible.
    /// This does not verify PoW, AuxPoW, scripts, or chain membership.
    pub fn check_integrity(
        &self,
        expected: Option<BlockHash>,
    ) -> Result<BlockHash, BlockIntegrityError> {
        let actual = self.header.block_id();
        if let Some(expected) = expected
            && expected != actual
        {
            return Err(BlockIntegrityError::HashMismatch { expected, actual });
        }
        self.check_tx_merkle_root()
            .map_err(BlockIntegrityError::Merkle)?;
        Ok(actual)
    }
    /// Compares the computed transaction Merkle root with the header, then
    /// checks for equal real siblings, in the order of Core's `CheckBlock`
    /// (`bad-txnmrklroot`, then `bad-txns-duplicate`). A block with no
    /// transactions reports [`MerkleError::Empty`].
    pub fn check_tx_merkle_root(&self) -> Result<(), MerkleError> {
        if self.tx_count == 0 {
            return Err(MerkleError::Empty);
        }
        let (actual, mutated) = merkle_root_and_mutation(self.txids())?;
        let expected = self.header.base().merkle_root;
        if actual != expected {
            Err(MerkleError::RootMismatch { expected, actual })
        } else if mutated {
            Err(MerkleError::Mutated)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug)]
pub struct Transactions<'a> {
    bytes: &'a [u8],
    remaining: usize,
    limits: DecodeLimits,
    rules: TxRules,
}
impl<'a> Iterator for Transactions<'a> {
    type Item = TxRef<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (tx, consumed) = TxRef::decode_prefix_rules(self.bytes, self.limits, self.rules)
            .expect("validated block transaction");
        self.bytes = &self.bytes[consumed..];
        self.remaining -= 1;
        Some(tx)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Transactions<'_> {}
impl FusedIterator for Transactions<'_> {}

#[derive(Clone, Debug)]
pub struct Txids<'a> {
    transactions: Transactions<'a>,
}
impl Iterator for Txids<'_> {
    type Item = Txid;
    fn next(&mut self) -> Option<Self::Item> {
        self.transactions.next().map(|tx| tx.txid())
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.transactions.size_hint()
    }
}
impl ExactSizeIterator for Txids<'_> {}
impl FusedIterator for Txids<'_> {}

/// Each budget at most that of [`DecodeLimits::default`].
fn header_envelope(limits: DecodeLimits) -> DecodeLimits {
    let wallet = DecodeLimits::default();
    DecodeLimits {
        max_tx_bytes: limits.max_tx_bytes.min(wallet.max_tx_bytes),
        max_inputs: limits.max_inputs.min(wallet.max_inputs),
        max_outputs: limits.max_outputs.min(wallet.max_outputs),
        max_script_bytes: limits.max_script_bytes.min(wallet.max_script_bytes),
        max_block_bytes: limits.max_block_bytes.min(wallet.max_block_bytes),
        max_block_txs: limits.max_block_txs.min(wallet.max_block_txs),
        max_header_bytes: limits.max_header_bytes.min(wallet.max_header_bytes),
        max_parent_coinbase_bytes: limits
            .max_parent_coinbase_bytes
            .min(wallet.max_parent_coinbase_bytes),
        max_merkle_branch_hashes: limits
            .max_merkle_branch_hashes
            .min(wallet.max_merkle_branch_hashes),
        max_witness_items: limits.max_witness_items.min(wallet.max_witness_items),
        max_witness_item_bytes: limits
            .max_witness_item_bytes
            .min(wallet.max_witness_item_bytes),
        max_witness_bytes: limits.max_witness_bytes.min(wallet.max_witness_bytes),
    }
}
