//! Borrowed RPC-to-consensus base header conversion, enabled by `consensus`.

use crate::BlockHeader;
use core::fmt;
use planchet_consensus::BaseHeader;
use planchet_primitives::BlockHash;

/// An RPC header cannot be represented as a consistent 80-byte base header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BaseHeaderConversionError {
    /// The timestamp does not fit the wire format's unsigned 32 bits.
    TimeOutOfRange { time: u64 },
    /// Compact bits must be 1..=8 ASCII hex digits after one optional `0x`.
    InvalidBits,
    /// Height zero has an explicitly nonzero previous block hash.
    NonzeroGenesisParent { parent: BlockHash },
    /// A positive height requires a previous block hash.
    MissingParent,
    /// A positive height cannot have an all-zero previous block hash.
    ZeroParent,
    /// SHA256d of the converted header differs from the RPC-reported ID.
    HashMismatch {
        reported: BlockHash,
        computed: BlockHash,
    },
}

impl fmt::Display for BaseHeaderConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimeOutOfRange { time } => write!(f, "header time {time} exceeds u32::MAX"),
            Self::InvalidBits => {
                f.write_str("compact bits need 1..=8 ASCII hex digits with an optional 0x prefix")
            }
            Self::NonzeroGenesisParent { parent } => {
                write!(f, "genesis header has nonzero parent {parent}")
            }
            Self::MissingParent => f.write_str("non-genesis header is missing its parent"),
            Self::ZeroParent => f.write_str("non-genesis header has a zero parent"),
            Self::HashMismatch { reported, computed } => {
                write!(
                    f,
                    "header hash mismatch: reported {reported}, computed {computed}"
                )
            }
        }
    }
}

impl core::error::Error for BaseHeaderConversionError {}

impl BlockHeader {
    /// Convert this observation into the 80-byte Dogecoin base header.
    ///
    /// Available with the `consensus` feature. Inspired by Alloy RPC
    /// [`Header::into_consensus`](https://docs.rs/alloy-rpc-types-eth/1.8.3/alloy_rpc_types_eth/struct.Header.html#method.into_consensus),
    /// this borrows the DTO and checks fields rather than unwrapping a stored
    /// consensus header. Conversion allocates nothing and preserves the typed
    /// version, nonce, and hashes, including the AuxPoW version flag.
    ///
    /// `bits` accepts 1..=8 ASCII hex digits (either case), optionally preceded
    /// by a single lowercase `0x`, with no signs or whitespace. It is the raw
    /// compact u32, without target or proof-of-work validation. Height zero
    /// accepts an absent or zero parent; all other heights require a nonzero
    /// parent. The computed [`BaseHeader::block_id`] must match `self.hash`.
    ///
    /// This makes no RPC calls and constructs no AuxPoW proof or complete wire
    /// header. Matching the SHA256d block ID does not establish PoW, AuxPoW
    /// validity, network genesis identity, chain inclusion, or finality. RPC
    /// metadata such as difficulty, chainwork, and confirmations is not checked.
    ///
    /// # Errors
    ///
    /// Returns [`BaseHeaderConversionError`] for timestamp overflow, malformed
    /// compact bits, inconsistent parent presence, or a block ID mismatch.
    pub fn try_to_base_header(&self) -> Result<BaseHeader, BaseHeaderConversionError> {
        let time = u32::try_from(self.time)
            .map_err(|_| BaseHeaderConversionError::TimeOutOfRange { time: self.time })?;
        let bits = parse_bits(&self.bits)?;
        let prev_blockhash = match (self.height, self.previousblockhash) {
            (0, None | Some(BlockHash::ZERO)) => BlockHash::ZERO,
            (0, Some(parent)) => {
                return Err(BaseHeaderConversionError::NonzeroGenesisParent { parent });
            }
            (_, None) => return Err(BaseHeaderConversionError::MissingParent),
            (_, Some(BlockHash::ZERO)) => return Err(BaseHeaderConversionError::ZeroParent),
            (_, Some(parent)) => parent,
        };
        let header = BaseHeader {
            version: self.version,
            prev_blockhash,
            merkle_root: self.merkleroot,
            time,
            bits,
            nonce: self.nonce,
        };
        let computed = header.block_id();
        if computed != self.hash {
            return Err(BaseHeaderConversionError::HashMismatch {
                reported: self.hash,
                computed,
            });
        }
        Ok(header)
    }
}

fn parse_bits(text: &str) -> Result<u32, BaseHeaderConversionError> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    // Bound validation and exclude signs (from_str_radix otherwise accepts '+').
    if !(1..=8).contains(&digits.len()) || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BaseHeaderConversionError::InvalidBits);
    }
    u32::from_str_radix(digits, 16).map_err(|_| BaseHeaderConversionError::InvalidBits)
}

#[cfg(test)]
mod tests;
