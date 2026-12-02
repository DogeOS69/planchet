//! Opt-in validation of retained RPC transaction bytes.
use alloc::vec::Vec;
use core::fmt;
use planchet_consensus::{CanonicalTransactionError, DecodeError, DecodeLimits, TransactionIds};
use planchet_primitives::{Txid, Wtxid};

use crate::BlockTransaction;

/// Retained transaction hex is malformed, noncanonical, or inconsistent with its IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransactionBytesError {
    /// Expected unprefixed ASCII hex pairs, with no whitespace.
    InvalidHex,
    /// The wire transaction is malformed or exceeds an application budget.
    Decode(DecodeError),
    /// Core would normalize this accepted input encoding before serving it.
    NonCanonical(CanonicalTransactionError),
    TxidMismatch {
        reported: Txid,
        computed: Txid,
    },
    WtxidMismatch {
        reported: Wtxid,
        computed: Wtxid,
    },
}

impl fmt::Display for TransactionBytesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex => f.write_str("transaction needs unprefixed ASCII hex pairs"),
            Self::Decode(error) => write!(f, "invalid transaction bytes: {error}"),
            Self::NonCanonical(error) => write!(f, "noncanonical transaction bytes: {error}"),
            Self::TxidMismatch { reported, computed } => {
                write!(
                    f,
                    "transaction txid mismatch: reported {reported}, computed {computed}"
                )
            }
            Self::WtxidMismatch { reported, computed } => {
                write!(
                    f,
                    "transaction witness hash mismatch: reported {reported}, computed {computed}"
                )
            }
        }
    }
}

impl core::error::Error for TransactionBytesError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::NonCanonical(error) => Some(error),
            _ => None,
        }
    }
}

impl BlockTransaction {
    /// Validate retained signed wire bytes and both reported transaction hashes.
    ///
    /// Available with `consensus`. Returns `None` if `hex` is absent. Otherwise,
    /// decodes strict unprefixed ASCII hex pairs (either case), checking the
    /// decoded length against `max_tx_bytes` before allocating the byte vector.
    /// [`TransactionIds::decode_canonical_exact`] rejects suffixes and applies
    /// all wire budgets. Its `txid` must match `self.txid`, and its `wtxid` must
    /// match Core's `self.hash`. Rejects all-zero-element extended witness stacks:
    /// Core accepts that input encoding but serves stripped legacy bytes with
    /// the same ID pair. A stack containing one zero-length item is accepted.
    /// Success returns the original canonical bytes without normalization.
    ///
    /// Makes no RPC calls or reconstruction. This verifies wire identity only,
    /// not signatures, native block admission, inclusion, or other DTO fields
    /// such as `vin`, `vout`, `size`, or `version`.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBytesError`] for malformed hex, wire decoding or
    /// budget failure, noncanonical encoding, or a mismatch in either hash.
    pub fn verified_bytes(
        &self,
        limits: DecodeLimits,
    ) -> Result<Option<Vec<u8>>, TransactionBytesError> {
        let Some(hex) = &self.hex else {
            return Ok(None);
        };
        verified_bytes(hex, self.txid, Some(self.hash), limits).map(Some)
    }
}

impl crate::wallet::WalletTransaction {
    /// Validate Core's returned canonical serialization against `txid`.
    ///
    /// Available with `consensus`. Uses the same strict hex, canonical wire and
    /// resource checks as [`BlockTransaction::verified_bytes`]. `gettransaction`
    /// does not report a witness hash, so only the non-witness txid is compared.
    /// Returns the exact reported bytes without normalization, including when
    /// Core's RPCSerializationFlags stripped witness (`-rpcserialversion=0`).
    /// This establishes wire identity, not complete original witness data,
    /// signatures, wallet metadata or active-chain inclusion.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBytesError`] for malformed hex, wire/budget failure,
    /// noncanonical encoding or a txid mismatch.
    pub fn verified_bytes(&self, limits: DecodeLimits) -> Result<Vec<u8>, TransactionBytesError> {
        verified_bytes(&self.hex, self.txid, None, limits)
    }
}

fn verified_bytes(
    hex: &str,
    txid: Txid,
    wtxid: Option<Wtxid>,
    limits: DecodeLimits,
) -> Result<Vec<u8>, TransactionBytesError> {
    if hex.len() % 2 != 0 {
        return Err(TransactionBytesError::InvalidHex);
    }
    if hex.len() / 2 > limits.max_tx_bytes {
        return Err(TransactionBytesError::Decode(DecodeError::LimitExceeded {
            resource: "transaction bytes",
            limit: limits.max_tx_bytes,
        }));
    }
    let bytes = base16ct::mixed::decode_vec(hex).map_err(|_| TransactionBytesError::InvalidHex)?;
    let ids =
        TransactionIds::decode_canonical_exact(&bytes, limits).map_err(|error| match error {
            CanonicalTransactionError::Decode(error) => TransactionBytesError::Decode(error),
            error => TransactionBytesError::NonCanonical(error),
        })?;
    if ids.txid != txid {
        return Err(TransactionBytesError::TxidMismatch {
            reported: txid,
            computed: ids.txid,
        });
    }
    if let Some(wtxid) = wtxid
        && ids.wtxid != wtxid
    {
        return Err(TransactionBytesError::WtxidMismatch {
            reported: wtxid,
            computed: ids.wtxid,
        });
    }
    Ok(bytes)
}
