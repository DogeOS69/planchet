//! Opt-in validation of retained RPC transaction bytes.
use alloc::vec::Vec;
use core::fmt;
use planchet_consensus::{DecodeError, DecodeLimits, TransactionIds};
use planchet_primitives::{Txid, Wtxid};

use crate::BlockTransaction;

/// Retained transaction hex is malformed or inconsistent with its reported IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransactionBytesError {
    /// Expected unprefixed ASCII hex pairs, with no whitespace.
    InvalidHex,
    /// The wire transaction is malformed or exceeds an application budget.
    Decode(DecodeError),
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
    /// [`TransactionIds::decode_exact`] rejects suffixes and applies all wire
    /// budgets. Its `txid` must match `self.txid`, and its `wtxid` must match
    /// Core's `self.hash`. The returned bytes preserve the original encoding,
    /// including Core 1.14.9's accepted all-empty witness stacks.
    ///
    /// Makes no RPC calls or reconstruction. This verifies wire identity only,
    /// not signatures, native block admission, inclusion, or other DTO fields
    /// such as `vin`, `vout`, `size`, or `version`.
    ///
    /// # Errors
    ///
    /// Returns [`TransactionBytesError`] for malformed hex, wire decoding or
    /// budget failure, or a mismatch in either reported hash.
    pub fn verified_bytes(
        &self,
        limits: DecodeLimits,
    ) -> Result<Option<Vec<u8>>, TransactionBytesError> {
        let Some(hex) = &self.hex else {
            return Ok(None);
        };
        if hex.len() % 2 != 0 {
            return Err(TransactionBytesError::InvalidHex);
        }
        if hex.len() / 2 > limits.max_tx_bytes {
            return Err(TransactionBytesError::Decode(DecodeError::LimitExceeded {
                resource: "transaction bytes",
                limit: limits.max_tx_bytes,
            }));
        }
        let bytes =
            base16ct::mixed::decode_vec(hex).map_err(|_| TransactionBytesError::InvalidHex)?;
        let ids =
            TransactionIds::decode_exact(&bytes, limits).map_err(TransactionBytesError::Decode)?;
        if ids.txid != self.txid {
            return Err(TransactionBytesError::TxidMismatch {
                reported: self.txid,
                computed: ids.txid,
            });
        }
        if ids.wtxid != self.hash {
            return Err(TransactionBytesError::WtxidMismatch {
                reported: self.hash,
                computed: ids.wtxid,
            });
        }
        Ok(Some(bytes))
    }
}
