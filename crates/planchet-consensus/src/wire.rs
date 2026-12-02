//! Exact signed wire transaction identity, independent of native block admission.
use crate::{
    DecodeError, DecodeLimits,
    borrowed::scan_body,
    decode::{Cursor, bound, exact},
};
use core::fmt;
use planchet_primitives::{Txid, Wtxid, sha256d, sha256d_parts};

/// A transaction cannot be decoded as an exact canonical wire serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CanonicalTransactionError {
    /// Wire structure, exact consumption, or an application budget failed.
    Decode(DecodeError),
    /// Marker/flag encoding with only zero-element witness stacks. Core accepts
    /// this input encoding but serves its stripped legacy serialization.
    SuperfluousWitness,
}

impl From<DecodeError> for CanonicalTransactionError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl fmt::Display for CanonicalTransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(error) => write!(f, "invalid transaction encoding: {error}"),
            Self::SuperfluousWitness => {
                f.write_str("superfluous witness encoding with only zero-element stacks")
            }
        }
    }
}

impl core::error::Error for CanonicalTransactionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::SuperfluousWitness => None,
        }
    }
}

/// Identities computed from one complete signed wire transaction.
///
/// This opt-in boundary follows Alloy's
/// [`decode_2718_exact`](https://docs.rs/alloy-eips/2.6.1/alloy_eips/eip2718/trait.Decodable2718.html#method.decode_2718_exact)
/// and [`TxEnvelope::tx_hash`](https://github.com/alloy-rs/alloy/blob/main/crates/consensus/src/transaction/envelope.rs):
/// decode the entire signed envelope before deriving its identity.
/// It supports legacy and marker/flag `00 01` encodings under
/// [Dogecoin Core v1.14.9's wire rules](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/primitives/transaction.h#L178-L254).
/// This does not establish signature validity, native block admissibility,
/// amounts, inclusion, or any other consensus or payment policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionIds {
    /// SHA256d of the original version, input/output body, and locktime,
    /// excluding marker, flag, and witness data.
    pub txid: Txid,
    /// SHA256d of the complete wire bytes when any witness stack has elements.
    /// For legacy or all-zero-element stacks, equals `txid`, as in Core 1.14.9.
    /// A stack containing one empty item counts as witness data.
    pub wtxid: Wtxid,
}

impl TransactionIds {
    /// Consume exactly one signed wire transaction with at least one input,
    /// following Core's accepted input encodings. All-zero-element extended
    /// witness stacks are accepted and normalize `wtxid` to `txid`; Core serves
    /// their stripped legacy bytes. Use [`Self::decode_canonical_exact`] when
    /// authenticating retained bytes that must preserve their encoding.
    ///
    /// Uses O(1) auxiliary space without `std` or `alloc`. Hashing uses the
    /// application crypto provider; the default software provider allocates
    /// nothing. Custom providers control their own allocation behavior.
    /// `max_tx_bytes` includes marker/flag, all witness bytes, and locktime.
    /// Witness item counts and serialized bytes (including all count/length
    /// prefixes) are bounded in aggregate across every input; item lengths are
    /// bounded individually. Scripts and counts use the shared body budgets.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] for missing inputs, unknown flags, noncanonical
    /// CompactSize, truncation, exceeded budgets, or any trailing bytes.
    pub fn decode_exact(bytes: &[u8], limits: DecodeLimits) -> Result<Self, DecodeError> {
        Ok(ScannedTransaction::decode_exact(bytes, limits)?.ids())
    }

    /// Consume exactly one canonical signed wire transaction and derive its IDs.
    ///
    /// Applies the same single structural scan, exact consumption, budgets and
    /// O(1) space contract as [`Self::decode_exact`]. Rejects marker/flag `00 01`
    /// when **every** witness stack has zero elements: Core accepts that input
    /// but serves stripped legacy bytes with the same ID pair. A stack containing
    /// one zero-length item is accepted. Canonicality is checked from scan
    /// metadata before hashing; successful decoding uses the same hash rounds.
    ///
    /// Useful for strict downstream consumers, including retained RPC bytes.
    /// This checks serialization, not signatures or chain validity.
    ///
    /// # Errors
    ///
    /// Returns [`CanonicalTransactionError::Decode`] preserving any structural,
    /// trailing-byte or budget error and its source, or
    /// [`CanonicalTransactionError::SuperfluousWitness`] for all-empty extended
    /// witness encoding after otherwise successful exact decoding.
    pub fn decode_canonical_exact(
        bytes: &[u8],
        limits: DecodeLimits,
    ) -> Result<Self, CanonicalTransactionError> {
        let tx = ScannedTransaction::decode_exact(bytes, limits)?;
        if tx.extended && !tx.has_witness {
            return Err(CanonicalTransactionError::SuperfluousWitness);
        }
        Ok(tx.ids())
    }
}

/// The single scan retains only the boundaries and witness presence needed by
/// both identity policies. Hashing happens after each caller's policy check.
struct ScannedTransaction<'a> {
    bytes: &'a [u8],
    body_start: usize,
    outputs_end: usize,
    lock_time_start: usize,
    extended: bool,
    has_witness: bool,
}

impl<'a> ScannedTransaction<'a> {
    fn decode_exact(bytes: &'a [u8], limits: DecodeLimits) -> Result<Self, DecodeError> {
        bound(bytes.len(), limits.max_tx_bytes, "transaction bytes")?;
        let mut c = Cursor::new(bytes, limits.max_tx_bytes, "transaction bytes");
        c.take(4)?;
        let mut body_start = c.pos;
        let mut count = c.count(limits.max_inputs, "transaction inputs")?;
        let extended = count == 0;
        if extended {
            let flags = c.take(1)?[0];
            if flags == 0 {
                return Err(DecodeError::MissingInputs);
            }
            if flags != 1 {
                return Err(DecodeError::UnknownWitnessFlags { flags });
            }
            body_start = c.pos;
            count = c.count(limits.max_inputs, "transaction inputs")?;
            if count == 0 {
                return Err(DecodeError::MissingInputs);
            }
        }
        let layout = scan_body(&mut c, count, limits)?;
        let witness_start = c.pos;
        let mut total_items = 0usize;
        if extended {
            c.possible(count, 1)?;
            for _ in 0..count {
                let items = c.count(limits.max_witness_items, "transaction witness items")?;
                total_items = total_items
                    .checked_add(items)
                    .ok_or(DecodeError::LengthOverflow { offset: c.pos })?;
                bound(
                    total_items,
                    limits.max_witness_items,
                    "transaction witness items",
                )?;
                bound(
                    c.pos - witness_start,
                    limits.max_witness_bytes,
                    "transaction witness bytes",
                )?;
                c.possible(items, 1)?;
                for _ in 0..items {
                    let len = c.count(
                        limits.max_witness_item_bytes,
                        "transaction witness item bytes",
                    )?;
                    let total = (c.pos - witness_start)
                        .checked_add(len)
                        .ok_or(DecodeError::LengthOverflow { offset: c.pos })?;
                    bound(total, limits.max_witness_bytes, "transaction witness bytes")?;
                    c.take(len)?;
                }
            }
        }
        let lock_time_start = c.pos;
        c.take(4)?;
        exact(c.pos, bytes.len())?;
        Ok(Self {
            bytes,
            body_start,
            outputs_end: layout.outputs_end,
            lock_time_start,
            extended,
            has_witness: total_items > 0,
        })
    }

    fn ids(self) -> TransactionIds {
        let txid = if self.extended {
            Txid::from_wire_bytes(sha256d_parts(&[
                &self.bytes[..4],
                &self.bytes[self.body_start..self.outputs_end],
                &self.bytes[self.lock_time_start..],
            ]))
        } else {
            Txid::from_legacy_bytes(self.bytes)
        };
        let wtxid = Wtxid::from_wire_bytes(if self.has_witness {
            sha256d(self.bytes)
        } else {
            txid.to_wire_bytes()
        });
        TransactionIds { txid, wtxid }
    }
}
