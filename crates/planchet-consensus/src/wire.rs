//! Exact signed wire transaction identity, independent of native block admission.
use crate::{
    DecodeError, DecodeLimits, DecodeOptions, TxRef,
    decode::{TxRules, bound, exact},
};
use core::fmt;
use planchet_primitives::{Txid, Wtxid};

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
        Self::decode_exact_with(bytes, DecodeOptions::strict(limits))
    }

    /// Consume exactly one signed wire transaction under `options` and derive
    /// its IDs.
    ///
    /// Under [`crate::DecodePolicy::CoreExact`] this accepts what Core 1.14.9's
    /// network reader accepts with no byte left over, including flags `00`
    /// (no inputs and no outputs) and an empty input list after flags `01`.
    /// Both serialization forms are accepted under every policy; the strict
    /// policy applies [`crate::Strictness::nonempty_lists`] only.
    ///
    /// # Errors
    ///
    /// As [`Self::decode_exact`], plus [`DecodeError::SizeTooLarge`] for a
    /// count above Core's `MAX_SIZE` under the Core-exact policy.
    pub fn decode_exact_with(bytes: &[u8], options: DecodeOptions) -> Result<Self, DecodeError> {
        Ok(ScannedTransaction::decode_exact(bytes, options)?.ids())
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
        let tx = ScannedTransaction::decode_exact(bytes, DecodeOptions::strict(limits))?;
        if tx.tx.is_extended() && !tx.tx.has_witness() {
            return Err(CanonicalTransactionError::SuperfluousWitness);
        }
        Ok(tx.ids())
    }
}

/// The single scan retains only the boundaries and witness presence needed by
/// both identity policies. Hashing happens after each caller's policy check.
struct ScannedTransaction<'a> {
    tx: TxRef<'a>,
}

impl<'a> ScannedTransaction<'a> {
    fn decode_exact(bytes: &'a [u8], options: DecodeOptions) -> Result<Self, DecodeError> {
        bound(
            bytes.len(),
            options.limits.max_tx_bytes,
            "transaction bytes",
        )?;
        let (tx, consumed) =
            TxRef::decode_prefix_rules(bytes, options.limits, TxRules::standalone(options.policy))?;
        exact(consumed, bytes.len())?;
        Ok(Self { tx })
    }

    fn ids(self) -> TransactionIds {
        let txid = self.tx.txid();
        let wtxid = if self.tx.has_witness() {
            self.tx.wtxid()
        } else {
            Wtxid::from_wire_bytes(txid.to_wire_bytes())
        };
        TransactionIds { txid, wtxid }
    }
}
