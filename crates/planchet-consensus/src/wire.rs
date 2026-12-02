//! Exact signed wire transaction identity, independent of native block admission.
use crate::{
    DecodeError, DecodeLimits,
    borrowed::scan_body,
    decode::{Cursor, bound, exact},
};
use planchet_primitives::{Txid, Wtxid, sha256d, sha256d_parts};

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
    /// Consume exactly one signed wire transaction with at least one input.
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
        let txid = if extended {
            Txid::from_wire_bytes(sha256d_parts(&[
                &bytes[..4],
                &bytes[body_start..layout.outputs_end],
                &bytes[lock_time_start..],
            ]))
        } else {
            Txid::from_legacy_bytes(bytes)
        };
        let wtxid = Wtxid::from_wire_bytes(if total_items > 0 {
            sha256d(bytes)
        } else {
            txid.to_wire_bytes()
        });
        Ok(Self { txid, wtxid })
    }
}
