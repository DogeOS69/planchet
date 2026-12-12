//! Validated transaction views; script ranges are relative to transaction bytes.
use crate::{
    DecodeError, DecodeLimits, DecodeOptions,
    decode::{Cursor, TxRules, bound, exact},
    scan::{TxLayout, scan_transaction},
};
use core::{iter::FusedIterator, ops::Range};
use planchet_primitives::{Txid, Wtxid, sha256d, sha256d_parts};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxRef<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) layout: TxLayout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub inputs_start: usize,
    pub inputs_end: usize,
    pub input_count: usize,
    pub outputs_start: usize,
    pub outputs_end: usize,
    pub output_count: usize,
    pub lock_time_start: usize,
}

impl<'a> TxRef<'a> {
    /// Decode exactly one block transaction under the strict policy.
    /// Equals [`Self::decode_exact_with`] with [`DecodeOptions::strict`].
    pub fn decode_exact(bytes: &'a [u8], limits: DecodeLimits) -> Result<Self, DecodeError> {
        Self::decode_exact_with(bytes, DecodeOptions::strict(limits))
    }
    /// Decode exactly one block transaction under `options`.
    ///
    /// Under [`crate::DecodePolicy::CoreExact`] this accepts what Core 1.14.9's
    /// network reader accepts with no byte left over, including the extended
    /// form with witness stacks and a transaction with no inputs. Under
    /// [`crate::DecodePolicy::Strict`] the fields of [`crate::Strictness`] restrict it.
    pub fn decode_exact_with(bytes: &'a [u8], options: DecodeOptions) -> Result<Self, DecodeError> {
        bound(
            bytes.len(),
            options.limits.max_tx_bytes,
            "transaction bytes",
        )?;
        let (tx, consumed) = Self::decode_prefix_with(bytes, options)?;
        exact(consumed, bytes.len())?;
        Ok(tx)
    }
    /// Decode an explicitly legacy/non-witness unsigned transaction (for PSBT).
    /// Unlike native block decoding, permits zero inputs. After an empty vin,
    /// the next byte is an output count, never a witness flag. This method
    /// checks wire structure, not PSBT's separate empty-scriptSig requirement.
    /// It reads this base format under every policy.
    pub fn decode_unsigned_exact(
        bytes: &'a [u8],
        limits: DecodeLimits,
    ) -> Result<Self, DecodeError> {
        bound(bytes.len(), limits.max_tx_bytes, "transaction bytes")?;
        let mut c = Cursor::new(bytes, limits.max_tx_bytes, "transaction bytes");
        c.take(4)?;
        let count = c.count(limits.max_inputs, "transaction inputs")?;
        let mut body = scan_body(&mut c, count, limits)?;
        body.lock_time_start = c.pos;
        c.take(4)?;
        exact(c.pos, bytes.len())?;
        Ok(Self {
            bytes,
            layout: TxLayout {
                body,
                body_start: 4,
                extended: false,
                witness_items: 0,
                end: c.pos,
            },
        })
    }
    /// Decode one block transaction prefix under the strict policy.
    pub fn decode_prefix(
        bytes: &'a [u8],
        limits: DecodeLimits,
    ) -> Result<(Self, usize), DecodeError> {
        Self::decode_prefix_with(bytes, DecodeOptions::strict(limits))
    }
    /// Decode one block transaction prefix under `options`, returning the
    /// consumed length. The budgets bound the consumed transaction only.
    pub fn decode_prefix_with(
        bytes: &'a [u8],
        options: DecodeOptions,
    ) -> Result<(Self, usize), DecodeError> {
        Self::decode_prefix_rules(bytes, options.limits, TxRules::block(options.policy))
    }
    pub(crate) fn decode_prefix_rules(
        bytes: &'a [u8],
        limits: DecodeLimits,
        rules: TxRules,
    ) -> Result<(Self, usize), DecodeError> {
        let layout = scan_transaction(bytes, limits, rules)?;
        Ok((
            Self {
                bytes: &bytes[..layout.end],
                layout,
            },
            layout.end,
        ))
    }
    /// The complete wire bytes, in the form they were decoded.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn version(&self) -> i32 {
        self.version_bits() as i32
    }
    pub fn version_bits(&self) -> u32 {
        u32::from_le_bytes(self.bytes[..4].try_into().expect("validated version"))
    }
    pub fn lock_time(&self) -> u32 {
        u32::from_le_bytes(
            self.bytes[self.layout.body.lock_time_start..][..4]
                .try_into()
                .expect("validated locktime"),
        )
    }
    pub fn input_count(&self) -> usize {
        self.layout.body.input_count
    }
    pub fn output_count(&self) -> usize {
        self.layout.body.output_count
    }
    pub fn inputs(&self) -> Inputs<'a> {
        inputs(self.bytes, self.layout.body)
    }
    pub fn outputs(&self) -> Outputs<'a> {
        outputs(self.bytes, self.layout.body)
    }
    /// Whether the bytes use the extended form (marker and flags `00 01`).
    pub fn is_extended(&self) -> bool {
        self.layout.extended
    }
    /// Whether any input has a nonempty witness stack: Core's `HasWitness`.
    pub fn has_witness(&self) -> bool {
        self.layout.witness_items > 0
    }
    /// The witness stack of each input, in input order: Core's
    /// `CTxIn::scriptWitness`. Each stack yields its items, bottom first. A
    /// transaction in the legacy form has an empty stack for every input.
    pub fn witnesses(&self) -> Witnesses<'a> {
        let (start, end) = if self.layout.extended {
            (
                self.layout.body.outputs_end,
                self.layout.body.lock_time_start,
            )
        } else {
            (
                self.layout.body.lock_time_start,
                self.layout.body.lock_time_start,
            )
        };
        let mut cursor = Cursor::new(self.bytes, end, "validated witness");
        cursor.pos = start;
        Witnesses {
            cursor,
            extended: self.layout.extended,
            remaining: self.layout.body.input_count,
        }
    }
    /// Length of the stripped serialization (Core's size without witness).
    pub fn stripped_len(&self) -> usize {
        if self.layout.extended {
            4 + (self.layout.body.outputs_end - self.layout.body_start)
                + (self.bytes.len() - self.layout.body.lock_time_start)
        } else {
            self.bytes.len()
        }
    }
    /// Hash the stripped serialization, as Core's `CTransaction::GetHash`.
    /// For the legacy form these are the complete wire bytes.
    pub fn txid(&self) -> Txid {
        if !self.layout.extended {
            return Txid::from_legacy_bytes(self.bytes);
        }
        Txid::from_wire_bytes(sha256d_parts(&[
            &self.bytes[..4],
            &self.bytes[self.layout.body_start..self.layout.body.outputs_end],
            &self.bytes[self.layout.body.lock_time_start..],
        ]))
    }
    /// Hash the complete wire bytes when [`Self::has_witness`], else the txid,
    /// as Core's `CTransaction::GetWitnessHash`.
    pub fn wtxid(&self) -> Wtxid {
        if self.has_witness() {
            Wtxid::from_wire_bytes(sha256d(self.bytes))
        } else {
            Wtxid::from_wire_bytes(self.txid().to_wire_bytes())
        }
    }
    pub fn is_coinbase(&self) -> bool {
        self.input_count() == 1
            && self
                .inputs()
                .next()
                .is_some_and(|input| input.is_coinbase())
    }
}

pub(crate) fn scan_body(
    c: &mut Cursor<'_>,
    input_count: usize,
    limits: DecodeLimits,
) -> Result<Layout, DecodeError> {
    // Read element by element, as Core reads each list, so the first field
    // error comes first.
    let inputs_start = c.pos;
    for _ in 0..input_count {
        c.take(36)?;
        let len = c.count(limits.max_script_bytes, "input script bytes")?;
        c.take(len)?;
        c.take(4)?;
    }
    let inputs_end = c.pos;
    let output_count = c.count(limits.max_outputs, "transaction outputs")?;
    let outputs_start = c.pos;
    for _ in 0..output_count {
        c.take(8)?;
        let len = c.count(limits.max_script_bytes, "output script bytes")?;
        c.take(len)?;
    }
    Ok(Layout {
        inputs_start,
        inputs_end,
        input_count,
        outputs_start,
        outputs_end: c.pos,
        output_count,
        lock_time_start: c.pos,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInRef<'a> {
    bytes: &'a [u8],
    script: &'a [u8],
    script_range: Range<usize>,
}
impl<'a> TxInRef<'a> {
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn previous_txid(&self) -> Txid {
        Txid::from_wire_bytes(self.bytes[..32].try_into().expect("validated outpoint"))
    }
    pub fn vout(&self) -> u32 {
        u32::from_le_bytes(self.bytes[32..36].try_into().expect("validated vout"))
    }
    pub fn sequence(&self) -> u32 {
        u32::from_le_bytes(
            self.bytes[self.bytes.len() - 4..]
                .try_into()
                .expect("validated sequence"),
        )
    }
    pub fn script_sig(&self) -> &'a [u8] {
        self.script
    }
    pub fn script_sig_range(&self) -> Range<usize> {
        self.script_range.clone()
    }
    pub fn is_coinbase(&self) -> bool {
        self.bytes[..32] == [0; 32] && self.vout() == u32::MAX
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutRef<'a> {
    bytes: &'a [u8],
    script: &'a [u8],
    script_range: Range<usize>,
}
impl<'a> TxOutRef<'a> {
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Raw output value bits. Decoding does not enforce nonnegative/MAX_MONEY.
    pub fn value(&self) -> u64 {
        u64::from_le_bytes(self.value_wire_bytes())
    }
    pub fn value_wire_bytes(&self) -> [u8; 8] {
        self.bytes[..8].try_into().expect("validated value")
    }
    pub fn script_pubkey(&self) -> &'a [u8] {
        self.script
    }
    pub fn script_pubkey_range(&self) -> Range<usize> {
        self.script_range.clone()
    }
}

#[derive(Clone, Debug)]
pub struct Inputs<'a> {
    cursor: Cursor<'a>,
    remaining: usize,
}
pub(crate) fn inputs(bytes: &[u8], layout: Layout) -> Inputs<'_> {
    let mut cursor = Cursor::new(bytes, layout.inputs_end, "validated inputs");
    cursor.pos = layout.inputs_start;
    Inputs {
        cursor,
        remaining: layout.input_count,
    }
}
impl<'a> Iterator for Inputs<'a> {
    type Item = TxInRef<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let c = &mut self.cursor;
        let start = c.pos;
        c.take(36).expect("validated input");
        let len = c
            .count(usize::MAX, "validated script")
            .expect("validated script length");
        let script_start = c.pos;
        let script = c.take(len).expect("validated script");
        let script_range = script_start..c.pos;
        c.take(4).expect("validated sequence");
        self.remaining -= 1;
        Some(TxInRef {
            bytes: &c.bytes[start..c.pos],
            script,
            script_range,
        })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Inputs<'_> {}
impl FusedIterator for Inputs<'_> {}

#[derive(Clone, Debug)]
pub struct Outputs<'a> {
    cursor: Cursor<'a>,
    remaining: usize,
}
pub(crate) fn outputs(bytes: &[u8], layout: Layout) -> Outputs<'_> {
    let mut cursor = Cursor::new(bytes, layout.outputs_end, "validated outputs");
    cursor.pos = layout.outputs_start;
    Outputs {
        cursor,
        remaining: layout.output_count,
    }
}
impl<'a> Iterator for Outputs<'a> {
    type Item = TxOutRef<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let c = &mut self.cursor;
        let start = c.pos;
        c.take(8).expect("validated output");
        let len = c
            .count(usize::MAX, "validated script")
            .expect("validated script length");
        let script_start = c.pos;
        let script = c.take(len).expect("validated script");
        let script_range = script_start..c.pos;
        self.remaining -= 1;
        Some(TxOutRef {
            bytes: &c.bytes[start..c.pos],
            script,
            script_range,
        })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Outputs<'_> {}
impl FusedIterator for Outputs<'_> {}

/// The witness stacks of a transaction, one for each input, from
/// [`TxRef::witnesses`].
#[derive(Clone, Debug)]
pub struct Witnesses<'a> {
    cursor: Cursor<'a>,
    extended: bool,
    remaining: usize,
}
impl<'a> Iterator for Witnesses<'a> {
    type Item = Witness<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        if !self.extended {
            return Some(Witness {
                cursor: self.cursor,
                remaining: 0,
            });
        }
        let c = &mut self.cursor;
        let items = c
            .count(usize::MAX, "validated witness items")
            .expect("validated witness item count");
        let stack = Witness {
            cursor: *c,
            remaining: items,
        };
        for _ in 0..items {
            let len = c
                .count(usize::MAX, "validated witness item")
                .expect("validated witness item length");
            c.take(len).expect("validated witness item");
        }
        Some(stack)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Witnesses<'_> {}
impl FusedIterator for Witnesses<'_> {}

/// The witness stack of one input: its items, bottom first.
#[derive(Clone, Debug)]
pub struct Witness<'a> {
    cursor: Cursor<'a>,
    remaining: usize,
}
impl<'a> Iterator for Witness<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let c = &mut self.cursor;
        let len = c
            .count(usize::MAX, "validated witness item")
            .expect("validated witness item length");
        Some(c.take(len).expect("validated witness item"))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Witness<'_> {}
impl FusedIterator for Witness<'_> {}
