//! The transaction scan shared by every policy, in plain index arithmetic.
//!
//! The scan returns offsets only. Borrowed views, iterators and hashing read
//! these offsets outside this module. The code avoids closures, iterator
//! adapters and trait objects, so that a translation such as Aeneas can model
//! it. Its error results equal those of `decode::Cursor` for the same reads.
//!
//! With [`TxRules::core_sizes`] and no other rule, the scan accepts exactly
//! what Dogecoin Core 1.14.9's `UnserializeTransaction` reads from a stream
//! that allows the extended form, and consumes the same bytes. Each other
//! rule only rejects more.
use crate::{
    DecodeError, DecodeLimits,
    borrowed::Layout,
    decode::{MAX_SIZE, TxRules},
};

/// A bounded reader over `bytes[..]`, with a byte budget like `Cursor`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    pub bytes: &'a [u8],
    pub pos: usize,
    pub limit: usize,
    pub resource: &'static str,
    /// Reject counts above `MAX_SIZE` before the budget, as Core does.
    pub core_sizes: bool,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], limit: usize, resource: &'static str, core_sizes: bool) -> Self {
        Self {
            bytes,
            pos: 0,
            limit,
            resource,
            core_sizes,
        }
    }

    /// Advance over `n` bytes and return their start.
    pub fn skip(&mut self, n: usize) -> Result<usize, DecodeError> {
        let start = self.pos;
        let end = match start.checked_add(n) {
            Some(end) => end,
            None => return Err(DecodeError::LengthOverflow { offset: start }),
        };
        if end > self.limit {
            return Err(DecodeError::LimitExceeded {
                resource: self.resource,
                limit: self.limit,
            });
        }
        if end > self.bytes.len() {
            return Err(DecodeError::UnexpectedEof { offset: start });
        }
        self.pos = end;
        Ok(start)
    }

    /// Read one byte.
    pub fn byte(&mut self) -> Result<u8, DecodeError> {
        let start = self.skip(1)?;
        Ok(self.bytes[start])
    }

    /// The byte at the position, without a budget test or advance.
    pub fn peek(&self) -> Option<u8> {
        if self.pos < self.bytes.len() {
            Some(self.bytes[self.pos])
        } else {
            None
        }
    }

    /// Read a shortest-form CompactSize count and bound it by `limit`.
    pub fn count(&mut self, limit: usize, resource: &'static str) -> Result<usize, DecodeError> {
        let start = self.pos;
        if start >= self.bytes.len() {
            return Err(DecodeError::UnexpectedEof { offset: start });
        }
        let tag = self.bytes[start];
        let size = if tag == 0xfd {
            3
        } else if tag == 0xfe {
            5
        } else if tag == 0xff {
            9
        } else {
            1
        };
        if self.bytes.len() - start < size {
            return Err(DecodeError::UnexpectedEof { offset: start + 1 });
        }
        let mut value: u64 = if size == 1 { tag as u64 } else { 0 };
        let mut i = 1;
        while i < size {
            value |= (self.bytes[start + i] as u64) << (8 * (i - 1));
            i += 1;
        }
        if (tag == 0xfd && value < 0xfd)
            || (tag == 0xfe && value <= 0xffff)
            || (tag == 0xff && value <= 0xffff_ffff)
        {
            return Err(DecodeError::NonMinimalCompactSize { offset: start });
        }
        self.skip(size)?;
        let value = match usize::try_from(value) {
            Ok(value) => value,
            Err(_) => return Err(DecodeError::LengthOverflow { offset: start }),
        };
        if self.core_sizes && value > MAX_SIZE {
            return Err(DecodeError::SizeTooLarge { offset: start });
        }
        if value > limit {
            return Err(DecodeError::LimitExceeded { resource, limit });
        }
        Ok(value)
    }

    /// Preflight a list's minimum wire size, so a hostile count fails early.
    /// Every list that fails here would fail on its last element.
    pub fn possible(&self, count: usize, minimum: usize) -> Result<(), DecodeError> {
        let end = if self.bytes.len() < self.limit {
            self.bytes.len()
        } else {
            self.limit
        };
        let remaining = end.saturating_sub(self.pos);
        if count > remaining / minimum {
            Err(DecodeError::UnexpectedEof { offset: self.pos })
        } else {
            Ok(())
        }
    }
}

/// The offsets of one transaction, in either serialization form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxLayout {
    /// Inputs, outputs and locktime, as in the legacy form.
    pub body: Layout,
    /// Start of the input count of the stripped body: 4, or 6 after
    /// marker and flags.
    pub body_start: usize,
    /// Marker and flags `00 01` are present.
    pub extended: bool,
    /// Witness elements across every input; nonzero is Core's `HasWitness`.
    pub witness_items: usize,
    /// Bytes consumed.
    pub end: usize,
}

/// Scan one transaction prefix of `bytes`.
///
/// After an empty input list, Core reads a flags byte. Flags 0 end the
/// lists: the transaction has no inputs and no outputs. Other flags are
/// followed by the inputs and the outputs, then by one witness stack for each
/// input if bit 0 is set. Flags other than 1 then fail the read, before the
/// lock time. The scan reads in the same order, so it reports the same first
/// error.
pub(crate) fn scan_transaction(
    bytes: &[u8],
    limits: DecodeLimits,
    rules: TxRules,
) -> Result<TxLayout, DecodeError> {
    let mut r = Reader::new(
        bytes,
        limits.max_tx_bytes,
        "transaction bytes",
        rules.core_sizes,
    );
    r.skip(4)?;
    let mut body_start = r.pos;
    let mut input_count = r.count(limits.max_inputs, "transaction inputs")?;
    let mut extended = false;
    let mut flags = 0u8;
    if input_count == 0 {
        if rules.legacy_only {
            if r.peek() == Some(1) {
                return Err(DecodeError::WitnessNotAllowed);
            }
            if rules.nonempty_inputs {
                return Err(DecodeError::MissingInputs);
            }
        }
        flags = r.byte()?;
        if flags == 0 {
            if rules.nonempty_inputs {
                return Err(DecodeError::MissingInputs);
            }
            // No inputs and no outputs: the stripped form is these bytes.
            let empty = r.pos;
            let lock_time_start = r.pos;
            r.skip(4)?;
            return Ok(TxLayout {
                body: Layout {
                    inputs_start: empty,
                    inputs_end: empty,
                    input_count: 0,
                    outputs_start: empty,
                    outputs_end: empty,
                    output_count: 0,
                    lock_time_start,
                },
                body_start,
                extended: false,
                witness_items: 0,
                end: r.pos,
            });
        }
        if rules.legacy_only {
            if flags != 1 {
                return Err(DecodeError::UnknownWitnessFlags { flags });
            }
            return Err(DecodeError::WitnessNotAllowed);
        }
        extended = true;
        body_start = r.pos;
        input_count = r.count(limits.max_inputs, "transaction inputs")?;
        if input_count == 0 && rules.nonempty_inputs {
            return Err(DecodeError::MissingInputs);
        }
    }
    let mut body = scan_lists(&mut r, input_count, limits)?;
    let mut witness_items = 0usize;
    if flags & 1 == 1 {
        witness_items = scan_witness(&mut r, input_count, limits)?;
    }
    if flags > 1 {
        return Err(DecodeError::UnknownWitnessFlags { flags });
    }
    body.lock_time_start = r.pos;
    r.skip(4)?;
    Ok(TxLayout {
        body,
        body_start,
        extended,
        witness_items,
        end: r.pos,
    })
}

/// The inputs after their count, then the outputs with their count.
fn scan_lists(
    r: &mut Reader<'_>,
    input_count: usize,
    limits: DecodeLimits,
) -> Result<Layout, DecodeError> {
    // Each list is read element by element, as Core reads it, so the first
    // field error comes first. Every element consumes at least one byte, so
    // a large count stops at the end of the bytes.
    let inputs_start = r.pos;
    let mut i = 0;
    while i < input_count {
        r.skip(36)?;
        let len = r.count(limits.max_script_bytes, "input script bytes")?;
        r.skip(len)?;
        r.skip(4)?;
        i += 1;
    }
    let inputs_end = r.pos;
    let output_count = r.count(limits.max_outputs, "transaction outputs")?;
    let outputs_start = r.pos;
    let mut o = 0;
    while o < output_count {
        r.skip(8)?;
        let len = r.count(limits.max_script_bytes, "output script bytes")?;
        r.skip(len)?;
        o += 1;
    }
    Ok(Layout {
        inputs_start,
        inputs_end,
        input_count,
        outputs_start,
        outputs_end: r.pos,
        output_count,
        lock_time_start: r.pos,
    })
}

/// One witness stack for each input. Returns the total element count.
fn scan_witness(
    r: &mut Reader<'_>,
    input_count: usize,
    limits: DecodeLimits,
) -> Result<usize, DecodeError> {
    let witness_start = r.pos;
    let mut total_items = 0usize;
    // Each count and item read takes at least one byte or fails, so the
    // loops are bounded by the input.
    let mut i = 0;
    while i < input_count {
        let items = r.count(limits.max_witness_items, "transaction witness items")?;
        total_items = match total_items.checked_add(items) {
            Some(total) => total,
            None => return Err(DecodeError::LengthOverflow { offset: r.pos }),
        };
        if total_items > limits.max_witness_items {
            return Err(DecodeError::LimitExceeded {
                resource: "transaction witness items",
                limit: limits.max_witness_items,
            });
        }
        if r.pos - witness_start > limits.max_witness_bytes {
            return Err(DecodeError::LimitExceeded {
                resource: "transaction witness bytes",
                limit: limits.max_witness_bytes,
            });
        }
        let mut j = 0;
        while j < items {
            let len = r.count(
                limits.max_witness_item_bytes,
                "transaction witness item bytes",
            )?;
            let total = match (r.pos - witness_start).checked_add(len) {
                Some(total) => total,
                None => return Err(DecodeError::LengthOverflow { offset: r.pos }),
            };
            if total > limits.max_witness_bytes {
                return Err(DecodeError::LimitExceeded {
                    resource: "transaction witness bytes",
                    limit: limits.max_witness_bytes,
                });
            }
            r.skip(len)?;
            j += 1;
        }
        i += 1;
    }
    Ok(total_items)
}
