//! Core-compatible legacy SignatureHash. No Script VM is implied by this API.
use crate::{
    TxRef,
    transaction::{Transaction, encode_compact_size},
};
use alloc::vec::Vec;
use core::fmt;
use planchet_primitives::{OutPoint, Sighash, sha256d};

/// Defined legacy modes accepted for new signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SighashType {
    All = 1,
    None = 2,
    Single = 3,
    AllAnyoneCanPay = 0x81,
    NoneAnyoneCanPay = 0x82,
    SingleAnyoneCanPay = 0x83,
}

impl SighashType {
    pub fn from_u32(value: u32) -> Result<Self, SighashError> {
        match value {
            1 => Ok(Self::All),
            2 => Ok(Self::None),
            3 => Ok(Self::Single),
            0x81 => Ok(Self::AllAnyoneCanPay),
            0x82 => Ok(Self::NoneAnyoneCanPay),
            0x83 => Ok(Self::SingleAnyoneCanPay),
            _ => Err(SighashError::UndefinedMode),
        }
    }
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
    pub const fn anyone_can_pay(self) -> bool {
        self.to_u32() & 0x80 != 0
    }
    pub const fn is_single(self) -> bool {
        self.to_u32() & 0x1f == 3
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SighashError {
    InputIndex,
    SingleWithoutOutput,
    UndefinedMode,
}
impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl core::error::Error for SighashError {}

/// Borrowing legacy signing fields from an already-decoded transaction.
///
/// Available with `alloc`. Like Alloy consensus's `SignableTransaction`, this
/// provides a default [`Self::signature_hash`], adapted to Dogecoin's input
/// index, caller-supplied scriptCode, six typed modes and SHA256d. External
/// transaction types can implement this through a local newtype without
/// serializing/reparsing or cloning scriptSigs, witnesses or output scripts.
/// This API uses static dispatch.
///
/// Implementors must expose the complete inputs and outputs in transaction
/// order, with exact iterator lengths. Fields, order and counts must remain
/// stable for the duration of a signing call. Incorrect counts, order or fields
/// are implementor logic errors; a computed digest then cannot be relied on.
/// Input indices refer to the full original input vector before any
/// ANYONECANPAY filtering; implementors must not prefilter inputs.
/// Iterators may be consumed only partially: ANYONECANPAY stops after the
/// selected input, NONE reads no outputs, and SINGLE reads only through the
/// corresponding output. No scriptSig or witness data is requested.
///
/// This signer-independent contract computes a digest only. The caller must
/// precheck the transaction, prevouts, scriptCode and signing policy appropriate
/// to its application; this trait does not authenticate prevouts, enforce payment
/// policy, execute Script or verify signatures.
pub trait SignableTransaction {
    /// Signed transaction version used in the legacy signing preimage.
    fn signing_version(&self) -> i32;

    /// Transaction locktime used in the legacy signing preimage.
    fn signing_lock_time(&self) -> u32;

    /// All `(previous_output, sequence)` pairs in stable transaction order.
    fn signing_inputs(&self) -> impl ExactSizeIterator<Item = (OutPoint, u32)>;

    /// All `(value_wire_bits, script_pubkey)` pairs in stable transaction order.
    /// Scripts borrow from the transaction; amounts retain their raw `u64` bits.
    fn signing_outputs(&self) -> impl ExactSizeIterator<Item = (u64, &[u8])>;

    /// Calculate one input's legacy signing hash using the shared Core encoder.
    ///
    /// Obtains each iterator once and checks its exact length before traversal.
    /// Missing inputs return [`SighashError::InputIndex`] first; SINGLE without
    /// a corresponding output returns [`SighashError::SingleWithoutOutput`],
    /// rather than the historical uint256::ONE digest.
    ///
    /// Supply prechecked `script_code` after the last executed CODESEPARATOR and
    /// any required legacy FindAndDelete(signature). Remaining separator opcodes
    /// are removed while successfully decoded pushes are preserved. For malformed
    /// pushes, Core's declared length includes the trailing bytes, but emitted
    /// bytes stop after the opcode and any complete length field; no partial
    /// pushed data is emitted. No Script or signing-policy validation is implied.
    fn signature_hash(
        &self,
        input_index: usize,
        script_code: &[u8],
        hash_type: SighashType,
    ) -> Result<Sighash, SighashError> {
        let inputs = self.signing_inputs();
        let outputs = self.signing_outputs();
        check_signing_indices(inputs.len(), outputs.len(), input_index, hash_type)?;
        Ok(legacy_signing_hash(
            self.signing_version(),
            self.signing_lock_time(),
            inputs,
            outputs,
            input_index,
            script_code,
            hash_type.to_u32(),
        ))
    }
}

/// The historical uint256::ONE result, in digest order (never RPC-reversed).
pub fn historical_one() -> Sighash {
    let mut bytes = [0; 32];
    bytes[0] = 1;
    Sighash::from_wire_bytes(bytes)
}

/// Remove OP_CODESEPARATOR instructions, not bytes inside pushes.
/// Malformed trailing instructions are retained unchanged after parsing stops.
/// This byte-cleaning contract differs from Core's signing serialization, which
/// declares this full length but emits only through GetOp2's failure cursor.
/// The caller supplies scriptCode after the last *executed* separator and any
/// legacy FindAndDelete(signature) operation required by its Script context.
pub fn remove_code_separators(script: &[u8]) -> Vec<u8> {
    clean_script_code(script).0
}

// Return the full cleaned script and the length Core actually emits. Keeping
// both lengths preserves the public cleaner's malformed-suffix contract while
// sharing opcode-aware separator detection with the signing serializer.
fn clean_script_code(script: &[u8]) -> (Vec<u8>, usize) {
    use crate::script::{
        Instruction, Instructions, OP_CODESEPARATOR, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4,
    };
    let mut result = Vec::with_capacity(script.len());
    let mut instructions = Instructions::new(script);
    loop {
        let start = instructions.position();
        match instructions.next() {
            Some(Ok(Instruction::Op(OP_CODESEPARATOR))) => {}
            Some(Ok(_)) => result.extend_from_slice(&script[start..instructions.position()]),
            Some(Err(_)) => {
                // GetOp2 consumes the opcode, then the length field only if
                // fully present, and no payload bytes on a truncated push.
                // Instructions deliberately has a different public cursor
                // contract on errors, so recover Core's cursor here instead.
                let length_bytes = match script[start] {
                    OP_PUSHDATA1 => 1,
                    OP_PUSHDATA2 => 2,
                    OP_PUSHDATA4 => 4,
                    _ => 0, // Direct push: the opcode itself gives the length.
                };
                let header_len = 1 + if script.len() - start > length_bytes {
                    length_bytes
                } else {
                    0
                };
                let emitted_len = result.len() + header_len;
                result.extend_from_slice(&script[start..]);
                return (result, emitted_len);
            }
            None => {
                let emitted_len = result.len();
                return (result, emitted_len);
            }
        }
    }
}

/// Historical verification semantics, including arbitrary 32-bit hash types and
/// SINGLE's missing-output bug. Undefined base modes behave as ALL, as in Core.
/// This computes the digest only; it does not execute scripts or verify ECDSA.
pub fn legacy_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    hash_type: u32,
) -> Sighash {
    if input_index >= tx.inputs.len() || (hash_type & 0x1f == 3 && input_index >= tx.outputs.len())
    {
        return historical_one();
    }
    legacy_signing_hash(
        tx.signing_version(),
        tx.signing_lock_time(),
        tx.signing_inputs(),
        tx.signing_outputs(),
        input_index,
        script_code,
        hash_type,
    )
}

// Encode only the signing preimage, sharing the mode rules between owned and
// borrowed transactions. Original scriptSigs are deliberately never read.
// Callers check the input and SINGLE output indices before reaching this path.
fn legacy_signing_hash<'a>(
    version: i32,
    lock_time: u32,
    inputs: impl ExactSizeIterator<Item = (OutPoint, u32)>,
    outputs: impl ExactSizeIterator<Item = (u64, &'a [u8])>,
    input_index: usize,
    script_code: &[u8],
    hash_type: u32,
) -> Sighash {
    let base_mode = hash_type & 0x1f;
    let anyone_can_pay = hash_type & 0x80 != 0;
    let (mut script_code, emitted_len) = clean_script_code(script_code);
    // Core's CompactSize includes the unconsumed malformed suffix even though
    // the bytes written stop at GetOp2's partially advanced cursor.
    let declared_script_len = script_code.len();
    script_code.truncate(emitted_len);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&version.to_le_bytes());
    encode_compact_size(
        if anyone_can_pay {
            1
        } else {
            inputs.len() as u64
        },
        &mut preimage,
    );
    for (index, (outpoint, sequence)) in inputs.enumerate() {
        if anyone_can_pay && index != input_index {
            continue;
        }
        preimage.extend_from_slice(outpoint.txid.as_wire_bytes());
        preimage.extend_from_slice(&outpoint.vout.to_le_bytes());
        let script = if index == input_index {
            script_code.as_slice()
        } else {
            &[]
        };
        encode_compact_size(
            if index == input_index {
                declared_script_len as u64
            } else {
                0
            },
            &mut preimage,
        );
        preimage.extend_from_slice(script);
        let sequence = if index != input_index && matches!(base_mode, 2 | 3) {
            0
        } else {
            sequence
        };
        preimage.extend_from_slice(&sequence.to_le_bytes());
        if anyone_can_pay {
            break;
        }
    }
    let output_count = match base_mode {
        2 => 0,
        3 => input_index + 1,
        _ => outputs.len(),
    };
    encode_compact_size(output_count as u64, &mut preimage);
    for (index, (value, script)) in outputs.take(output_count).enumerate() {
        // SINGLE retains the original input index even with ANYONECANPAY.
        let (value, script) = if base_mode == 3 && index < input_index {
            (u64::MAX, &[][..])
        } else {
            (value, script)
        };
        preimage.extend_from_slice(&value.to_le_bytes());
        encode_compact_size(script.len() as u64, &mut preimage);
        preimage.extend_from_slice(script);
    }
    preimage.extend_from_slice(&lock_time.to_le_bytes());
    preimage.extend_from_slice(&hash_type.to_le_bytes());
    Sighash::from_wire_bytes(sha256d(&preimage))
}

fn check_signing_indices(
    input_count: usize,
    output_count: usize,
    input_index: usize,
    hash_type: SighashType,
) -> Result<(), SighashError> {
    if input_index >= input_count {
        return Err(SighashError::InputIndex);
    }
    if hash_type.is_single() && input_index >= output_count {
        return Err(SighashError::SingleWithoutOutput);
    }
    Ok(())
}

impl SignableTransaction for Transaction {
    fn signing_version(&self) -> i32 {
        self.version
    }

    fn signing_lock_time(&self) -> u32 {
        self.lock_time
    }

    fn signing_inputs(&self) -> impl ExactSizeIterator<Item = (OutPoint, u32)> {
        self.inputs
            .iter()
            .map(|input| (input.previous_output, input.sequence))
    }

    fn signing_outputs(&self) -> impl ExactSizeIterator<Item = (u64, &[u8])> {
        self.outputs
            .iter()
            .map(|output| (output.value, output.script_pubkey.as_slice()))
    }
}

impl SignableTransaction for TxRef<'_> {
    fn signing_version(&self) -> i32 {
        self.version()
    }

    fn signing_lock_time(&self) -> u32 {
        self.lock_time()
    }

    fn signing_inputs(&self) -> impl ExactSizeIterator<Item = (OutPoint, u32)> {
        self.inputs().map(|input| {
            (
                OutPoint::new(input.previous_txid(), input.vout()),
                input.sequence(),
            )
        })
    }

    fn signing_outputs(&self) -> impl ExactSizeIterator<Item = (u64, &[u8])> {
        self.outputs()
            .map(|output| (output.value(), output.script_pubkey()))
    }
}

impl TxRef<'_> {
    /// Calculate the legacy signing hash for one input using SHA256d.
    ///
    /// Available with `alloc`. Encodes the signing preimage directly from this
    /// validated view, without an owned transaction or a transaction clone.
    /// All original scriptSigs are ignored; [`Self::txid`] still hashes the full
    /// original transaction. Only the six defined [`SighashType`] modes can be
    /// requested. Missing inputs and SINGLE without a corresponding output are
    /// errors rather than the historical uint256::ONE result.
    ///
    /// The caller supplies `script_code` after the last executed CODESEPARATOR
    /// and any required legacy FindAndDelete(signature). Remaining separator
    /// opcodes are removed without changing successfully decoded pushes. For
    /// malformed pushes, Core's declared length includes the trailing bytes,
    /// but serialization stops after the opcode and any complete length field;
    /// no partial pushed data is emitted. This does not execute scripts or
    /// verify signatures.
    pub fn signature_hash(
        &self,
        input_index: usize,
        script_code: &[u8],
        hash_type: SighashType,
    ) -> Result<Sighash, SighashError> {
        SignableTransaction::signature_hash(self, input_index, script_code, hash_type)
    }
}

/// New signing refuses invalid input indices and SINGLE without an output.
pub fn legacy_sighash_for_signing(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    hash_type: SighashType,
) -> Result<Sighash, SighashError> {
    tx.signature_hash(input_index, script_code, hash_type)
}

#[cfg(test)]
mod tests {
    use super::{legacy_signing_hash, remove_code_separators};
    use planchet_primitives::OutPoint;

    #[test]
    fn signing_modes_stop_after_required_fields() {
        for hash_type in [2, 3, 0x81, 0x82, 0x83, u32::MAX] {
            for input_index in 0..3 {
                // ExactSizeIterator::len() does not consume these iterators.
                // Traversal beyond each mode's limits trips the assertions.
                let inputs =
                    [(OutPoint::NULL, 123); 3]
                        .into_iter()
                        .enumerate()
                        .map(|(index, input)| {
                            if hash_type & 0x80 != 0 {
                                assert!(index <= input_index, "read a trailing ANYONECANPAY input");
                            }
                            input
                        });
                let outputs = [(0, &[][..]); 3]
                    .into_iter()
                    .enumerate()
                    .map(|(index, output)| {
                        match hash_type & 0x1f {
                            2 => panic!("yielded a NONE output"),
                            3 => assert!(index <= input_index, "read a trailing SINGLE output"),
                            _ => {}
                        }
                        output
                    });
                legacy_signing_hash(1, 0, inputs, outputs, input_index, &[0x51], hash_type);
            }
        }
    }

    // Protect opcode boundaries, which a byte-filter implementation would lose.
    // Expected literals follow Script's direct/PUSHDATA1/2/4 wire encodings.
    #[test]
    fn separators_in_pushes_and_malformed_suffix_are_preserved() {
        let script = [
            0xab, 1, 0xab, 0x4c, 1, 0xab, 0x4d, 1, 0, 0xab, 0x4e, 1, 0, 0, 0, 0xab, 0xab, 0x51,
        ];
        assert_eq!(
            remove_code_separators(&script),
            [
                1, 0xab, 0x4c, 1, 0xab, 0x4d, 1, 0, 0xab, 0x4e, 1, 0, 0, 0, 0xab, 0x51
            ]
        );
        assert_eq!(
            remove_code_separators(&[0xab, 0x4c, 2, 0xab]),
            [0x4c, 2, 0xab]
        );
    }
}
