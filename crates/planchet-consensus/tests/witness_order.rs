#![cfg(feature = "alloc")]
//! Errors in a transaction's witness stacks come in Core's read order: Core
//! reads each stack's item count, then each item's length and bytes, one at
//! a time, so a field error in an early item comes before the end of the
//! bytes at a later one.
use planchet_consensus::{
    DecodeError, DecodeLimits, DecodeOptions, DecodePolicy, MAX_SIZE, Strictness, TransactionIds,
    TxRef,
};

/// The policies that read the extended form, each with the Core budgets.
fn options() -> [DecodeOptions; 2] {
    [
        DecodeOptions::core_exact(),
        DecodeOptions::new(
            DecodePolicy::Strict(Strictness::none()),
            DecodeLimits::core(),
        ),
    ]
}

/// The error of every transaction entry point under `options`.
fn errors(bytes: &[u8], options: DecodeOptions) -> [DecodeError; 3] {
    [
        TxRef::decode_exact_with(bytes, options).unwrap_err(),
        TxRef::decode_prefix_with(bytes, options).unwrap_err(),
        TransactionIds::decode_exact_with(bytes, options).unwrap_err(),
    ]
}

fn assert_first(bytes: &[u8], expected: DecodeError) {
    for options in options() {
        assert_eq!(errors(bytes, options), [expected; 3], "{options:?}");
    }
}

/// An extended transaction with `inputs` inputs and one output, up to the
/// start of its witness stacks.
fn lists(inputs: u8) -> Vec<u8> {
    let mut tx = 1_i32.to_le_bytes().to_vec();
    tx.extend_from_slice(&[0x00, 0x01, inputs]);
    for i in 0..inputs {
        tx.extend_from_slice(&[i + 1; 32]);
        tx.extend_from_slice(&0_u32.to_le_bytes());
        tx.push(0);
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    tx.push(1);
    tx.extend_from_slice(&5_u64.to_le_bytes());
    tx.extend_from_slice(&[1, 0x51]);
    tx
}

#[test]
fn a_truncated_stack_ends_at_the_missing_item() {
    // Three items declared, one present.
    let mut tx = lists(1);
    tx.extend_from_slice(&[3, 1, 0xaa]);
    let end = tx.len();
    assert_first(&tx, DecodeError::UnexpectedEof { offset: end });

    // Five stacks declared, the first complete, the rest missing.
    let mut tx = lists(5);
    tx.extend_from_slice(&[1, 1, 0xaa]);
    let end = tx.len();
    assert_first(&tx, DecodeError::UnexpectedEof { offset: end });
}

#[test]
fn a_noncanonical_item_length_comes_first() {
    // Within a stack whose count exceeds the bytes left.
    let mut tx = lists(1);
    tx.push(5);
    let field = tx.len();
    tx.extend_from_slice(&[0xfd, 0x01, 0x00]);
    assert_first(&tx, DecodeError::NonMinimalCompactSize { offset: field });

    // Within the first of more stacks than the bytes left.
    let mut tx = lists(5);
    tx.push(1);
    let field = tx.len();
    tx.extend_from_slice(&[0xfd, 0x01, 0x00]);
    assert_first(&tx, DecodeError::NonMinimalCompactSize { offset: field });
}

#[test]
fn an_item_length_above_max_size_comes_first() {
    let mut tx = lists(1);
    tx.push(9);
    let field = tx.len();
    tx.push(0xfe);
    tx.extend_from_slice(&(MAX_SIZE as u32 + 1).to_le_bytes());
    assert_eq!(
        errors(&tx, DecodeOptions::core_exact()),
        [DecodeError::SizeTooLarge { offset: field }; 3]
    );
    // A strict policy with the default budgets reports its own item limit.
    let limits = DecodeLimits::default();
    let strict = DecodeOptions::new(DecodePolicy::Strict(Strictness::none()), limits);
    assert_eq!(
        errors(&tx, strict),
        [DecodeError::LimitExceeded {
            resource: "transaction witness item bytes",
            limit: limits.max_witness_item_bytes,
        }; 3]
    );
}
