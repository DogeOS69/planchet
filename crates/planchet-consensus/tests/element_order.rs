#![cfg(feature = "alloc")]
//! Errors in a transaction's input and output lists come in Core's element
//! order: Core reads a list one element at a time, so a field error in an
//! early element comes before the end of the bytes at a later one.
use planchet_consensus::{
    DecodeError, DecodeLimits, DecodeOptions, DecodePolicy, MAX_SIZE, Strictness, TransactionIds,
    TxRef, transaction::Transaction,
};

const VECTORS: &str = include_str!("fixtures/wire-txids-vectors.txt");

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// Every policy that reads the given form, each with the Core budgets.
/// Full strictness rejects the extended form before its lists.
fn options(extended: bool) -> Vec<DecodeOptions> {
    let mut options = vec![
        DecodeOptions::core_exact(),
        DecodeOptions::new(
            DecodePolicy::Strict(Strictness::none()),
            DecodeLimits::core(),
        ),
    ];
    if !extended {
        options.push(DecodeOptions::strict(DecodeLimits::core()));
    }
    options
}

/// Strict reading of `extended` with `limits`.
fn strict(extended: bool, limits: DecodeLimits) -> DecodeOptions {
    if extended {
        DecodeOptions::new(DecodePolicy::Strict(Strictness::none()), limits)
    } else {
        DecodeOptions::strict(limits)
    }
}

/// Version, then marker and flags if `extended`.
fn start(extended: bool) -> Vec<u8> {
    let mut tx = 1_i32.to_le_bytes().to_vec();
    if extended {
        tx.extend_from_slice(&[0x00, 0x01]);
    }
    tx
}

fn outpoint(tx: &mut Vec<u8>) {
    tx.extend_from_slice(&[7; 32]);
    tx.extend_from_slice(&0_u32.to_le_bytes());
}

fn input(tx: &mut Vec<u8>) {
    outpoint(tx);
    tx.push(0);
    tx.extend_from_slice(&u32::MAX.to_le_bytes());
}

/// The error of every transaction entry point under `options`.
fn errors(bytes: &[u8], options: DecodeOptions) -> [DecodeError; 3] {
    [
        TxRef::decode_exact_with(bytes, options).unwrap_err(),
        TxRef::decode_prefix_with(bytes, options).unwrap_err(),
        TransactionIds::decode_exact_with(bytes, options).unwrap_err(),
    ]
}

#[test]
fn a_noncanonical_script_length_in_the_first_input_comes_first() {
    for extended in [false, true] {
        let mut tx = start(extended);
        tx.push(2);
        outpoint(&mut tx);
        let field = tx.len();
        tx.extend_from_slice(&[0xfd, 0x05, 0x00]);
        let expected = DecodeError::NonMinimalCompactSize { offset: field };
        for options in options(extended) {
            assert_eq!(errors(&tx, options), [expected, expected, expected]);
        }
        if !extended {
            assert_eq!(
                TxRef::decode_unsigned_exact(&tx, DecodeLimits::core()).unwrap_err(),
                expected
            );
            assert_eq!(
                Transaction::decode_unsigned_exact(&tx, DecodeLimits::default()).unwrap_err(),
                expected
            );
            assert_eq!(
                TxRef::decode_exact(&tx, DecodeLimits::default()).unwrap_err(),
                expected
            );
        }
    }
}

#[test]
fn an_oversized_script_length_in_the_first_input_comes_first() {
    for extended in [false, true] {
        let mut tx = start(extended);
        tx.push(2);
        outpoint(&mut tx);
        let field = tx.len();
        tx.push(0xfe);
        tx.extend_from_slice(&(MAX_SIZE as u32 + 1).to_le_bytes());
        let size = DecodeError::SizeTooLarge { offset: field };
        assert_eq!(errors(&tx, DecodeOptions::core_exact()), [size, size, size]);
        let limits = DecodeLimits::default();
        let limit = DecodeError::LimitExceeded {
            resource: "input script bytes",
            limit: limits.max_script_bytes,
        };
        assert_eq!(errors(&tx, strict(extended, limits)), [limit, limit, limit]);
    }
}

#[test]
fn a_noncanonical_script_length_in_the_first_output_comes_first() {
    for extended in [false, true] {
        let mut tx = start(extended);
        tx.push(1);
        input(&mut tx);
        tx.push(3);
        tx.extend_from_slice(&5_u64.to_le_bytes());
        let field = tx.len();
        tx.extend_from_slice(&[0xfd, 0x01, 0x00]);
        let expected = DecodeError::NonMinimalCompactSize { offset: field };
        for options in options(extended) {
            assert_eq!(errors(&tx, options), [expected, expected, expected]);
        }
        if !extended {
            assert_eq!(
                TxRef::decode_unsigned_exact(&tx, DecodeLimits::core()).unwrap_err(),
                expected
            );
        }
    }
}

#[test]
fn a_missing_element_ends_at_its_own_start() {
    for extended in [false, true] {
        // Two inputs declared, one present.
        let mut tx = start(extended);
        tx.push(2);
        input(&mut tx);
        let expected = DecodeError::UnexpectedEof { offset: tx.len() };
        for options in options(extended) {
            assert_eq!(errors(&tx, options), [expected, expected, expected]);
        }
        // Two outputs declared, one present.
        let mut tx = start(extended);
        tx.push(1);
        input(&mut tx);
        tx.push(2);
        tx.extend_from_slice(&5_u64.to_le_bytes());
        tx.extend_from_slice(&[1, 0x51]);
        let expected = DecodeError::UnexpectedEof { offset: tx.len() };
        for options in options(extended) {
            assert_eq!(errors(&tx, options), [expected, expected, expected]);
        }
    }
}

/// Splice `count` in place of the compact size at `at`.
fn with_count(bytes: &[u8], at: usize, count: u64) -> Vec<u8> {
    let old = match bytes[at] {
        0xfd => 3,
        0xfe => 5,
        0xff => 9,
        _ => 1,
    };
    let mut out = bytes[..at].to_vec();
    planchet_consensus::transaction::encode_compact_size(count, &mut out);
    out.extend_from_slice(&bytes[at + old..]);
    out
}

/// A list count above the elements present is rejected under every policy,
/// and every proper prefix of a valid transaction is rejected.
#[test]
fn acceptance_of_list_counts_is_unchanged() {
    for line in VECTORS.lines() {
        let bytes = hex(line.split_whitespace().nth(1).unwrap());
        for options in options(false) {
            let Ok(tx) = TxRef::decode_exact_with(&bytes, options) else {
                continue;
            };
            let inputs_at = if tx.is_extended() { 6 } else { 4 };
            let inputs = tx.inputs().len() as u64;
            let outputs = tx.outputs().len() as u64;
            let outputs_at = tx
                .inputs()
                .last()
                .map(|i| i.bytes().as_ptr() as usize + i.bytes().len() - bytes.as_ptr() as usize)
                .unwrap_or(inputs_at + 1);
            for extra in [1_u64, 2, 0xfc, 0xfd, 0x1_0000, MAX_SIZE as u64] {
                let more = with_count(&bytes, inputs_at, inputs + extra);
                assert!(TxRef::decode_exact_with(&more, options).is_err());
                assert!(TransactionIds::decode_exact_with(&more, options).is_err());
                let more = with_count(&bytes, outputs_at, outputs + extra);
                assert!(TxRef::decode_exact_with(&more, options).is_err());
                assert!(TransactionIds::decode_exact_with(&more, options).is_err());
            }
            for end in 0..bytes.len() {
                assert!(TxRef::decode_exact_with(&bytes[..end], options).is_err());
                assert!(TxRef::decode_prefix_with(&bytes[..end], options).is_err());
            }
        }
    }
}
