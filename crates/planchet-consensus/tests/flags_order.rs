#![cfg(feature = "alloc")]
//! Flags other than 0 and 1 fail a transaction read in Core's order: Core
//! reads the inputs and the outputs, then one witness stack for each input if
//! bit 0 is set, and only then fails on the flags, before the lock time. An
//! error in an earlier field comes first.
use planchet_consensus::{
    DecodeError, DecodeLimits, DecodeOptions, DecodePolicy, MAX_SIZE, Strictness, TransactionIds,
    TxRef,
};

const VECTORS: &str = include_str!("fixtures/wire-txids-vectors.txt");

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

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

/// Version, marker and `flags`.
fn start(flags: u8) -> Vec<u8> {
    let mut tx = 1_i32.to_le_bytes().to_vec();
    tx.extend_from_slice(&[0x00, flags]);
    tx
}

fn input(tx: &mut Vec<u8>) {
    tx.extend_from_slice(&[7; 32]);
    tx.extend_from_slice(&0_u32.to_le_bytes());
    tx.push(0);
    tx.extend_from_slice(&u32::MAX.to_le_bytes());
}

/// One input and one output, after `start(flags)`.
fn lists(flags: u8) -> Vec<u8> {
    let mut tx = start(flags);
    tx.push(1);
    input(&mut tx);
    tx.push(1);
    tx.extend_from_slice(&5_u64.to_le_bytes());
    tx.extend_from_slice(&[1, 0x51]);
    tx
}

#[test]
fn an_input_error_comes_before_the_flags() {
    for flags in [2, 3, 0x80, 0xff] {
        let mut tx = start(flags);
        tx.push(1);
        tx.extend_from_slice(&[7; 36]);
        let field = tx.len();
        tx.extend_from_slice(&[0xfd, 0x05, 0x00]);
        assert_first(&tx, DecodeError::NonMinimalCompactSize { offset: field });

        let mut tx = start(flags);
        tx.push(2);
        input(&mut tx);
        let end = tx.len();
        assert_first(&tx, DecodeError::UnexpectedEof { offset: end });
    }
}

#[test]
fn an_output_error_comes_before_the_flags() {
    for flags in [2, 3, 0x80, 0xff] {
        let mut tx = start(flags);
        tx.push(1);
        input(&mut tx);
        tx.push(1);
        tx.extend_from_slice(&5_u64.to_le_bytes());
        let field = tx.len();
        tx.push(0xfe);
        tx.extend_from_slice(&(MAX_SIZE as u32 + 1).to_le_bytes());
        assert_eq!(
            errors(&tx, DecodeOptions::core_exact()),
            [DecodeError::SizeTooLarge { offset: field }; 3]
        );
    }
}

#[test]
fn a_witness_error_comes_before_odd_flags() {
    for flags in [3, 5, 0x81, 0xff] {
        // A noncanonical item length in the first stack.
        let mut tx = lists(flags);
        tx.push(1);
        let field = tx.len();
        tx.extend_from_slice(&[0xfd, 0x01, 0x00]);
        assert_first(&tx, DecodeError::NonMinimalCompactSize { offset: field });

        // The stack is cut short.
        let mut tx = lists(flags);
        tx.extend_from_slice(&[2, 1, 0xaa]);
        let end = tx.len();
        assert_first(&tx, DecodeError::UnexpectedEof { offset: end });
    }
}

#[test]
fn even_flags_read_no_witness() {
    for flags in [2, 4, 0x80, 0xfe] {
        // Bytes after the outputs are not read as witness stacks: the flags
        // fail first, before the lock time.
        let mut tx = lists(flags);
        tx.extend_from_slice(&[0xfd, 0x01, 0x00]);
        assert_first(&tx, DecodeError::UnknownWitnessFlags { flags });
        assert_first(&lists(flags), DecodeError::UnknownWitnessFlags { flags });
    }
}

#[test]
fn unknown_flags_after_complete_lists_and_stacks() {
    for flags in [3, 5, 0x81, 0xff] {
        let mut tx = lists(flags);
        tx.extend_from_slice(&[1, 1, 0xaa]);
        // Lock time present or not: the flags fail before it.
        assert_first(&tx, DecodeError::UnknownWitnessFlags { flags });
        tx.extend_from_slice(&0_u32.to_le_bytes());
        assert_first(&tx, DecodeError::UnknownWitnessFlags { flags });
    }
}

/// Every flags byte other than 0 and 1 is still rejected, under every
/// policy, at every entry point, after the marker of each Core vector.
#[test]
fn acceptance_of_flags_is_unchanged() {
    let every = [
        DecodeOptions::core_exact(),
        DecodeOptions::strict(DecodeLimits::core()),
        DecodeOptions::new(
            DecodePolicy::Strict(Strictness::none()),
            DecodeLimits::core(),
        ),
        DecodeOptions::default(),
    ];
    for line in VECTORS.lines() {
        let bytes = hex(line.split_whitespace().nth(1).unwrap());
        let mut extended = bytes.clone();
        if bytes[4] != 0 {
            extended.splice(4..4, [0x00, 0x01]);
        }
        for flags in 2..=u8::MAX {
            let mut tx = extended.clone();
            tx[5] = flags;
            for options in every {
                assert!(TxRef::decode_exact_with(&tx, options).is_err());
                assert!(TxRef::decode_prefix_with(&tx, options).is_err());
                assert!(TransactionIds::decode_exact_with(&tx, options).is_err());
            }
            assert!(TransactionIds::decode_exact(&tx, DecodeLimits::default()).is_err());
        }
    }
}
