#![cfg(feature = "alloc")]

use planchet_consensus::{
    DecodeLimits, TxRef,
    sighash::{
        SighashError, SighashType, historical_one, legacy_sighash, legacy_sighash_for_signing,
    },
    transaction::{Transaction, TxIn, TxOut},
};
use planchet_primitives::{OutPoint, Txid};

const MODES: [SighashType; 6] = [
    SighashType::All,
    SighashType::None,
    SighashType::Single,
    SighashType::AllAnyoneCanPay,
    SighashType::NoneAnyoneCanPay,
    SighashType::SingleAnyoneCanPay,
];

fn transaction() -> Transaction {
    Transaction {
        version: -2,
        inputs: vec![
            TxIn {
                previous_output: OutPoint::new(Txid::from_wire_bytes([1; 32]), 7),
                script_sig: vec![1, 0xab],
                sequence: 123,
            },
            TxIn {
                previous_output: OutPoint::new(Txid::from_wire_bytes([2; 32]), 9),
                script_sig: vec![0x51],
                sequence: 456,
            },
        ],
        outputs: vec![
            TxOut {
                value: 123_456_789,
                script_pubkey: vec![],
            },
            TxOut {
                value: 987_654_321,
                script_pubkey: vec![0x51],
            },
        ],
        lock_time: 0xfedcba98,
    }
}

#[test]
fn borrowed_signing_rejects_missing_indices_and_single_outputs() {
    let mut tx = transaction();
    // Two outputs, one output, then no outputs. Check input errors first even
    // when SINGLE also lacks an output, including an overflowing candidate.
    for output_count in (0..=2).rev() {
        tx.outputs.truncate(output_count);
        let bytes = tx.encode();
        let borrowed = TxRef::decode_exact(&bytes, DecodeLimits::default()).unwrap();
        for mode in MODES {
            for index in [2, usize::MAX] {
                assert_eq!(
                    borrowed.signature_hash(index, &[], mode),
                    Err(SighashError::InputIndex)
                );
                assert_eq!(
                    legacy_sighash(&tx, index, &[], mode.to_u32()),
                    historical_one()
                );
            }
            for index in 0..2 {
                let result = borrowed.signature_hash(index, &[], mode);
                assert_eq!(result, legacy_sighash_for_signing(&tx, index, &[], mode));
                if mode.is_single() && index >= output_count {
                    assert_eq!(result, Err(SighashError::SingleWithoutOutput));
                    assert_eq!(
                        legacy_sighash(&tx, index, &[], mode.to_u32()),
                        historical_one()
                    );
                } else {
                    assert!(result.is_ok());
                }
            }
        }
        for mode in [0, 0x41, u32::MAX] {
            assert_eq!(legacy_sighash(&tx, usize::MAX, &[], mode), historical_one());
        }
    }
    tx.inputs.clear();
    let bytes = tx.encode();
    let borrowed = TxRef::decode_unsigned_exact(&bytes, DecodeLimits::default()).unwrap();
    for mode in MODES {
        assert_eq!(
            borrowed.signature_hash(0, &[], mode),
            Err(SighashError::InputIndex)
        );
    }
}

#[test]
fn borrowed_script_code_preserves_pushes_malformed_suffix_and_compact_size() {
    // Independent Python hashlib/struct SHA256d expectations in digest order.
    // Preimage: version feffffff, one input (02*32, vout 9, supplied cleaned
    // script, sequence 456), two outputs (ffffffffffffffff00, 987654321/51),
    // locktime 98badcfe, hash type 83000000. The three cleaned scripts are:
    // 01ab4c01ab4d0100ab4e01000000ab51; 4c02ab; 4d0001 + ab*256.
    let mut long_push = vec![0xab, 0x4d, 0, 1];
    long_push.extend_from_slice(&[0xab; 256]);
    long_push.push(0xab);
    let cases = [
        (
            vec![
                0xab, 1, 0xab, 0x4c, 1, 0xab, 0x4d, 1, 0, 0xab, 0x4e, 1, 0, 0, 0, 0xab, 0xab, 0x51,
            ],
            "0eb079cf48bfaa7d52f7f489088807166c8af65ca0189f3caf1694ff48792fd1",
        ),
        (
            vec![0xab, 0x4c, 2, 0xab],
            "37a9cced1b00ce138cbebcfff5c18722297a7099b43987c915b65d5d7fee9db5",
        ),
        (
            long_push,
            "7dc1b188e48f2093ff67982ea9044d6c3dc7a04a01b265e43b0ad0f87ccb9783",
        ),
    ];
    let tx = transaction();
    let bytes = tx.encode();
    let borrowed = TxRef::decode_exact(&bytes, DecodeLimits::default()).unwrap();
    for (script, expected) in cases {
        let expected: Vec<u8> = expected
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let digest = borrowed
            .signature_hash(1, &script, SighashType::SingleAnyoneCanPay)
            .unwrap();
        assert_eq!(digest.as_ref(), expected);
        assert_eq!(legacy_sighash(&tx, 1, &script, 0x83), digest);
        assert_eq!(borrowed.bytes(), bytes);
    }
}
