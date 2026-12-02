#![cfg(feature = "consensus")]

use planchet_consensus::{DecodeError, DecodeLimits};
use planchet_primitives::{Txid, Wtxid, sha256d};
use planchet_rpc_types::{BlockTransaction, TransactionBytesError};

fn observations() -> Vec<BlockTransaction> {
    include_str!("../../planchet-consensus/tests/fixtures/wire-txids-vectors.txt")
        .lines()
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            BlockTransaction {
                txid: fields[2].parse().unwrap(),
                hash: fields[3].parse().unwrap(),
                // Deliberately inconsistent metadata: only bytes and IDs are checked.
                size: 0,
                vsize: 0,
                weight: None,
                version: -99,
                locktime: 42,
                vin: Vec::new(),
                vout: Vec::new(),
                hex: Some(fields[1].into()),
            }
        })
        .collect()
}

fn limits() -> DecodeLimits {
    DecodeLimits::default()
}

#[test]
fn core_oracle_and_original_mixed_case_bytes() {
    for mut tx in observations() {
        let expected = tx.verified_bytes(limits()).unwrap().unwrap();
        for case in [
            tx.hex.as_ref().unwrap().to_uppercase(),
            tx.hex
                .as_ref()
                .unwrap()
                .chars()
                .enumerate()
                .map(|(i, ch)| {
                    if i % 2 == 0 {
                        ch.to_ascii_uppercase()
                    } else {
                        ch
                    }
                })
                .collect(),
        ] {
            tx.hex = Some(case);
            assert_eq!(tx.verified_bytes(limits()).unwrap(), Some(expected.clone()));
        }
        assert_eq!(
            tx.verified_bytes(DecodeLimits {
                max_tx_bytes: expected.len(),
                ..limits()
            })
            .unwrap(),
            Some(expected.clone())
        );
        assert_eq!(
            tx.verified_bytes(DecodeLimits {
                max_tx_bytes: expected.len() - 1,
                ..limits()
            }),
            Err(TransactionBytesError::Decode(DecodeError::LimitExceeded {
                resource: "transaction bytes",
                limit: expected.len() - 1
            }))
        );
    }
    let tx = &observations()[2];
    let bytes = tx.verified_bytes(limits()).unwrap().unwrap();
    assert_eq!(bytes.len(), tx.hex.as_ref().unwrap().len() / 2);
    assert_ne!(sha256d(&bytes), tx.hash.to_wire_bytes());
}

#[test]
fn absence_strict_hex_and_preallocation_budget() {
    let mut tx = observations().remove(0);
    tx.hex = None;
    assert_eq!(
        tx.verified_bytes(DecodeLimits {
            max_tx_bytes: 0,
            ..limits()
        }),
        Ok(None)
    );
    for text in [
        "0", "0x00", "0X00", " 00 ", "00\n00", "gg", "é", "０１", "00\0",
    ] {
        tx.hex = Some(text.into());
        assert_eq!(
            tx.verified_bytes(limits()),
            Err(TransactionBytesError::InvalidHex),
            "{text:?}"
        );
    }
    tx.hex = Some(String::new());
    assert_eq!(
        tx.verified_bytes(limits()),
        Err(TransactionBytesError::Decode(DecodeError::UnexpectedEof {
            offset: 0
        }))
    );
    // Length is rejected before the hex decoder or any byte-vector allocation.
    tx.hex = Some("zz".repeat(100));
    assert_eq!(
        tx.verified_bytes(DecodeLimits {
            max_tx_bytes: 99,
            ..limits()
        }),
        Err(TransactionBytesError::Decode(DecodeError::LimitExceeded {
            resource: "transaction bytes",
            limit: 99
        }))
    );
}

#[test]
fn both_declared_hashes_are_independently_required() {
    for tx in observations() {
        let mut bad = tx.clone();
        bad.txid = Txid::ZERO;
        assert_eq!(
            bad.verified_bytes(limits()),
            Err(TransactionBytesError::TxidMismatch {
                reported: Txid::ZERO,
                computed: tx.txid
            })
        );
        let mut bad = tx.clone();
        bad.hash = Wtxid::ZERO;
        assert_eq!(
            bad.verified_bytes(limits()),
            Err(TransactionBytesError::WtxidMismatch {
                reported: Wtxid::ZERO,
                computed: tx.hash
            })
        );
    }
    // The hash of the retained all-empty extended bytes is not Core's hash.
    let mut tx = observations().remove(2);
    let bytes = tx.verified_bytes(limits()).unwrap().unwrap();
    let normalized = tx.hash;
    tx.hash = Wtxid::from_wire_bytes(sha256d(&bytes));
    assert_eq!(
        tx.verified_bytes(limits()),
        Err(TransactionBytesError::WtxidMismatch {
            reported: tx.hash,
            computed: normalized
        })
    );
}

#[test]
fn suffix_and_truncation_are_errors_even_with_retained_ids() {
    for tx in observations() {
        let original = tx.hex.as_ref().unwrap();
        let mut bad = tx.clone();
        bad.hex = Some(format!("{original}00"));
        assert_eq!(
            bad.verified_bytes(limits()),
            Err(TransactionBytesError::Decode(DecodeError::TrailingBytes {
                consumed: original.len() / 2,
                total: original.len() / 2 + 1
            }))
        );
        bad.hex = Some(original[..original.len() - 2].into());
        assert!(matches!(
            bad.verified_bytes(limits()),
            Err(TransactionBytesError::Decode(
                DecodeError::UnexpectedEof { .. }
            ))
        ));
    }
}

#[test]
fn forwards_structural_limits_and_typed_error_source() {
    let tx = observations().remove(1);
    for restricted in [
        DecodeLimits {
            max_inputs: 1,
            ..limits()
        },
        DecodeLimits {
            max_outputs: 0,
            ..limits()
        },
        DecodeLimits {
            max_script_bytes: 0,
            ..limits()
        },
        DecodeLimits {
            max_witness_items: 0,
            ..limits()
        },
        DecodeLimits {
            max_witness_item_bytes: 0,
            ..limits()
        },
        DecodeLimits {
            max_witness_bytes: 3,
            ..limits()
        },
    ] {
        let error = tx.verified_bytes(restricted).unwrap_err();
        assert!(matches!(
            error,
            TransactionBytesError::Decode(DecodeError::LimitExceeded { .. })
        ));
        let source = core::error::Error::source(&error).unwrap();
        assert!(source.downcast_ref::<DecodeError>().is_some());
        assert_ne!(error.to_string(), source.to_string());
    }
    assert!(core::error::Error::source(&TransactionBytesError::InvalidHex).is_none());
}
