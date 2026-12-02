#![cfg(feature = "consensus")]

use planchet_consensus::{CanonicalTransactionError, DecodeError, DecodeLimits, TransactionIds};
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
    for mut tx in observations().into_iter().take(2) {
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
}

#[test]
fn all_empty_encoding_is_excluded_even_with_matching_id_pair() {
    let legacy = observations().remove(0);
    let mut extended = observations().remove(2);
    assert_eq!(extended.txid, legacy.txid);
    assert_eq!(extended.hash, legacy.hash);
    assert_ne!(extended.hex, legacy.hex);
    assert!(legacy.verified_bytes(limits()).unwrap().is_some());
    let bytes = base16ct::mixed::decode_vec(extended.hex.as_ref().unwrap()).unwrap();
    let ids = TransactionIds::decode_exact(&bytes, limits()).unwrap();
    assert_eq!(ids.txid, extended.txid);
    assert_eq!(ids.wtxid, extended.hash);
    for reported_hash in [extended.hash, Wtxid::from_wire_bytes(sha256d(&bytes))] {
        extended.hash = reported_hash;
        extended.hex = Some(extended.hex.as_ref().unwrap().to_uppercase());
        let error = extended.verified_bytes(limits()).unwrap_err();
        assert_eq!(
            error,
            TransactionBytesError::NonCanonical(CanonicalTransactionError::SuperfluousWitness)
        );
        let source = core::error::Error::source(&error).unwrap();
        assert_eq!(
            source.downcast_ref::<CanonicalTransactionError>(),
            Some(&CanonicalTransactionError::SuperfluousWitness)
        );
        assert_ne!(error.to_string(), source.to_string());
    }
}

#[test]
fn one_zero_length_item_is_canonical_and_returned_unchanged() {
    let mut tx = observations().remove(0);
    let legacy = tx.hex.as_ref().unwrap();
    let end = legacy.len() - 8;
    tx.hex = Some(format!(
        "{}0001{}010000{}",
        &legacy[..8],
        &legacy[8..end],
        &legacy[end..]
    ));
    tx.hash = "f0bc534ce231f0230402d9c387695072543fab41dabfab81710490e5d38ea62a"
        .parse()
        .unwrap();
    let bytes = base16ct::mixed::decode_vec(tx.hex.as_ref().unwrap()).unwrap();
    assert_eq!(tx.verified_bytes(limits()).unwrap(), Some(bytes));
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
    for tx in observations().into_iter().take(2) {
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
