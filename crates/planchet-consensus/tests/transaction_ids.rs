use planchet_consensus::{
    CanonicalTransactionError, DecodeError, DecodeLimits, ParentCoinbaseRef, TransactionIds, TxRef,
};
use planchet_primitives::{Txid, Wtxid, sha256d};

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn vectors() -> Vec<(&'static str, Vec<u8>, TransactionIds)> {
    include_str!("fixtures/wire-txids-vectors.txt")
        .lines()
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            assert_eq!(fields.len(), 4);
            (
                fields[0],
                hex(fields[1]),
                TransactionIds {
                    txid: fields[2].parse().unwrap(),
                    wtxid: fields[3].parse().unwrap(),
                },
            )
        })
        .collect()
}

fn limits() -> DecodeLimits {
    DecodeLimits::default()
}

#[test]
fn core_1_14_9_wire_oracle() {
    for (name, bytes, expected) in vectors() {
        assert_eq!(
            TransactionIds::decode_exact(&bytes, limits()),
            Ok(expected),
            "{name}"
        );
        if name == "legacy" {
            assert_eq!(
                TxRef::decode_exact(&bytes, limits()).unwrap().txid(),
                expected.txid
            );
        } else {
            assert_eq!(
                TxRef::decode_exact(&bytes, limits()),
                Err(DecodeError::WitnessNotAllowed)
            );
            assert_eq!(
                ParentCoinbaseRef::decode_exact(&bytes, limits()),
                Err(DecodeError::NotCoinbase)
            );
        }
        if name == "empty-stacks" {
            assert_ne!(sha256d(&bytes), expected.wtxid.to_wire_bytes());
        }
    }
}

#[test]
fn canonical_identity_distinguishes_accepted_inputs_from_served_encodings() {
    for (name, bytes, expected) in vectors() {
        let canonical = TransactionIds::decode_canonical_exact(&bytes, limits());
        if name == "empty-stacks" {
            assert_eq!(
                canonical,
                Err(CanonicalTransactionError::SuperfluousWitness)
            );
            // Both encodings have the same ID pair under Core-input semantics.
            assert_ne!(bytes, vectors()[0].1);
            assert_eq!(TransactionIds::decode_exact(&bytes, limits()), Ok(expected));
            assert_eq!(
                TransactionIds::decode_canonical_exact(&vectors()[0].1, limits()),
                Ok(expected)
            );
        } else {
            assert_eq!(canonical, Ok(expected), "{name}");
        }
    }
}

#[test]
fn canonical_errors_preserve_decode_sources_before_excluding_witness() {
    let bytes = &vectors()[2].1;
    let mut suffixed = bytes.clone();
    suffixed.push(0);
    let mut unknown = bytes.clone();
    unknown[5] = 3;
    let mut nonminimal = bytes.clone();
    nonminimal.splice(100..101, [0xfd, 0, 0]);
    for (bad, limits) in [
        (&bytes[..bytes.len() - 1], limits()),
        (suffixed.as_slice(), limits()),
        (unknown.as_slice(), limits()),
        (nonminimal.as_slice(), limits()),
        (
            bytes.as_slice(),
            DecodeLimits {
                max_tx_bytes: bytes.len() - 1,
                ..limits()
            },
        ),
        (
            bytes.as_slice(),
            DecodeLimits {
                max_witness_bytes: 1,
                ..limits()
            },
        ),
    ] {
        let source = TransactionIds::decode_exact(bad, limits).unwrap_err();
        let error = TransactionIds::decode_canonical_exact(bad, limits).unwrap_err();
        assert_eq!(error, CanonicalTransactionError::Decode(source));
        assert_eq!(
            core::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<DecodeError>(),
            Some(&source)
        );
        assert_ne!(error.to_string(), source.to_string());
    }
    assert!(core::error::Error::source(&CanonicalTransactionError::SuperfluousWitness).is_none());
}

#[test]
fn exact_consumption_including_locktime() {
    for (name, bytes, _) in vectors() {
        for cut in 0..bytes.len() {
            let error = TransactionIds::decode_exact(&bytes[..cut], limits()).unwrap_err();
            assert_eq!(
                TransactionIds::decode_canonical_exact(&bytes[..cut], limits()),
                Err(CanonicalTransactionError::Decode(error)),
                "{name} cut {cut}"
            );
        }
        for tail in [&[0][..], bytes.as_slice()] {
            let mut suffixed = bytes.clone();
            suffixed.extend_from_slice(tail);
            assert_eq!(
                TransactionIds::decode_exact(&suffixed, limits()),
                Err(DecodeError::TrailingBytes {
                    consumed: bytes.len(),
                    total: suffixed.len(),
                })
            );
        }
        assert!(
            TransactionIds::decode_exact(
                &bytes,
                DecodeLimits {
                    max_tx_bytes: bytes.len(),
                    ..limits()
                }
            )
            .is_ok()
        );
        for size in [bytes.len() - 1, bytes.len() - 4] {
            assert_eq!(
                TransactionIds::decode_exact(
                    &bytes,
                    DecodeLimits {
                        max_tx_bytes: size,
                        ..limits()
                    }
                ),
                Err(DecodeError::LimitExceeded {
                    resource: "transaction bytes",
                    limit: size,
                })
            );
        }
    }
}

fn extended(witness: &[u8]) -> Vec<u8> {
    let legacy = &vectors()[0].1;
    let mut bytes = legacy[..4].to_vec();
    bytes.extend_from_slice(&[0, 1]);
    bytes.extend_from_slice(&legacy[4..legacy.len() - 4]);
    bytes.extend_from_slice(witness);
    bytes.extend_from_slice(&legacy[legacy.len() - 4..]);
    bytes
}

#[test]
fn one_empty_item_is_witness_and_counts_across_inputs() {
    // One empty element in the first stack, zero elements in the second.
    let bytes = extended(&[1, 0, 0]);
    let ids = TransactionIds::decode_exact(&bytes, limits()).unwrap();
    assert_eq!(
        TransactionIds::decode_canonical_exact(&bytes, limits()),
        Ok(ids)
    );
    assert_eq!(ids.txid, vectors()[0].2.txid);
    assert_ne!(ids.wtxid.to_wire_bytes(), ids.txid.to_wire_bytes());
    // Independently computed with Python hashlib from the literal original bytes.
    assert_eq!(
        ids.wtxid.to_string(),
        "f0bc534ce231f0230402d9c387695072543fab41dabfab81710490e5d38ea62a"
    );
    assert_eq!(ids.wtxid.to_wire_bytes(), sha256d(&bytes));
    // Every stack has one item. Individually each fits a one-item limit.
    let bytes = extended(&[1, 0, 1, 0]);
    assert_eq!(
        TransactionIds::decode_exact(
            &bytes,
            DecodeLimits {
                max_witness_items: 1,
                ..limits()
            }
        ),
        Err(DecodeError::LimitExceeded {
            resource: "transaction witness items",
            limit: 1,
        })
    );
    assert!(
        TransactionIds::decode_exact(
            &bytes,
            DecodeLimits {
                max_witness_items: 2,
                max_witness_item_bytes: 0,
                max_witness_bytes: 4,
                ..limits()
            }
        )
        .is_ok()
    );
    assert_eq!(
        TransactionIds::decode_exact(
            &bytes,
            DecodeLimits {
                max_witness_bytes: 3,
                ..limits()
            }
        ),
        Err(DecodeError::LimitExceeded {
            resource: "transaction witness bytes",
            limit: 3,
        })
    );
}

#[test]
fn aggregate_witness_bytes_include_every_prefix_and_empty_stack() {
    for (witness, byte_limit, items, item_bytes) in [
        (&[0, 0][..], 2, 0, 0),
        (&[1, 0, 0][..], 3, 1, 0),
        (&[1, 2, 0xaa, 0xbb, 1, 2, 0xcc, 0xdd][..], 8, 2, 2),
    ] {
        let bytes = extended(witness);
        let exact_limits = DecodeLimits {
            max_witness_bytes: byte_limit,
            max_witness_items: items,
            max_witness_item_bytes: item_bytes,
            ..limits()
        };
        assert!(TransactionIds::decode_exact(&bytes, exact_limits).is_ok());
        assert_eq!(
            TransactionIds::decode_exact(
                &bytes,
                DecodeLimits {
                    max_witness_bytes: byte_limit - 1,
                    ..exact_limits
                }
            ),
            Err(DecodeError::LimitExceeded {
                resource: "transaction witness bytes",
                limit: byte_limit - 1,
            })
        );
    }
    assert_eq!(
        TransactionIds::decode_exact(
            &extended(&[0, 1, 2, 0xaa, 0xbb]),
            DecodeLimits {
                max_witness_item_bytes: 1,
                ..limits()
            }
        ),
        Err(DecodeError::LimitExceeded {
            resource: "transaction witness item bytes",
            limit: 1,
        })
    );
}

#[test]
fn multi_byte_witness_counts_and_lengths_are_included_in_aggregate_budgets() {
    // First input: 253 empty items. Second: one 253-byte item.
    let mut witness = vec![0xfd, 0xfd, 0];
    witness.resize(3 + 253, 0);
    witness.extend_from_slice(&[1, 0xfd, 0xfd, 0]);
    witness.resize(witness.len() + 253, 0xaa);
    let bytes = extended(&witness);
    let exact_limits = DecodeLimits {
        max_witness_items: 254,
        max_witness_item_bytes: 253,
        max_witness_bytes: witness.len(),
        ..limits()
    };
    assert!(TransactionIds::decode_exact(&bytes, exact_limits).is_ok());
    for (restricted, resource, limit) in [
        (
            DecodeLimits {
                max_witness_items: 253,
                ..exact_limits
            },
            "transaction witness items",
            253,
        ),
        (
            DecodeLimits {
                max_witness_item_bytes: 252,
                ..exact_limits
            },
            "transaction witness item bytes",
            252,
        ),
        (
            DecodeLimits {
                max_witness_bytes: witness.len() - 1,
                ..exact_limits
            },
            "transaction witness bytes",
            witness.len() - 1,
        ),
    ] {
        assert_eq!(
            TransactionIds::decode_exact(&bytes, restricted),
            Err(DecodeError::LimitExceeded { resource, limit })
        );
    }
}

#[test]
fn flags_missing_inputs_and_existing_unsigned_contract() {
    for flag in [2, 3, 0x80, 0xff] {
        let mut bytes = vectors()[1].1.clone();
        bytes[5] = flag;
        assert_eq!(
            TransactionIds::decode_exact(&bytes, limits()),
            Err(DecodeError::UnknownWitnessFlags { flags: flag })
        );
    }
    for bytes in [hex("01000000000000000000"), hex("010000000001000000000000")] {
        assert_eq!(
            TransactionIds::decode_exact(&bytes, limits()),
            Err(DecodeError::MissingInputs)
        );
    }
    let unsigned = hex("01000000000000000000");
    assert!(TxRef::decode_unsigned_exact(&unsigned, limits()).is_ok());
}

#[test]
fn compact_size_is_canonical_in_every_wire_section() {
    let all = vectors();
    // Input count/script, output count/script; then extended input and witness counts/length.
    for (bytes, positions) in [
        (&all[0].1, &[4, 41, 82, 87, 96][..]),
        (&all[1].1, &[4, 6, 43, 84, 89, 98, 100, 101, 102][..]),
    ] {
        for &pos in positions {
            for prefix in [0xfd, 0xfe, 0xff] {
                let mut bad = bytes.clone();
                let width = match prefix {
                    0xfd => 2,
                    0xfe => 4,
                    _ => 8,
                };
                let mut nonminimal = vec![prefix, bytes[pos]];
                nonminimal.resize(width + 1, 0);
                bad.splice(pos..pos + 1, nonminimal);
                assert_eq!(
                    TransactionIds::decode_exact(&bad, limits()),
                    Err(DecodeError::NonMinimalCompactSize { offset: pos })
                );
            }
        }
    }
}

#[test]
fn shared_body_budgets_and_hostile_counts() {
    let bytes = &vectors()[0].1;
    for (restricted, resource, limit) in [
        (
            DecodeLimits {
                max_inputs: 1,
                ..limits()
            },
            "transaction inputs",
            1,
        ),
        (
            DecodeLimits {
                max_outputs: 0,
                ..limits()
            },
            "transaction outputs",
            0,
        ),
        (
            DecodeLimits {
                max_script_bytes: 0,
                ..limits()
            },
            "output script bytes",
            0,
        ),
    ] {
        assert_eq!(
            TransactionIds::decode_exact(bytes, restricted),
            Err(DecodeError::LimitExceeded { resource, limit })
        );
    }
    // Huge canonical counts cannot trigger count-sized loops or reservations.
    let mut hostile = hex("01000000ff");
    hostile.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(
        TransactionIds::decode_exact(
            &hostile,
            DecodeLimits {
                max_inputs: usize::MAX,
                ..limits()
            }
        )
        .is_err()
    );
    for offset in [100, 101, 102] {
        let mut hostile = vectors()[1].1.clone();
        let mut count = vec![0xff];
        count.extend_from_slice(&u64::MAX.to_le_bytes());
        hostile.splice(offset..offset + 1, count);
        assert!(
            TransactionIds::decode_exact(
                &hostile,
                DecodeLimits {
                    max_witness_items: usize::MAX,
                    max_witness_item_bytes: usize::MAX,
                    max_witness_bytes: usize::MAX,
                    ..limits()
                }
            )
            .is_err()
        );
    }
}

#[test]
fn arbitrary_input_counts_zero_outputs_and_original_signed_body() {
    // Exercise canonical multi-byte vin counts and a witness stack per input.
    for count in [1usize, 3, 253] {
        let mut bytes = hex("feffffff0001");
        if count < 253 {
            bytes.push(count as u8);
        } else {
            bytes.extend_from_slice(&[0xfd, 0xfd, 0]);
        }
        for index in 0..count {
            bytes.extend_from_slice(&[0x11; 32]);
            bytes.extend_from_slice(&(index as u32).to_le_bytes());
            bytes.extend_from_slice(&[2, 0xab, 0xcd]); // original scriptSig
            bytes.extend_from_slice(&[0xff; 4]);
        }
        bytes.push(0); // no outputs: structural identity, not payment policy
        let body_end = bytes.len();
        bytes.resize(body_end + count, 0); // all zero-element witness stacks
        bytes.extend_from_slice(&0xfedcba98u32.to_le_bytes());
        let ids = TransactionIds::decode_exact(&bytes, limits()).unwrap();
        assert_eq!(
            TransactionIds::decode_canonical_exact(&bytes, limits()),
            Err(CanonicalTransactionError::SuperfluousWitness)
        );
        let mut legacy = bytes[..4].to_vec();
        legacy.extend_from_slice(&bytes[6..body_end]);
        legacy.extend_from_slice(&bytes[bytes.len() - 4..]);
        assert_eq!(ids.txid, Txid::from_legacy_bytes(&legacy));
        assert_eq!(ids.wtxid, Wtxid::from_wire_bytes(ids.txid.to_wire_bytes()));
        assert_eq!(
            TxRef::decode_exact(&legacy, limits())
                .unwrap()
                .input_count(),
            count
        );
        assert_eq!(
            TransactionIds::decode_exact(
                &bytes,
                DecodeLimits {
                    max_script_bytes: 1,
                    ..limits()
                }
            ),
            Err(DecodeError::LimitExceeded {
                resource: "input script bytes",
                limit: 1
            })
        );
    }
}
