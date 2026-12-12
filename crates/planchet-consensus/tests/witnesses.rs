#![cfg(feature = "alloc")]
//! The witness stacks of a transaction, from `TxRef::witnesses`.
use planchet_consensus::transaction::encode_compact_size;
use planchet_consensus::{DecodeOptions, TxRef};

const VECTORS: &str = include_str!("fixtures/wire-txids-vectors.txt");

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn stacks(tx: &TxRef<'_>) -> Vec<Vec<Vec<u8>>> {
    tx.witnesses()
        .map(|stack| stack.map(<[u8]>::to_vec).collect())
        .collect()
}

/// A transaction with two inputs and one output, in the extended form with
/// `witnesses`, or in the legacy form if `witnesses` is `None`.
fn transaction(witnesses: Option<&[&[&[u8]]]>) -> Vec<u8> {
    let mut tx = 2_i32.to_le_bytes().to_vec();
    if witnesses.is_some() {
        tx.extend_from_slice(&[0x00, 0x01]);
    }
    tx.push(2);
    for i in 0..2_u8 {
        tx.extend_from_slice(&[i + 1; 32]);
        tx.extend_from_slice(&u32::from(i).to_le_bytes());
        tx.push(0);
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    tx.push(1);
    tx.extend_from_slice(&5_u64.to_le_bytes());
    tx.extend_from_slice(&[1, 0x51]);
    for stack in witnesses.unwrap_or_default() {
        encode_compact_size(stack.len() as u64, &mut tx);
        for item in *stack {
            encode_compact_size(item.len() as u64, &mut tx);
            tx.extend_from_slice(item);
        }
    }
    tx.extend_from_slice(&0_u32.to_le_bytes());
    tx
}

#[test]
fn stacks_in_input_order() {
    let big = vec![0xab; 300];
    let witnesses: &[&[&[u8]]] = &[&[&[1, 2], &[], &big], &[&[3]]];
    let bytes = transaction(Some(witnesses));
    let tx = TxRef::decode_exact_with(&bytes, DecodeOptions::core_exact()).unwrap();
    assert_eq!(
        stacks(&tx),
        vec![vec![vec![1, 2], vec![], big.clone()], vec![vec![3]]]
    );
    let mut all = tx.witnesses();
    assert_eq!(all.len(), 2);
    let first = all.next().unwrap();
    assert_eq!(first.len(), 3);
    assert_eq!(all.len(), 1);
    assert_eq!(all.next().unwrap().len(), 1);
    assert!(all.next().is_none());
    assert!(all.next().is_none());
    // The inputs and outputs read the same as without the witness.
    let legacy = transaction(None);
    let base = TxRef::decode_exact(&legacy, Default::default()).unwrap();
    assert!(
        tx.inputs()
            .map(|input| input.bytes())
            .eq(base.inputs().map(|input| input.bytes()))
    );
    assert_eq!(tx.outputs().count(), 1);
    assert_eq!(tx.lock_time(), 0);
}

#[test]
fn empty_stacks() {
    // An input with an empty stack beside one with items.
    let witnesses: &[&[&[u8]]] = &[&[], &[&[7]]];
    let bytes = transaction(Some(witnesses));
    let tx = TxRef::decode_exact_with(&bytes, DecodeOptions::core_exact()).unwrap();
    assert_eq!(stacks(&tx), vec![vec![], vec![vec![7]]]);
    // The legacy form: an empty stack for every input.
    let legacy = transaction(None);
    let tx = TxRef::decode_exact(&legacy, Default::default()).unwrap();
    assert_eq!(stacks(&tx), vec![Vec::<Vec<u8>>::new(), vec![]]);
    assert_eq!(tx.witnesses().len(), 2);
    assert!(tx.witnesses().all(|stack| stack.len() == 0));
}

/// Each of Core's vectors serializes back from its stripped parts and its
/// witness stacks.
#[test]
fn vectors_round_trip() {
    for line in VECTORS.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let (label, bytes) = (fields[0], hex(fields[1]));
        let tx = TxRef::decode_exact_with(&bytes, DecodeOptions::core_exact()).unwrap();
        let stacks = stacks(&tx);
        assert_eq!(stacks.len(), tx.input_count());
        if !tx.is_extended() {
            assert!(stacks.iter().all(Vec::is_empty), "{label}");
            continue;
        }
        assert_eq!(
            stacks.iter().any(|stack| !stack.is_empty()),
            tx.has_witness(),
            "{label}"
        );
        // Version, marker and flags, the lists, the stacks, the lock time.
        let mut rebuilt = bytes[..6].to_vec();
        let lists_end = tx.stripped_len() - 4 + 2;
        rebuilt.extend_from_slice(&bytes[6..lists_end]);
        for stack in &stacks {
            encode_compact_size(stack.len() as u64, &mut rebuilt);
            for item in stack {
                encode_compact_size(item.len() as u64, &mut rebuilt);
                rebuilt.extend_from_slice(item);
            }
        }
        rebuilt.extend_from_slice(&tx.lock_time().to_le_bytes());
        assert_eq!(rebuilt, bytes, "{label}");
    }
}
