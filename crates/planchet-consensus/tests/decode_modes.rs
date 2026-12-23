//! The two decode policies, the Core-exact limits and Core's checks after
//! the read, including the AuxPoW parent transaction.
use planchet_consensus::{
    BlockCheckError, BlockRef, DecodeError, DecodeLimits, DecodeOptions, DecodePolicy, MAX_SIZE,
    MerkleError, RejectReason, Strictness, TransactionIds, TxRef, check::MAX_BLOCK_BASE_SIZE,
    check_block, check_block_witness, check_transaction, header::BASE_HEADER_LEN,
    merkle_root_and_mutation, merkle_root_checked,
};
use planchet_primitives::{Txid, sha256d};

const NATIVE_BLOCKS: &[&[u8]] = &[
    include_bytes!("fixtures/regtest-genesis.bin"),
    include_bytes!("fixtures/regtest-1.bin"),
    include_bytes!("fixtures/regtest-105.bin"),
    include_bytes!("fixtures/mainnet-genesis.bin"),
    include_bytes!("fixtures/testnet-genesis.bin"),
    include_bytes!("fixtures/dogeos-regtest-429.bin"),
    include_bytes!("fixtures/dogeos-regtest-430.bin"),
    include_bytes!("fixtures/dogeos-regtest-431.bin"),
    include_bytes!("fixtures/dogeos-regtest-432.bin"),
    include_bytes!("fixtures/dogeos-regtest-433.bin"),
    include_bytes!("fixtures/dogeos-regtest-434.bin"),
];
const AUXPOW: &[u8] = include_bytes!("fixtures/regtest-106-auxpow.bin");
const VECTORS: &str = include_str!("fixtures/wire-txids-vectors.txt");

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// Label, wire bytes, RPC txid and RPC witness hash of each Core vector.
fn vectors() -> Vec<(&'static str, Vec<u8>, &'static str, &'static str)> {
    VECTORS
        .lines()
        .map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            (f[0], hex(f[1]), f[2], f[3])
        })
        .collect()
}

fn core() -> DecodeOptions {
    DecodeOptions::core_exact()
}
fn strict(s: Strictness) -> DecodeOptions {
    DecodeOptions::new(DecodePolicy::Strict(s), DecodeLimits::core())
}
fn only_legacy() -> Strictness {
    let mut s = Strictness::none();
    s.legacy_block_transactions = true;
    s
}
fn only_nonempty() -> Strictness {
    let mut s = Strictness::none();
    s.nonempty_lists = true;
    s
}
/// Every strict configuration, each with the Core-exact budgets.
fn strictnesses() -> [Strictness; 4] {
    [
        Strictness::all(),
        Strictness::none(),
        only_legacy(),
        only_nonempty(),
    ]
}

fn compact(n: usize, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

/// A legacy transaction: inputs of (prevout, scriptSig), outputs of (value, script).
fn tx(inputs: &[([u8; 36], &[u8])], outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut b = 1u32.to_le_bytes().to_vec();
    compact(inputs.len(), &mut b);
    for (prevout, script) in inputs {
        b.extend_from_slice(prevout);
        compact(script.len(), &mut b);
        b.extend_from_slice(script);
        b.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    compact(outputs.len(), &mut b);
    for (value, script) in outputs {
        b.extend_from_slice(&value.to_le_bytes());
        compact(script.len(), &mut b);
        b.extend_from_slice(script);
    }
    b.extend_from_slice(&0u32.to_le_bytes());
    b
}
fn null_prevout() -> [u8; 36] {
    let mut p = [0; 36];
    p[32..].copy_from_slice(&u32::MAX.to_le_bytes());
    p
}
fn prevout(n: u8) -> [u8; 36] {
    let mut p = [n; 36];
    p[32..].copy_from_slice(&0u32.to_le_bytes());
    p
}
fn coinbase() -> Vec<u8> {
    tx(&[(null_prevout(), &[0x51, 0x51])], &[(50, &[0x51])])
}
fn spend(n: u8) -> Vec<u8> {
    tx(&[(prevout(n), &[])], &[(1, &[0x51])])
}

/// A native block over `txs`. With `root`, the header commits to the root
/// that Core computes for the transactions.
fn block(txs: &[Vec<u8>], root: bool) -> Vec<u8> {
    let mut b = NATIVE_BLOCKS[1][..80].to_vec();
    if root {
        let ids = txs
            .iter()
            .map(|t| TxRef::decode_exact_with(t, core()).unwrap().txid());
        let (root, _) = merkle_root_and_mutation(ids).unwrap();
        b[36..68].copy_from_slice(&root.to_wire_bytes());
    }
    compact(txs.len(), &mut b);
    for t in txs {
        b.extend_from_slice(t);
    }
    b
}

#[test]
fn defaults_keep_the_strict_policy_and_the_wallet_budgets() {
    assert_eq!(
        DecodePolicy::default(),
        DecodePolicy::Strict(Strictness::all())
    );
    assert_eq!(Strictness::default(), Strictness::all());
    let options = DecodeOptions::default();
    assert_eq!(options.policy, DecodePolicy::default());
    assert_eq!(options.limits, DecodeLimits::default());
    assert_eq!(core().policy, DecodePolicy::CoreExact);
    let limits = DecodeLimits::core();
    assert_eq!(MAX_SIZE, 0x0200_0000);
    for count in [
        limits.max_inputs,
        limits.max_outputs,
        limits.max_script_bytes,
        limits.max_block_txs,
        limits.max_witness_item_bytes,
    ] {
        assert_eq!(count, MAX_SIZE);
    }
    assert_eq!(limits.max_tx_bytes, usize::MAX);
    assert_eq!(limits.max_block_bytes, usize::MAX);
}

#[test]
fn every_fixture_decodes_identically_in_both_policies() {
    for raw in NATIVE_BLOCKS {
        let old = BlockRef::decode_exact(raw, DecodeLimits::default()).unwrap();
        let new = BlockRef::decode_exact_with(raw, core()).unwrap();
        assert_eq!(old.header(), new.header());
        assert!(old.txids().eq(new.txids()));
        assert!(old.transactions().eq(new.transactions()));
        assert_eq!(check_block(&new), Ok(()));
        assert_eq!(check_block_witness(&new), Ok(()));
        for t in new.transactions() {
            assert_eq!(
                TxRef::decode_exact(t.bytes(), DecodeLimits::default()),
                Ok(t)
            );
            assert_eq!(t.wtxid().to_wire_bytes(), t.txid().to_wire_bytes());
            assert_eq!(t.stripped_len(), t.bytes().len());
        }
    }
}

#[test]
fn legacy_block_transactions_witness() {
    for (label, bytes, txid, wtxid) in vectors() {
        let exact = TxRef::decode_exact_with(&bytes, core()).unwrap();
        assert_eq!(exact.txid().to_string(), txid);
        assert_eq!(exact.wtxid().to_string(), wtxid);
        assert_eq!(exact.has_witness(), label == "witness");
        assert_eq!(exact.is_extended(), label != "legacy");
        assert_eq!(exact.input_count(), 2);
        let ids = TransactionIds::decode_exact_with(&bytes, core()).unwrap();
        assert_eq!(ids.txid, exact.txid());
        assert_eq!(ids.wtxid, exact.wtxid());
        if label == "legacy" {
            continue;
        }
        // Stripped length: without the marker, flags and witness stacks.
        assert_eq!(exact.stripped_len(), vectors()[0].1.len());
        for s in [Strictness::all(), only_legacy()] {
            assert_eq!(
                TxRef::decode_exact_with(&bytes, strict(s)),
                Err(DecodeError::WitnessNotAllowed)
            );
        }
        let mut cleared = Strictness::all();
        cleared.legacy_block_transactions = false;
        assert_eq!(TxRef::decode_exact_with(&bytes, strict(cleared)), Ok(exact));
        assert!(DecodeError::WitnessNotAllowed.is_stricter_than_core());

        let raw = block(&[coinbase(), bytes.clone()], true);
        assert_eq!(
            BlockRef::decode_exact(&raw, DecodeLimits::default()),
            Err(DecodeError::WitnessNotAllowed)
        );
        let decoded = BlockRef::decode_exact_with(&raw, strict(cleared)).unwrap();
        let exact_block = BlockRef::decode_exact_with(&raw, core()).unwrap();
        assert!(decoded.transactions().eq(exact_block.transactions()));
        assert_eq!(decoded.check_tx_merkle_root(), Ok(()));
        let witness = check_block_witness(&exact_block);
        if label == "witness" {
            assert_eq!(
                witness,
                Err(BlockCheckError {
                    reason: RejectReason::UnexpectedWitness,
                    tx_index: Some(1)
                })
            );
            assert!(RejectReason::UnexpectedWitness.corruption_possible());
        } else {
            assert_eq!(witness, Ok(()));
        }
    }
}

#[test]
fn nonempty_lists_witness() {
    // Flags 00 after the empty input list: no inputs and no outputs.
    let empty = hex("01000000000000000000");
    let exact = TxRef::decode_exact_with(&empty, core()).unwrap();
    assert_eq!((exact.input_count(), exact.output_count()), (0, 0));
    assert!(!exact.is_extended());
    assert_eq!(exact.txid().to_wire_bytes(), sha256d(&empty));
    assert_eq!(exact.lock_time(), 0);
    assert_eq!(exact.inputs().count() + exact.outputs().count(), 0);
    assert_eq!(check_transaction(&exact), Err(RejectReason::VinEmpty));
    let mut cleared = Strictness::all();
    cleared.nonempty_lists = false;
    assert_eq!(TxRef::decode_exact_with(&empty, strict(cleared)), Ok(exact));
    for s in [Strictness::all(), only_nonempty()] {
        assert_eq!(
            TxRef::decode_exact_with(&empty, strict(s)),
            Err(DecodeError::MissingInputs)
        );
        assert_eq!(
            TransactionIds::decode_exact_with(&empty, strict(s)),
            Err(DecodeError::MissingInputs)
        );
    }
    assert_eq!(
        TransactionIds::decode_exact_with(&empty, core())
            .unwrap()
            .txid,
        exact.txid()
    );
    // Flags 01 and an empty second input list: outputs follow, no stacks.
    let outputs_only = hex("010000000001000101000000000000000151" /* one output */);
    let mut outputs_only = outputs_only;
    outputs_only.extend_from_slice(&[0; 4]);
    let exact = TxRef::decode_exact_with(&outputs_only, core()).unwrap();
    assert_eq!((exact.input_count(), exact.output_count()), (0, 1));
    assert!(exact.is_extended() && !exact.has_witness());
    let mut stripped = hex("0100000000");
    stripped.extend_from_slice(&outputs_only[7..]);
    assert_eq!(exact.txid().to_wire_bytes(), sha256d(&stripped));
    assert_eq!(exact.stripped_len(), stripped.len());
    assert_eq!(
        TransactionIds::decode_exact(&outputs_only, DecodeLimits::default()),
        Err(DecodeError::MissingInputs)
    );
    let mut s = Strictness::none();
    s.nonempty_lists = false;
    assert!(TxRef::decode_exact_with(&outputs_only, strict(s)).is_ok());

    // A block with no transactions.
    let raw = block(&[], false);
    assert_eq!(
        BlockRef::decode_exact(&raw, DecodeLimits::default()),
        Err(DecodeError::EmptyBlock)
    );
    assert!(DecodeError::EmptyBlock.is_stricter_than_core());
    let exact = BlockRef::decode_exact_with(&raw, core()).unwrap();
    assert_eq!(exact.tx_count(), 0);
    assert!(BlockRef::decode_exact_with(&raw, strict(cleared)).is_ok());
    assert_eq!(exact.check_tx_merkle_root(), Err(MerkleError::Empty));
    // Core's root of no leaves is zero.
    assert_eq!(
        check_block(&exact).unwrap_err().reason,
        RejectReason::MerkleRoot
    );
    let mut zero_root = raw.clone();
    zero_root[36..68].fill(0);
    let exact = BlockRef::decode_exact_with(&zero_root, core()).unwrap();
    assert_eq!(
        check_block(&exact).unwrap_err().reason,
        RejectReason::BlockLength
    );
    // A block of ten-byte transactions passes the size preflight.
    let raw = block(&[empty.clone(), empty.clone(), empty], false);
    assert_eq!(
        BlockRef::decode_exact_with(&raw, core())
            .unwrap()
            .tx_count(),
        3
    );
}

#[test]
fn core_limits_accept_counts_beyond_the_wallet_budgets() {
    let outputs: Vec<(u64, &[u8])> = vec![(1, &[]); 100_001];
    let big = tx(&[(prevout(1), &[])], &outputs);
    let error = TxRef::decode_exact(&big, DecodeLimits::default()).unwrap_err();
    assert!(matches!(error, DecodeError::LimitExceeded { .. }));
    assert!(error.is_stricter_than_core());
    let exact = TxRef::decode_exact_with(&big, core()).unwrap();
    assert_eq!(exact.output_count(), 100_001);
    assert_eq!(
        TxRef::decode_exact_with(&big, strict(Strictness::all())),
        Ok(exact)
    );
    let raw = block(&[coinbase(), big], true);
    assert!(BlockRef::decode_exact(&raw, DecodeLimits::default()).is_err());
    let exact = BlockRef::decode_exact_with(&raw, core()).unwrap();
    assert_eq!(check_block(&exact), Ok(()));
}

/// Replace the parent transaction only. These checks do not validate PoW.
fn auxpow_with_parent(parent: &[u8]) -> Vec<u8> {
    let fixture = BlockRef::decode_exact_with(AUXPOW, core()).unwrap();
    let old = fixture.header().auxpow().unwrap().coinbase();
    let tail = &AUXPOW[BASE_HEADER_LEN + old.bytes().len()..];
    [&AUXPOW[..BASE_HEADER_LEN], parent, tail].concat()
}

#[test]
fn auxpow_uses_the_same_parent_budgets_in_both_policies() {
    let outputs: Vec<(u64, &[u8])> = vec![(0, &[]); 100_001];
    let raw = auxpow_with_parent(&tx(&[(null_prevout(), &[1, 1])], &outputs));
    assert!(raw.len() < MAX_BLOCK_BASE_SIZE);
    let wallet = DecodeLimits::default();
    for policy in [DecodePolicy::default(), DecodePolicy::CoreExact] {
        assert!(matches!(
            BlockRef::decode_exact_with(&raw, DecodeOptions::new(policy, wallet)),
            Err(DecodeError::LimitExceeded { limit: 100_000, .. })
        ));
    }
    let strict_block = BlockRef::decode_exact_with(&raw, strict(Strictness::all())).unwrap();
    let exact = BlockRef::decode_exact_with(&raw, core()).unwrap();
    assert_eq!(strict_block.header(), exact.header());
    assert_eq!(
        exact.header().auxpow().unwrap().coinbase().output_count(),
        100_001
    );
}

#[test]
fn auxpow_parent_shape_is_stricter_than_core() {
    let raw = auxpow_with_parent(&spend(1));
    let error = BlockRef::decode_exact_with(&raw, core()).unwrap_err();
    assert_eq!(error, DecodeError::NotCoinbase);
    assert!(error.is_stricter_than_core());
}

fn parent_with_witness(plain: &[u8], stack: &[u8]) -> Vec<u8> {
    let locktime = plain.len() - 4;
    [
        &plain[..4],
        &[0, 1],
        &plain[4..locktime],
        stack,
        &plain[locktime..],
    ]
    .concat()
}

#[test]
fn auxpow_core_counts_are_bounded_even_with_relaxed_byte_limits() {
    let mut options = core();
    options.limits.max_header_bytes = usize::MAX;
    options.limits.max_parent_coinbase_bytes = usize::MAX;
    let plain = coinbase();
    // Only the CompactSize is needed. Core rejects it before reading any item.
    let mut count = Vec::new();
    compact(MAX_SIZE + 1, &mut count);
    let raw = auxpow_with_parent(&parent_with_witness(&plain, &count));
    assert_eq!(
        BlockRef::decode_exact_with(&raw, options).unwrap_err(),
        DecodeError::SizeTooLarge {
            offset: plain.len() - 4 + 2
        }
    );

    // The branch count follows the parent transaction and its block hash.
    options.limits.max_merkle_branch_hashes = usize::MAX;
    let mut raw = auxpow_with_parent(&plain);
    let branch = plain.len() + 32;
    let start = BASE_HEADER_LEN + branch;
    raw[start..start + count.len()].copy_from_slice(&count);
    assert_eq!(
        BlockRef::decode_exact_with(&raw, options).unwrap_err(),
        DecodeError::SizeTooLarge { offset: branch }
    );
}

#[test]
fn auxpow_base_size_excludes_only_the_parent_witness_encoding() {
    let parent = |n| tx(&[(null_prevout(), &[1, 1])], &[(0, &vec![0; n])]);
    // Growing the output script from empty to nearly 1 MB adds four length bytes.
    let overhead = auxpow_with_parent(&parent(0)).len() + 4;
    for base_size in [MAX_BLOCK_BASE_SIZE, MAX_BLOCK_BASE_SIZE + 1] {
        let plain = parent(base_size - overhead);
        assert_eq!(auxpow_with_parent(&plain).len(), base_size);
        // Both a zero-element stack and a nonempty stack carry marker and flags.
        for stack in [&[0][..], &[1, 1, 42]] {
            let raw = auxpow_with_parent(&parent_with_witness(&plain, stack));
            let block = BlockRef::decode_exact_with(&raw, core()).unwrap();
            let result = check_block(&block).map_err(|error| error.reason);
            if base_size == MAX_BLOCK_BASE_SIZE {
                assert_eq!(result, Ok(()));
            } else {
                assert_eq!(result, Err(RejectReason::BlockLength));
            }
        }
    }
}

#[test]
fn counts_above_max_size_are_read_errors_of_core() {
    for (count, expected) in [
        (MAX_SIZE + 1, Some(DecodeError::SizeTooLarge { offset: 4 })),
        (MAX_SIZE, None),
    ] {
        let mut bytes = 1u32.to_le_bytes().to_vec();
        compact(count, &mut bytes);
        let error = TxRef::decode_exact_with(&bytes, core()).unwrap_err();
        match expected {
            Some(expected) => {
                assert_eq!(error, expected);
                assert!(!error.is_stricter_than_core());
            }
            None => assert!(matches!(error, DecodeError::UnexpectedEof { .. })),
        }
    }
    let mut raw = NATIVE_BLOCKS[1][..80].to_vec();
    compact(MAX_SIZE + 1, &mut raw);
    assert_eq!(
        BlockRef::decode_exact_with(&raw, core()),
        Err(DecodeError::SizeTooLarge { offset: 80 })
    );
    for error in [
        DecodeError::UnexpectedEof { offset: 0 },
        DecodeError::NonMinimalCompactSize { offset: 0 },
        DecodeError::TrailingBytes {
            consumed: 1,
            total: 2,
        },
        DecodeError::UnknownWitnessFlags { flags: 2 },
    ] {
        assert!(!error.is_stricter_than_core());
    }
    // Unknown flags fail in every policy.
    let mut flags = vectors()[1].1.clone();
    flags[5] = 3;
    assert_eq!(
        TxRef::decode_exact_with(&flags, core()),
        Err(DecodeError::UnknownWitnessFlags { flags: 3 })
    );
}

#[test]
fn prefix_decoding_reports_the_consumed_length() {
    for (_, bytes, _, _) in vectors() {
        let mut long = bytes.clone();
        long.extend_from_slice(&[0xab; 7]);
        let (tx, consumed) = TxRef::decode_prefix_with(&long, core()).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(tx.bytes(), bytes.as_slice());
        assert!(matches!(
            TxRef::decode_exact_with(&long, core()),
            Err(DecodeError::TrailingBytes { .. })
        ));
    }
}

#[test]
fn check_transaction_reports_core_reasons_in_order() {
    let cases: Vec<(Vec<u8>, Result<(), RejectReason>)> = vec![
        (coinbase(), Ok(())),
        (spend(1), Ok(())),
        (tx(&[(prevout(1), &[])], &[]), Err(RejectReason::VoutEmpty)),
        (
            tx(&[(prevout(1), &[])], &[(u64::MAX, &[])]),
            Err(RejectReason::VoutNegative),
        ),
        (
            tx(&[(prevout(1), &[])], &[(1_000_000_000_000_000_001, &[])]),
            Err(RejectReason::VoutTooLarge),
        ),
        (
            tx(&[(prevout(1), &[])], &[(1_000_000_000_000_000_000, &[])]),
            Ok(()),
        ),
        (
            tx(
                &[(prevout(1), &[])],
                &[
                    (600_000_000_000_000_000, &[]),
                    (400_000_000_000_000_001, &[]),
                ],
            ),
            Err(RejectReason::TxOutTotalTooLarge),
        ),
        (
            tx(&[(prevout(1), &[]), (prevout(1), &[0x51])], &[(1, &[])]),
            Err(RejectReason::InputsDuplicate),
        ),
        (
            tx(&[(prevout(1), &[]), (prevout(2), &[])], &[(1, &[])]),
            Ok(()),
        ),
        (
            tx(&[(null_prevout(), &[0x51])], &[(1, &[])]),
            Err(RejectReason::CoinbaseLength),
        ),
        (
            tx(&[(null_prevout(), &[0x51; 101])], &[(1, &[])]),
            Err(RejectReason::CoinbaseLength),
        ),
        (tx(&[(null_prevout(), &[0x51; 100])], &[(1, &[])]), Ok(())),
        (
            tx(&[(prevout(1), &[]), (null_prevout(), &[])], &[(1, &[])]),
            Err(RejectReason::PrevoutNull),
        ),
        (
            tx(&[(prevout(1), &[])], &[(1, &vec![0x51; super_size()][..])]),
            Err(RejectReason::Oversize),
        ),
    ];
    for (bytes, expected) in cases {
        let decoded = TxRef::decode_exact_with(&bytes, core()).unwrap();
        assert_eq!(check_transaction(&decoded), expected);
    }
    let reasons = [
        (RejectReason::VinEmpty, "bad-txns-vin-empty", 10, false),
        (
            RejectReason::PrevoutNull,
            "bad-txns-prevout-null",
            10,
            false,
        ),
        (RejectReason::MerkleRoot, "bad-txnmrklroot", 100, true),
        (
            RejectReason::DuplicateTransactions,
            "bad-txns-duplicate",
            100,
            true,
        ),
        (RejectReason::BlockSigops, "bad-blk-sigops", 100, false),
    ];
    for (reason, text, score, corruption) in reasons {
        assert_eq!(reason.as_str(), text);
        assert_eq!(reason.to_string(), text);
        assert_eq!(reason.dos_score(), score);
        assert_eq!(reason.corruption_possible(), corruption);
    }
}

/// An output script that makes the stripped transaction exceed 1,000,000 bytes.
fn super_size() -> usize {
    1_000_000
}

#[test]
fn check_block_reports_core_reasons_in_order() {
    let ok = block(&[coinbase(), spend(1), spend(2)], true);
    let decoded = BlockRef::decode_exact_with(&ok, core()).unwrap();
    assert_eq!(check_block(&decoded), Ok(()));

    // The root is compared before the mutation test, as Core does.
    let txs = [coinbase(), spend(1), spend(2), spend(2)];
    let mut mutated = block(&txs, true);
    let decoded = BlockRef::decode_exact_with(&mutated, core()).unwrap();
    assert_eq!(
        check_block(&decoded).unwrap_err().reason,
        RejectReason::DuplicateTransactions
    );
    assert_eq!(decoded.check_tx_merkle_root(), Err(MerkleError::Mutated));
    // Its root equals that of the block without the repeated tail.
    let short = block(&txs[..3], true);
    let short = BlockRef::decode_exact_with(&short, core()).unwrap();
    assert_eq!(decoded.header().base(), short.header().base());
    mutated[36] ^= 1;
    let decoded = BlockRef::decode_exact_with(&mutated, core()).unwrap();
    assert_eq!(
        check_block(&decoded).unwrap_err().reason,
        RejectReason::MerkleRoot
    );
    assert!(matches!(
        decoded.check_tx_merkle_root(),
        Err(MerkleError::RootMismatch { .. })
    ));

    let cases = [
        (vec![spend(1)], RejectReason::CoinbaseMissing, None),
        (
            vec![coinbase(), spend(1), coinbase()],
            RejectReason::CoinbaseMultiple,
            None,
        ),
        (
            vec![coinbase(), tx(&[(prevout(1), &[])], &[])],
            RejectReason::VoutEmpty,
            Some(1),
        ),
        (
            vec![
                coinbase(),
                tx(
                    &[(prevout(1), &[])],
                    &[(1, &[0xae; 1_001][..])], // 1,001 multisig opcodes count 20,020
                ),
            ],
            RejectReason::BlockSigops,
            None,
        ),
        (
            vec![
                coinbase(),
                tx(&[(prevout(1), &[])], &[(1, &vec![0x51; 999_800][..])]),
            ],
            RejectReason::BlockLength,
            None,
        ),
    ];
    for (txs, reason, tx_index) in cases {
        let raw = block(&txs, true);
        let decoded = BlockRef::decode_exact_with(&raw, core()).unwrap();
        assert_eq!(
            check_block(&decoded),
            Err(BlockCheckError { reason, tx_index })
        );
    }
    // 1,000 multisig opcodes reach the bound exactly: 20,000 * 4 = 80,000.
    let raw = block(
        &[
            coinbase(),
            tx(&[(prevout(1), &[])], &[(1, &[0xae; 1_000][..])]),
        ],
        true,
    );
    let decoded = BlockRef::decode_exact_with(&raw, core()).unwrap();
    assert_eq!(check_block(&decoded), Ok(()));
    // A malformed push ends the count: the opcodes after it are not counted.
    let mut script = vec![0xae; 10];
    script.extend_from_slice(&[0x4e, 0xff, 0xff, 0xff, 0x7f]);
    script.extend_from_slice(&[0xae; 2_000]);
    let raw = block(
        &[coinbase(), tx(&[(prevout(1), &[])], &[(1, &script)])],
        true,
    );
    let decoded = BlockRef::decode_exact_with(&raw, core()).unwrap();
    assert_eq!(check_block(&decoded), Ok(()));
}

#[test]
fn merkle_root_and_mutation_matches_the_checked_root() {
    let leaves: Vec<_> = (1..=40u8).map(|n| Txid::from_wire_bytes([n; 32])).collect();
    for n in 1..=leaves.len() {
        let (root, mutated) = merkle_root_and_mutation(leaves[..n].iter().copied()).unwrap();
        assert!(!mutated);
        assert_eq!(Ok(root), merkle_root_checked(leaves[..n].iter().copied()));
        // Repeating an odd tail gives the same root, flagged as mutated.
        if n % 2 == 1 && n > 1 {
            let mut repeated = leaves[..n].to_vec();
            repeated.push(leaves[n - 1]);
            assert_eq!(merkle_root_and_mutation(repeated).unwrap(), (root, true));
        }
    }
    assert_eq!(
        merkle_root_and_mutation([]).unwrap(),
        (
            planchet_primitives::MerkleRoot::from_wire_bytes([0; 32]),
            false
        )
    );
}

/// A small deterministic generator (xorshift64*), so runs are reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    for _ in 0..=rng.below(3) {
        let at = rng.below(bytes.len() + 1);
        let fill = [0x00, 0x01, 0x02, 0xfd, 0xfe, 0xff][rng.below(6)];
        match rng.below(6) {
            0 if at < bytes.len() => bytes[at] = rng.next() as u8,
            1 if at < bytes.len() => bytes[at] = fill,
            2 => bytes.insert(at, fill),
            3 if at < bytes.len() => {
                bytes.remove(at);
            }
            4 => bytes.truncate(at),
            _ => {
                // Insert the marker and flags.
                bytes.splice(at..at, [0x00, 0x01]);
            }
        }
    }
    bytes
}

fn tx_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = vectors().into_iter().map(|v| v.1).collect();
    seeds.push(hex("01000000000000000000"));
    seeds.push(coinbase());
    seeds.push(tx(
        &[(prevout(3), &[0x51, 0x52])],
        &[(5, &[0x51]), (6, &[])],
    ));
    for raw in NATIVE_BLOCKS {
        let block = BlockRef::decode_exact(raw, DecodeLimits::default()).unwrap();
        seeds.extend(block.transactions().map(|t| t.bytes().to_vec()));
    }
    seeds
}

fn same_tx(a: &TxRef<'_>, b: &TxRef<'_>) {
    assert_eq!(a, b);
    assert_eq!(a.txid(), b.txid());
    assert_eq!(a.wtxid(), b.wtxid());
    assert!(a.inputs().eq(b.inputs()));
    assert!(a.outputs().eq(b.outputs()));
}

/// Layer 3: for generated bytes, strict acceptance implies Core-exact
/// acceptance with equal fields and consumed length, for every strict
/// configuration within the Core-exact envelope. With no strict field, the
/// strict policy accepts exactly what the Core-exact policy accepts.
#[test]
fn strict_acceptance_implies_core_exact_acceptance() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let seeds = tx_seeds();
    let mut accepted = [0usize; 2];
    for round in 0..40_000 {
        let seed = &seeds[round % seeds.len()];
        let bytes = mutate(&mut rng, seed);
        let exact = TxRef::decode_prefix_with(&bytes, core());
        let exact_ids = TransactionIds::decode_exact_with(&bytes, core());
        accepted[usize::from(exact.is_ok())] += 1;
        for s in strictnesses() {
            if let Ok((tx, consumed)) = TxRef::decode_prefix_with(&bytes, strict(s)) {
                let (exact, exact_consumed) = exact.expect("Core-exact accepts");
                assert_eq!(consumed, exact_consumed);
                same_tx(&tx, &exact);
            }
            if let Ok(ids) = TransactionIds::decode_exact_with(&bytes, strict(s)) {
                assert_eq!(Ok(ids), exact_ids);
            }
            if s == Strictness::none() {
                assert_eq!(
                    TxRef::decode_prefix_with(&bytes, strict(s)).is_ok(),
                    exact.is_ok()
                );
                assert_eq!(
                    TransactionIds::decode_exact_with(&bytes, strict(s)).is_ok(),
                    exact_ids.is_ok()
                );
            }
        }
        // The wallet budgets lie within the Core-exact envelope.
        if let Ok((tx, _)) = TxRef::decode_prefix(&bytes, DecodeLimits::default()) {
            same_tx(&tx, &exact.unwrap().0);
        }
        if let Ok(ids) = TransactionIds::decode_exact(&bytes, DecodeLimits::default()) {
            assert_eq!(Ok(ids), exact_ids);
        }
    }
    // The generator reaches both outcomes.
    assert!(accepted[0] > 1_000 && accepted[1] > 1_000, "{accepted:?}");
}

#[test]
fn strict_block_acceptance_implies_core_exact_acceptance() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut seeds: Vec<Vec<u8>> = NATIVE_BLOCKS.iter().map(|b| b.to_vec()).collect();
    seeds.push(AUXPOW.to_vec());
    seeds.push(block(&[coinbase(), vectors()[1].1.clone()], true));
    seeds.push(block(&[hex("01000000000000000000")], false));
    let mut accepted = [0usize; 2];
    for round in 0..20_000 {
        let seed = &seeds[round % seeds.len()];
        let bytes = mutate(&mut rng, seed);
        let exact = BlockRef::decode_exact_with(&bytes, core());
        accepted[usize::from(exact.is_ok())] += 1;
        for s in strictnesses() {
            let strict_block = BlockRef::decode_exact_with(&bytes, strict(s));
            if let Ok(block) = &strict_block {
                let exact = exact.as_ref().expect("Core-exact accepts");
                assert_eq!(block.header(), exact.header());
                assert_eq!(block.tx_count(), exact.tx_count());
                assert!(block.transactions().eq(exact.transactions()));
            }
            if s == Strictness::none() {
                assert_eq!(strict_block.is_ok(), exact.is_ok());
            }
        }
        if let Ok(block) = BlockRef::decode_exact(&bytes, DecodeLimits::default()) {
            assert!(block.transactions().eq(exact.unwrap().transactions()));
        }
    }
    assert!(accepted[0] > 1_000 && accepted[1] > 100, "{accepted:?}");
}
