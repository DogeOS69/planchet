use planchet_consensus::legacy_transaction_encoded_len;

#[test]
fn zero_and_mixed_script_lengths() {
    assert_eq!(legacy_transaction_encoded_len([], []), Some(10));
    assert_eq!(legacy_transaction_encoded_len([0], []), Some(51));
    assert_eq!(legacy_transaction_encoded_len([], [0]), Some(19));
    assert_eq!(
        legacy_transaction_encoded_len([0, 1, 252], [0, 25, 253]),
        Some(8 + 1 + 41 + 42 + 293 + 1 + 9 + 34 + 264),
    );
}

#[test]
fn compact_size_count_and_script_length_boundaries() {
    for (value, prefix) in [(252, 1), (253, 3), (65_535, 3), (65_536, 5)] {
        assert_eq!(
            legacy_transaction_encoded_len(core::iter::repeat_n(0, value), []),
            Some(8 + prefix + 41 * value + 1),
        );
        assert_eq!(
            legacy_transaction_encoded_len([], core::iter::repeat_n(0, value)),
            Some(8 + 1 + prefix + 9 * value),
        );
        assert_eq!(
            legacy_transaction_encoded_len([value], []),
            Some(8 + 1 + 40 + prefix + value + 1),
        );
        assert_eq!(
            legacy_transaction_encoded_len([], [value]),
            Some(8 + 1 + 1 + 8 + prefix + value),
        );
    }
}

#[test]
fn non_exact_iterator_counts_actual_items() {
    let inputs = [0, 139].into_iter().filter(|_| true);
    assert_eq!(legacy_transaction_encoded_len(inputs, [25]), Some(265));
}

#[test]
fn synthetic_lengths_check_overflow_without_allocating_scripts() {
    #[cfg(target_pointer_width = "64")]
    for (length, prefix) in [(u32::MAX as usize, 5), (u32::MAX as usize + 1, 9)] {
        assert_eq!(
            legacy_transaction_encoded_len([length], []),
            Some(length + 50 + prefix),
        );
        assert_eq!(
            legacy_transaction_encoded_len([], [length]),
            Some(length + 18 + prefix),
        );
    }

    assert_eq!(legacy_transaction_encoded_len([usize::MAX], []), None);
    assert_eq!(legacy_transaction_encoded_len([], [usize::MAX]), None);
    assert_eq!(
        legacy_transaction_encoded_len([usize::MAX / 2; 2], []),
        None,
    );
    assert_eq!(
        legacy_transaction_encoded_len([], [usize::MAX / 2; 2]),
        None,
    );

    let max_prefix = core::mem::size_of::<usize>() + 1;
    let input_length = usize::MAX - (50 + max_prefix);
    let output_length = usize::MAX - (18 + max_prefix);
    assert_eq!(
        legacy_transaction_encoded_len([input_length], []),
        Some(usize::MAX),
    );
    assert_eq!(
        legacy_transaction_encoded_len([], [output_length]),
        Some(usize::MAX),
    );
    assert_eq!(legacy_transaction_encoded_len([input_length + 1], []), None);
    assert_eq!(
        legacy_transaction_encoded_len([], [output_length + 1]),
        None
    );
    // The input-only total fits exactly; the last addition of an output overflows.
    assert_eq!(legacy_transaction_encoded_len([input_length], [0]), None);
}

#[test]
fn existing_legacy_wire_fixtures_agree() {
    for bytes in [
        include_bytes!("fixtures/mainnet-genesis.bin").as_slice(),
        include_bytes!("fixtures/regtest-105.bin").as_slice(),
        include_bytes!("fixtures/dogeos-regtest-434.bin").as_slice(),
    ] {
        let block = planchet_consensus::BlockRef::decode_exact(
            bytes,
            planchet_consensus::DecodeLimits::default(),
        )
        .unwrap();
        for tx in block.transactions() {
            assert_eq!(
                legacy_transaction_encoded_len(
                    tx.inputs().map(|input| input.script_sig().len()),
                    tx.outputs().map(|output| output.script_pubkey().len()),
                ),
                Some(tx.bytes().len()),
            );
            #[cfg(feature = "alloc")]
            {
                let owned = planchet_consensus::transaction::Transaction::from_ref(tx);
                assert_eq!(owned.encode(), tx.bytes());
                assert_eq!(owned.encoded_len(), Some(tx.bytes().len()));
            }
        }
    }
}
