use planchet_rpc_types::wallet::Unspent;

const TXID: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const METADATA: [&str; 3] = [
    "",
    r#", "address":null, "account":null, "solvable":null, "redeemScript":null"#,
    r#", "address":"reported-address", "account":"fee-wallet", "solvable":false, "redeemScript":"not hex""#,
];

fn unspent(amount: &str, script: &str, metadata: &str) -> Unspent {
    let script = serde_json::to_string(script).unwrap();
    serde_json::from_str(&format!(
        r#"{{"txid":"{TXID}", "vout":305419896, "scriptPubKey":{script},
            "amount":{amount}, "confirmations":0, "spendable":false {metadata}}}"#
    ))
    .unwrap()
}

#[test]
fn outpoint_preserves_asymmetric_wire_id_and_vout_without_optional_features() {
    let wire = [
        0x1f, 0x1e, 0x1d, 0x1c, 0x1b, 0x1a, 0x19, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
        0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02,
        0x01, 0x00,
    ];
    for metadata in METADATA {
        // Script validation is independent of returning the reported outpoint.
        let entry = unspent("1e-8", "not hex", metadata);
        let outpoint = entry.outpoint();
        assert_eq!(outpoint.txid.to_wire_bytes(), wire);
        assert_eq!(outpoint.txid.to_string(), TXID);
        assert_eq!(outpoint.vout, 0x1234_5678);
    }
}

#[cfg(feature = "consensus")]
#[test]
fn conversion_preserves_exact_amount_and_script_independently_of_wallet_metadata() {
    for (amount, script, koinu, bytes) in [
        ("1e-8", "4CaB", 1, &[0x4c, 0xab][..]),
        (
            "90071992.54740993",
            "0051aB",
            9_007_199_254_740_993,
            &[0, 0x51, 0xab][..],
        ),
        ("184467440737.09551615", "", u64::MAX, &[][..]),
    ] {
        for metadata in METADATA {
            let entry = unspent(amount, script, metadata);
            // The truncated push and invalid redeem script are copied/ignored,
            // respectively, with no script or wallet eligibility policy.
            assert_eq!(
                entry.try_to_consensus(),
                Ok(planchet_consensus::TxOut {
                    value: koinu,
                    script_pubkey: bytes.to_vec(),
                })
            );
        }
    }
}

#[cfg(feature = "consensus")]
#[test]
fn malformed_flat_script_uses_the_shared_typed_error() {
    use planchet_rpc_types::TxOutConversionError;
    let error = TxOutConversionError::InvalidScriptHex;
    for script in ["a", "0x51", " 51 ", "51\t\n", "51  52", "é", "ＡＡ", "gg"] {
        let entry = unspent("1e-8", script, "");
        assert_eq!(entry.try_to_consensus(), Err(error), "{script:?}");
    }
    assert_eq!(
        error.to_string(),
        "output script must contain ASCII hex pairs"
    );
    assert!(core::error::Error::source(&error).is_none());
}
