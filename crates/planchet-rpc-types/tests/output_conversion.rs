use planchet_rpc_types::{TransactionOutput, TransactionResponse, TxOut};

const HASH: &str = "47ea9ba351b01055d60266eeccefa10f38be653b82d186a3c087366a038eed18";

fn outputs(value: &str, hex: &str) -> (TxOut, TransactionOutput) {
    let hex = serde_json::to_string(hex).unwrap();
    let script = format!(
        r#"{{"asm":"OP_DUP","hex":{hex},"reqSigs":1,"type":"pubkeyhash","addresses":["mh6htMRUFSHWTGvpYffbHwWsXEGNVCKgQG"]}}"#
    );
    let gettxout = format!(
        r#"{{"bestblock":"{HASH}","confirmations":2,"value":{value},"scriptPubKey":{script},"version":1,"coinbase":true}}"#
    );
    let verbose = format!(
        r#"{{"txid":"{HASH}","hash":"{HASH}","version":1,"size":62,"vsize":62,"locktime":0,
        "vin":[{{"coinbase":"01730101","sequence":4294967295}}],
        "vout":[{{"value":{value},"n":7,"scriptPubKey":{script}}}]}}"#
    );
    let tx: TransactionResponse = serde_json::from_str(&verbose).unwrap();
    (
        serde_json::from_str(&gettxout).unwrap(),
        tx.transaction.vout.into_iter().next().unwrap(),
    )
}

#[test]
fn serde_keeps_script_hex_as_reported() {
    let (gettxout, vout) = outputs("1e-8", "0x51");
    assert_eq!(gettxout.script_pub_key.hex, "0x51");
    assert_eq!(vout.script_pub_key.hex, "0x51");
    assert_eq!(vout.n, 7);
}

#[cfg(feature = "consensus")]
#[test]
fn both_outputs_preserve_koinu_and_raw_script_bytes() {
    for (value, hex, koinu, bytes) in [
        ("0.00000001", "4CaB", 1, &[0x4c, 0xab][..]),
        ("184467440737.09551615", "", u64::MAX, &[][..]),
    ] {
        // The first script starts with a push whose payload is truncated.
        let (gettxout, vout) = outputs(value, hex);
        let expected = planchet_consensus::TxOut {
            value: koinu,
            script_pubkey: bytes.to_vec(),
        };
        assert_eq!(gettxout.try_to_consensus(), Ok(expected.clone()));
        assert_eq!(vout.try_to_consensus(), Ok(expected));
    }
}

#[cfg(feature = "consensus")]
#[test]
fn both_outputs_reject_malformed_script_hex() {
    use planchet_rpc_types::TxOutConversionError;

    fn assert_error_trait(_: &dyn std::error::Error) {}

    let error = TxOutConversionError::InvalidScriptHex;
    assert_error_trait(&error);
    for hex in ["a", "0x51", " 51 ", "51\t\n", "51  52", "é", "ＡＡ", "gg"] {
        let (gettxout, vout) = outputs("1e-8", hex);
        assert_eq!(gettxout.try_to_consensus(), Err(error), "{hex:?}");
        assert_eq!(vout.try_to_consensus(), Err(error), "{hex:?}");
    }
}
