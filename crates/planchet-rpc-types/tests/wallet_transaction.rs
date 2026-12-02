use planchet_rpc_types::wallet::WalletTransaction;

fn observation() -> WalletTransaction {
    #[derive(serde::Deserialize)]
    struct Envelope {
        result: WalletTransaction,
    }
    serde_json::from_str::<Envelope>(include_str!("fixtures/wallet-read-native-owned.json"))
        .unwrap()
        .result
}

#[test]
fn native_wallet_transaction_dto_needs_no_consensus_feature() {
    let tx = observation();
    assert_eq!(tx.amount.koinu(), 200_000_000);
    assert_eq!(tx.amount.source_text(), "2.00000000");
    assert_eq!(serde_json::to_string(&tx.amount).unwrap(), "2.00000000");
    assert_eq!(tx.details[0].amount.source_text(), "2.00000000");
    assert_eq!(tx.confirmations, 1);
    assert_eq!(tx.blockindex, Some(1));
    assert!(tx.walletconflicts.is_empty());
    assert_eq!(tx.bip125_replaceable.as_deref(), Some("no"));
    assert!(tx.details[0].txid.is_none());
    assert!(tx.details[0].confirmations.is_none());
    assert_eq!(tx.details[0].category, "receive");
    assert!(tx.details[0].involves_watchonly.is_none());
}

#[cfg(feature = "consensus")]
#[test]
fn wallet_bytes_reuse_strict_canonical_decoder_and_explicit_budgets() {
    use planchet_consensus::{DecodeError, DecodeLimits};
    use planchet_rpc_types::TransactionBytesError;
    let mut tx = observation();
    let limits = DecodeLimits::default();
    let bytes = tx.verified_bytes(limits).unwrap();
    tx.hex = tx.hex.to_uppercase();
    assert_eq!(tx.verified_bytes(limits).unwrap(), bytes);
    let max = bytes.len() - 1;
    assert_eq!(
        tx.verified_bytes(DecodeLimits {
            max_tx_bytes: max,
            ..limits
        }),
        Err(TransactionBytesError::Decode(DecodeError::LimitExceeded {
            resource: "transaction bytes",
            limit: max,
        }))
    );
    assert!(matches!(
        tx.verified_bytes(DecodeLimits {
            max_inputs: 0,
            ..limits
        }),
        Err(TransactionBytesError::Decode(
            DecodeError::LimitExceeded { .. }
        ))
    ));
    tx.txid = "00".repeat(32).parse().unwrap();
    assert!(matches!(
        tx.verified_bytes(limits),
        Err(TransactionBytesError::TxidMismatch { .. })
    ));
}
