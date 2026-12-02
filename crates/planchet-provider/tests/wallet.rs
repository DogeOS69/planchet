//! Independent Core wire contracts: literal decimal tokens, positional requests,
//! complete snapshots and exactly one attempted mutation even on ambiguous errors.
use planchet_provider::transport::{self, Request, Response, Transport, TransportFuture};
use planchet_provider::types::wallet::{
    ImportTimestamp, RpcSignedAmount, WalletInfo, WalletScanning, WatchImport,
};
use planchet_provider::wallet::{LIST_UNSPENT_MAXCONF, MAX_LISTUNSPENT_RESPONSE_BYTES};
use planchet_provider::{Client, Error, Provider, SnapshotLimits};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const UNSPENT: &str = r#"{"txid":"0000000000000000000000000000000000000000000000000000000000000001","vout":2,"address":"watch","scriptPubKey":"51","amount":1e-8,"confirmations":3,"spendable":false,"solvable":true}"#;
const WALLET: &str = r#"{"walletversion":130000,"balance":1.00000001,"unconfirmed_balance":0.00000000,"immature_balance":0,"txcount":2,"keypoololdest":1,"keypoolsize":100,"paytxfee":0.01000000}"#;

#[derive(Debug)]
struct Call {
    method: String,
    params: Value,
    limit: usize,
}
type Reply = Result<(u16, String, String), transport::Error>;
#[derive(Clone)]
struct Mock {
    calls: Arc<Mutex<Vec<Call>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
}
impl Mock {
    fn results(results: &[&str]) -> Self {
        Self {
            calls: Arc::default(),
            replies: Arc::new(Mutex::new(
                results
                    .iter()
                    .map(|s| Ok((200, (*s).into(), "null".into())))
                    .collect(),
            )),
        }
    }
    fn fault(code: i64, message: &str) -> Self {
        Self {
            calls: Arc::default(),
            replies: Arc::new(Mutex::new(VecDeque::from([Ok((
                500,
                "null".into(),
                json!({"code":code,"message":message,"data":{"source":"node"}}).to_string(),
            ))]))),
        }
    }
    fn timeout() -> Self {
        Self {
            calls: Arc::default(),
            replies: Arc::new(Mutex::new(VecDeque::from([Err(transport::Error::Timeout)]))),
        }
    }
}
impl Transport for Mock {
    fn send(&self, request: Request) -> TransportFuture<'_> {
        Box::pin(async move {
            let request_body: Value = serde_json::from_slice(&request.body).unwrap();
            self.calls.lock().unwrap().push(Call {
                method: request_body["method"].as_str().unwrap().into(),
                params: request_body["params"].clone(),
                limit: request.max_response_bytes,
            });
            let (status, result, error) = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra request (replay)")?;
            let body = format!(
                r#"{{"id":{},"result":{},"error":{}}}"#,
                request_body["id"], result, error
            )
            .into_bytes();
            Ok(Response { status, body })
        })
    }
}

// Expected integers follow decimal-place arithmetic and i64 boundaries, not a
// floating point parser or a second copy of the implementation algorithm.
#[test]
fn signed_wallet_amounts_are_exact_and_roundtrip_source_tokens() {
    for (text, expected) in [
        ("-1e-8", -1),
        ("-0.00000000", 0),
        ("1.23456789", 123_456_789),
        ("-90071992.54740993", -9_007_199_254_740_993),
        ("92233720368.54775807", i64::MAX),
        ("-92233720368.54775808", i64::MIN),
    ] {
        let amount: RpcSignedAmount = serde_json::from_str(text).unwrap();
        assert_eq!(amount.koinu(), expected);
        assert_eq!(amount.source_text(), text);
        assert_eq!(serde_json::to_string(&amount).unwrap(), text);
    }
    for bad in [
        "92233720368.54775808",
        "-92233720368.54775809",
        "1e-9",
        "-0.000000001",
        "\"1\"",
        "true",
        "null",
        "1e999999999999999999999",
    ] {
        assert!(
            serde_json::from_str::<RpcSignedAmount>(bad).is_err(),
            "{bad}"
        );
    }
}

// Protect against silently replacing unavailable status with scanning=false.
#[test]
fn absent_wallet_scan_status_is_unknown_and_progress_keeps_decimal_token() {
    let wallet: WalletInfo = serde_json::from_str(WALLET).unwrap();
    assert!(wallet.scanning.is_none());
    assert_eq!(wallet.balance.koinu(), 100_000_001);
    let scanning = WALLET.trim_end_matches('}').to_string()
        + r#", "scanning":{"duration":7,"progress":0.1234567890123456789}}"#;
    match serde_json::from_str::<WalletInfo>(&scanning)
        .unwrap()
        .scanning
        .unwrap()
    {
        WalletScanning::Progress { duration, progress } => {
            assert_eq!(duration, 7);
            assert_eq!(progress.as_str(), "0.1234567890123456789");
        }
        _ => panic!("expected progress"),
    }
}

#[tokio::test]
async fn validation_and_imports_preserve_core_parameters_and_partial_results() {
    let mock = Mock::results(&[
        r#"{"isvalid":true,"ismine":false,"iswatchonly":true,"timestamp":123}"#,
        "null",
        "null",
        r#"[{"success":true,"warnings":["already watched"]},{"success":false,"error":{"code":-5,"message":"Invalid address"},"warnings":["not imported"]}]"#,
    ]);
    let rpc = Provider::new(mock.clone());
    let address = rpc.validate_address("watch").await.unwrap();
    assert_eq!(address.iswatchonly, Some(true));
    assert_eq!(address.timestamp, Some(123));
    rpc.import_address("watch", Some("bridge"), false, false, None)
        .await
        .unwrap();
    rpc.import_address("51", None, true, true, Some(42))
        .await
        .unwrap();
    let mut first = WatchImport::address("watch", ImportTimestamp::Unix(123));
    first.label = Some("bridge".into());
    let second = WatchImport::address("bad", ImportTimestamp::Now);
    let results = rpc.import_multi(&[first, second], false).await.unwrap();
    assert!(results[0].success);
    assert_eq!(results[0].warnings, ["already watched"]);
    assert!(!results[1].success);
    assert_eq!(results[1].error.as_ref().unwrap().code, -5);
    assert_eq!(results[1].warnings, ["not imported"]);
    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].params, json!(["watch"]));
    assert_eq!(calls[1].params, json!(["watch", "bridge", false, false]));
    assert_eq!(calls[2].params, json!(["51", "", true, true, 42]));
    assert_eq!(calls[3].method, "importmulti");
    assert_eq!(
        calls[3].params,
        json!([
            [{"scriptPubKey":{"address":"watch"},"timestamp":123,"watchonly":true,"label":"bridge"},
             {"scriptPubKey":{"address":"bad"},"timestamp":"now","watchonly":true}], {"rescan":false}
        ])
    );
}

#[tokio::test]
async fn wallet_listings_keep_signed_deltas_conflicts_and_pagination() {
    let tx = format!(
        r#"{{"txid":"{HASH}","category":"send","amount":-90071992.54740993,"fee":-1e-8,"confirmations":-2,"involvesWatchonly":true}}"#
    );
    let since = format!(r#"{{"transactions":[{tx}],"lastblock":"{HASH}"}}"#);
    let received = format!(
        r#"[{{"address":"watch","amount":1e-8,"confirmations":0,"txids":["{HASH}"],"involvesWatchonly":true}}]"#
    );
    let page = format!(r#"[{tx},{{"category":"move","amount":-0.1,"otheraccount":"change"}}]"#);
    let mock = Mock::results(&[&since, &since, &received, &page]);
    let rpc = Provider::new(mock.clone());
    let result = rpc
        .list_since_block(Some(HASH.parse().unwrap()), 7, true)
        .await
        .unwrap();
    assert_eq!(
        result.transactions[0].amount.koinu(),
        -9_007_199_254_740_993
    );
    assert_eq!(result.transactions[0].fee.as_ref().unwrap().koinu(), -1);
    assert_eq!(result.transactions[0].confirmations, Some(-2));
    rpc.list_since_block(None, 2, false).await.unwrap();
    let received = rpc.list_received_by_address(0, true, true).await.unwrap();
    assert_eq!(received[0].amount.koinu(), 1);
    assert_eq!(received[0].involves_watchonly, Some(true));
    let page = rpc.list_transactions("*", 2, 17, true).await.unwrap();
    assert!(page[1].txid.is_none());
    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls[0].method, "listsinceblock");
    assert_eq!(calls[0].params, json!([HASH, 7, true]));
    assert_eq!(calls[1].params, json!(["", 2, false]));
    assert_eq!(calls[2].method, "listreceivedbyaddress");
    assert_eq!(calls[2].params, json!([0, true, true]));
    assert_eq!(calls[3].method, "listtransactions");
    assert_eq!(calls[3].params, json!(["*", 2, 17, true]));
    assert!(calls.iter().all(|c| c.limit == 64 * 1024 * 1024));
}

// Protect reconciliation from marking omitted dust outputs spent: no amount or
// count query restrictions, explicit maxconf, full result, isolated byte budget.
#[tokio::test]
async fn complete_snapshot_has_separate_one_gib_budget_and_keeps_dust() {
    let unspent = format!("[{UNSPENT},{UNSPENT}]");
    let mock = Mock::results(&[&unspent, r#"{"isvalid":false}"#, "[]"]);
    let rpc = Provider::new(mock.clone());
    let addresses = vec!["watch".into()];
    let snapshot = rpc
        .list_unspent(
            0,
            LIST_UNSPENT_MAXCONF,
            &addresses,
            SnapshotLimits::default(),
        )
        .await
        .unwrap();
    assert_eq!(snapshot.outputs.len(), 2);
    assert_eq!(snapshot.outputs[0].amount.koinu(), 1);
    assert!(!snapshot.outputs[0].spendable);
    assert_eq!(snapshot.addresses, addresses);
    assert!(snapshot.include_unsafe);
    assert_eq!(snapshot.max_confirmations, i32::MAX as u64);
    rpc.validate_address("bad").await.unwrap();
    let confirmed = rpc
        .list_unspent_with_unsafe(1, 9_999_999, &[], false, SnapshotLimits::default())
        .await
        .unwrap();
    assert!(!confirmed.include_unsafe);
    let calls = mock.calls.lock().unwrap();
    assert_eq!(
        calls[0].params,
        json!([0, 2_147_483_647u64, ["watch"], true])
    );
    assert_eq!(calls[0].limit, 1024 * 1024 * 1024);
    assert_eq!(calls[1].limit, 64 * 1024 * 1024);
    assert_eq!(calls[2].params, json!([1, 9_999_999, [], false]));
}

#[tokio::test]
async fn capped_or_malformed_snapshots_fail_instead_of_returning_a_prefix() {
    let two = format!("[{UNSPENT},{UNSPENT}]");
    let mock = Mock::results(&[&two, "null", "[{}]", &two]);
    let rpc = Provider::new(mock.clone());
    let limits = SnapshotLimits {
        max_response_bytes: 4096,
        max_entries: 1,
    };
    for _ in 0..3 {
        assert!(matches!(
            rpc.list_unspent(0, 10, &[], limits).await,
            Err(Error::InvalidResponse { .. })
        ));
    }
    let tiny = SnapshotLimits {
        max_response_bytes: 50,
        max_entries: 10,
    };
    assert!(matches!(
        rpc.list_unspent(0, 10, &[], tiny).await,
        Err(Error::Transport(transport::Error::ResponseTooLarge {
            limit: 50
        }))
    ));
    let requests_sent = mock.calls.lock().unwrap().len();
    for bad in [
        SnapshotLimits {
            max_response_bytes: MAX_LISTUNSPENT_RESPONSE_BYTES + 1,
            max_entries: 1,
        },
        SnapshotLimits {
            max_response_bytes: 0,
            max_entries: 1,
        },
        SnapshotLimits {
            max_response_bytes: 1024,
            max_entries: 0,
        },
    ] {
        assert!(rpc.list_unspent(0, 10, &[], bad).await.is_err());
    }
    assert!(rpc.list_unspent(20, 10, &[], limits).await.is_err());
    assert!(
        rpc.list_unspent(0, LIST_UNSPENT_MAXCONF + 1, &[], limits)
            .await
            .is_err()
    );
    assert_eq!(mock.calls.lock().unwrap().len(), requests_sent);
}

#[tokio::test]
async fn inconsistent_import_results_fail_without_retry_or_fallback() {
    for result in [
        "[]",
        r#"[{"success":true,"error":{"code":-1,"message":"contradiction"}}]"#,
        r#"[{"success":false}]"#,
    ] {
        let mock = Mock::results(&[result]);
        let rpc = Provider::new(mock.clone());
        assert!(matches!(
            rpc.import_multi(
                &[WatchImport::address("watch", ImportTimestamp::Now)],
                false
            )
            .await,
            Err(Error::InvalidResponse { .. })
        ));
        assert_eq!(mock.calls.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn disabled_pruned_and_transport_errors_propagate_without_replay() {
    let mock = Mock::fault(-32601, "Method not found (disabled wallet)");
    let rpc = Provider::new(mock.clone());
    match rpc.wallet_info().await.unwrap_err() {
        Error::Rpc {
            method,
            code,
            message,
            status,
            data,
        } => {
            assert_eq!(method, "getwalletinfo");
            assert_eq!(code, -32601);
            assert_eq!(message, "Method not found (disabled wallet)");
            assert_eq!(status, 500);
            assert!(data.unwrap().get().contains("node"));
        }
        other => panic!("{other:?}"),
    }
    // Core 1.14.9 rescan's pruned-mode guard throws its help/runtime error (-1).
    let pruned = Mock::fault(-1, "rescan currently works only on non-pruned nodes");
    assert!(matches!(
        Provider::new(pruned.clone()).rescan(42).await,
        Err(Error::Rpc { code: -1, .. })
    ));
    assert_eq!(pruned.calls.lock().unwrap()[0].method, "rescan");
    assert_eq!(pruned.calls.lock().unwrap()[0].params, json!([42]));
    for multi in [false, true] {
        let timeout = Mock::timeout();
        let rpc = Provider::new(timeout.clone());
        let failed = if multi {
            rpc.import_multi(
                &[WatchImport::address("watch", ImportTimestamp::Now)],
                false,
            )
            .await
            .map(|_| ())
        } else {
            rpc.import_address("watch", None, false, false, None).await
        };
        assert!(matches!(
            failed,
            Err(Error::Transport(transport::Error::Timeout))
        ));
        assert_eq!(timeout.calls.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn dogecoin_rescan_result_is_typed_and_count_overrun_is_rejected() {
    let result = r#"{"before":{"balance":-1e-8,"txcount":2},"after":{"balance":1.00000001,"txcount":3},"blocks_scanned":7,"time_elapsed":0}"#;
    let mock = Mock::results(&[result, r#"[{"category":"move","amount":1}]"#]);
    let rpc = Provider::from_client(Client::new(mock.clone()));
    let result = rpc.rescan(42).await.unwrap();
    assert_eq!(result.before.balance.koinu(), -1);
    assert_eq!(result.after.balance.koinu(), 100_000_001);
    assert_eq!(result.blocks_scanned, 7);
    assert_eq!(result.time_elapsed.as_str(), "0");
    assert!(matches!(
        rpc.list_transactions("*", 0, 0, true).await,
        Err(Error::InvalidResponse { .. })
    ));
    assert_eq!(mock.calls.lock().unwrap().len(), 2);
}

/// Explicit isolated-node qualification. Requires the http feature and opt-in
/// URL/auth environment; checks regtest identity before any wallet mutation.
/// Imports public hash addresses only, does not generate keys, send or mine.
#[cfg(feature = "http")]
#[tokio::test]
#[ignore = "requires explicit isolated regtest URL/auth"]
async fn isolated_regtest_watch_import_read_and_rescan() {
    use planchet_primitives::{Address, Hash160, Network};
    use planchet_provider::transport::{BasicAuth, HttpConfig, HttpTransport};
    let endpoint = std::env::var("PLANCHET_WALLET_RPC_URL").expect("isolated regtest URL");
    let user = std::env::var("PLANCHET_WALLET_RPC_USER").expect("regtest user");
    let password = std::env::var("PLANCHET_WALLET_RPC_PASSWORD").expect("regtest password");
    let config = HttpConfig {
        max_response_bytes: MAX_LISTUNSPENT_RESPONSE_BYTES,
        ..HttpConfig::default()
    };
    let rpc = Provider::new(
        HttpTransport::new(&endpoint, Some(BasicAuth::new(user, password)), config).unwrap(),
    );
    rpc.validate_network(Network::Regtest).await.unwrap();
    let address =
        Address::p2pkh(Network::Regtest, Hash160::from_wire_bytes([0x37; 20])).to_string();
    let second = Address::p2pkh(Network::Regtest, Hash160::from_wire_bytes([0x38; 20])).to_string();
    assert!(rpc.validate_address(&address).await.unwrap().isvalid);
    rpc.import_address(&address, Some("planchet-watch-rpc"), false, false, Some(0))
        .await
        .unwrap();
    let mut request = WatchImport::address(&second, ImportTimestamp::Now);
    request.label = Some("planchet-watch-rpc".into());
    let results = rpc.import_multi(&[request], false).await.unwrap();
    assert!(results[0].success, "{results:?}");
    let watched = rpc.validate_address(&address).await.unwrap();
    assert_eq!(watched.iswatchonly, Some(true));
    assert_eq!(watched.ismine, Some(false));
    let received = rpc.list_received_by_address(0, true, true).await.unwrap();
    assert!(received.iter().any(|entry| entry.address == address));
    let snapshot = rpc
        .list_unspent(
            0,
            LIST_UNSPENT_MAXCONF,
            &[address, second],
            SnapshotLimits::default(),
        )
        .await
        .unwrap();
    assert!(snapshot.outputs.is_empty());
    let best = rpc.best_block_hash().await.unwrap();
    rpc.list_since_block(Some(best), 1, true).await.unwrap();
    let history = rpc.list_since_block(None, 1, true).await.unwrap();
    assert_eq!(history.lastblock, best);
    rpc.list_transactions("*", 10, 0, true).await.unwrap();
    let info = rpc.wallet_info().await.unwrap();
    assert_eq!(info.walletversion, 130000);
    assert!(info.scanning.is_none());
    let height = rpc.block_count().await.unwrap();
    let rescan = rpc.rescan(height).await.unwrap();
    // Independent Core 1.14.9 contract: rpcwallet.cpp's rescan returns
    // chainActive.Height() - nHeight, so the current tip reports zero.
    // https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/wallet/rpcwallet.cpp#L817
    assert_eq!(rescan.blocks_scanned, 0);
    assert_eq!(rescan.before.txcount, rescan.after.txcount);
}

// Exact Core 1.14.9 no-txindex wallet captures; preserve decimal source tokens.
const OWNED_TRANSACTION: &str =
    include_str!("../../planchet-rpc-types/tests/fixtures/wallet-read-native-owned.json");
const WATCH_TRANSACTION: &str =
    include_str!("../../planchet-rpc-types/tests/fixtures/wallet-read-native-watch-only.json");
const OWNED_TXID: &str = "28cfa11a9744c5ae9a107e41eed8b95ab8d4b919eb93547224dd1ccf889181ed";
const WATCH_TXID: &str = "752377a12ce09f9e1fc80d6d130c0fb7ca861998dd454997a2886c1471e3e0a3";
const CREATION_BLOCK: &str = "5d6a951e10b113cd701bba676ed5701b86784a7a1a0b71fe53554da8cd660070";

fn captured_result(text: &str) -> &str {
    #[derive(serde::Deserialize)]
    struct Envelope<'a> {
        #[serde(borrow)]
        result: &'a serde_json::value::RawValue,
    }
    serde_json::from_str::<Envelope<'_>>(text)
        .unwrap()
        .result
        .get()
}

// Mutated copies below are structural tests, not native oracle assertions.
fn wallet_transaction() -> Value {
    serde_json::from_str(captured_result(OWNED_TRANSACTION)).unwrap()
}

fn assert_wallet_read(node: &Mock, txid: &str, watch: bool, limit: usize) {
    let calls = node.calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "no fallback, scan, chain read or retry");
    assert_eq!(calls[0].method, "gettransaction");
    assert_eq!(calls[0].params, json!([txid, watch]));
    assert_eq!(calls[0].limit, limit);
}

#[tokio::test]
async fn wallet_transaction_owned_and_watch_only_preserve_native_observations() {
    for (capture, watch, txid, amount, token, index) in [
        (
            OWNED_TRANSACTION,
            false,
            OWNED_TXID,
            200_000_000,
            "2.00000000",
            1,
        ),
        (
            WATCH_TRANSACTION,
            true,
            WATCH_TXID,
            300_000_000,
            "3.00000000",
            2,
        ),
    ] {
        let node = Mock::results(&[captured_result(capture)]);
        let tx = Provider::new(node.clone())
            .get_wallet_transaction(txid.parse().unwrap(), watch)
            .await
            .unwrap();
        assert_eq!(tx.txid.to_string(), txid);
        assert_eq!(tx.confirmations, 1);
        assert_eq!(tx.blockhash.unwrap().to_string(), CREATION_BLOCK);
        assert_eq!(tx.blockindex, Some(index));
        assert_eq!(tx.blocktime, Some(1_796_218_260));
        assert_eq!(tx.time, 1_796_218_241);
        assert_eq!(tx.timereceived, 1_796_218_241);
        assert_eq!(tx.amount.koinu(), amount);
        assert_eq!(tx.amount.source_text(), token);
        assert_eq!(serde_json::to_string(&tx.amount).unwrap(), token);
        assert!(tx.fee.is_none());
        assert_eq!(tx.details[0].involves_watchonly, watch.then_some(true));
        assert_eq!(tx.details[0].amount.koinu(), amount);
        assert_eq!(tx.details[0].amount.source_text(), token);
        assert_eq!(serde_json::to_string(&tx.details[0].amount).unwrap(), token);
        assert_eq!(tx.details[0].vout, Some(0));
        assert_wallet_read(&node, txid, watch, 64 * 1024 * 1024);
    }
}

#[tokio::test]
async fn wallet_transaction_preserves_signed_counts_and_optional_block_fields() {
    for confirmations in [0_i64, -1, -2, i64::MIN, i64::MAX] {
        let mut result = wallet_transaction();
        for field in ["blockhash", "blockindex", "blocktime"] {
            result.as_object_mut().unwrap().remove(field);
        }
        result["confirmations"] = json!(confirmations);
        result["trusted"] = json!(false);
        result["amount"] = json!(-0.00000001);
        result["fee"] = json!(-0.01);
        result["walletconflicts"] = json!([HASH]);
        result["details"] = json!([{
            "account":"", "category":"send", "amount":-0.00000001,
            "fee":-0.01, "vout":0, "abandoned":true
        }]);
        let text = result.to_string();
        let node = Mock::results(&[&text]);
        let txid = result["txid"].as_str().unwrap();
        let tx = Provider::new(node.clone())
            .get_wallet_transaction(txid.parse().unwrap(), false)
            .await
            .unwrap();
        assert_eq!(tx.confirmations, confirmations);
        assert!(tx.blockhash.is_none());
        assert!(tx.blockindex.is_none());
        assert!(tx.blocktime.is_none());
        assert_eq!(tx.trusted, Some(false));
        assert_eq!(tx.amount.koinu(), -1);
        assert_eq!(tx.fee.unwrap().koinu(), -1_000_000);
        assert_eq!(tx.walletconflicts, vec![HASH.parse().unwrap()]);
        assert_eq!(tx.details[0].abandoned, Some(true));
        assert_wallet_read(&node, txid, false, 64 * 1024 * 1024);
    }
}

#[tokio::test]
async fn wallet_transaction_false_watch_parameter_and_empty_details_are_preserved() {
    let mut result = wallet_transaction();
    result["amount"] = json!(0);
    result["details"] = json!([]);
    let text = result.to_string();
    let node = Mock::results(&[&text]);
    let txid = result["txid"].as_str().unwrap();
    let tx = Provider::new(node.clone())
        .get_wallet_transaction(txid.parse().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(tx.amount.koinu(), 0);
    assert!(tx.details.is_empty());
    assert_wallet_read(&node, txid, false, 64 * 1024 * 1024);
}

#[tokio::test]
async fn wallet_transaction_non_wallet_error_and_timeout_are_not_absence_or_retried() {
    let txid = HASH.parse().unwrap();
    let node = Mock::fault(-5, "Invalid or non-wallet transaction id");
    match Provider::new(node.clone())
        .get_wallet_transaction(txid, true)
        .await
    {
        Err(Error::Rpc {
            method,
            code,
            message,
            data,
            status,
        }) => {
            assert_eq!(method, "gettransaction");
            assert_eq!(code, -5);
            assert_eq!(message, "Invalid or non-wallet transaction id");
            assert_eq!(data.unwrap().get(), r#"{"source":"node"}"#);
            assert_eq!(status, 500);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_wallet_read(&node, HASH, true, 64 * 1024 * 1024);
    let node = Mock::timeout();
    assert!(matches!(
        Provider::new(node.clone())
            .get_wallet_transaction(txid, true)
            .await,
        Err(Error::Transport(transport::Error::Timeout))
    ));
    assert_wallet_read(&node, HASH, true, 64 * 1024 * 1024);
}

#[tokio::test]
async fn wallet_transaction_checks_identity_and_canonical_bytes_without_extra_calls() {
    use planchet_provider::types::TransactionBytesError;
    use std::error::Error as _;
    let good = wallet_transaction();
    let vectors = include_str!("../../planchet-consensus/tests/fixtures/wire-txids-vectors.txt");
    let legacy: Vec<_> = vectors.lines().next().unwrap().split_whitespace().collect();
    let noncanonical: Vec<_> = vectors.lines().nth(2).unwrap().split_whitespace().collect();
    // Each byte oracle carries its own reported/requested ID explicitly.
    for (hex, txid, kind) in [
        ("".into(), OWNED_TXID, "decode"),
        ("0".into(), OWNED_TXID, "hex"),
        ("gg".into(), OWNED_TXID, "hex"),
        ("é".into(), OWNED_TXID, "hex"),
        (
            format!("{}00", good["hex"].as_str().unwrap()),
            OWNED_TXID,
            "decode",
        ),
        (legacy[1].into(), OWNED_TXID, "txid"),
        (noncanonical[1].into(), noncanonical[2], "canonical"),
    ] {
        let mut result = good.clone();
        result["hex"] = json!(hex);
        result["txid"] = json!(txid);
        let node = Mock::results(&[&result.to_string()]);
        let error = Provider::new(node.clone())
            .get_wallet_transaction(txid.parse().unwrap(), true)
            .await
            .unwrap_err();
        let Error::InvalidTransactionBytes { method, cause } = &error else {
            panic!("unexpected {error:?}");
        };
        assert_eq!(method, "gettransaction");
        match (kind, cause) {
            ("hex", TransactionBytesError::InvalidHex) => {}
            ("decode", TransactionBytesError::Decode(_)) => {}
            (
                "canonical",
                TransactionBytesError::NonCanonical(
                    planchet_consensus::CanonicalTransactionError::SuperfluousWitness,
                ),
            ) => {}
            ("txid", TransactionBytesError::TxidMismatch { reported, computed }) => {
                assert_eq!(reported.to_string(), OWNED_TXID);
                assert_eq!(computed.to_string(), legacy[2]);
            }
            other => panic!("wrong diagnostic: {other:?}"),
        }
        assert_eq!(error.to_string(), format!("gettransaction: {cause}"));
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<TransactionBytesError>(),
            Some(cause)
        );
        assert_wallet_read(&node, txid, true, 64 * 1024 * 1024);
    }
    let node = Mock::results(&[&good.to_string()]);
    assert!(matches!(
        Provider::new(node.clone()).get_wallet_transaction(HASH.parse().unwrap(), true).await,
        Err(Error::InvalidResponse { method, reason })
            if method == "gettransaction" && reason == "different transaction ID"
    ));
    assert_wallet_read(&node, HASH, true, 64 * 1024 * 1024);
}

#[tokio::test]
async fn wallet_transaction_retains_returned_serialization_with_or_without_witness() {
    // Core-checked wire identity vectors model either RPC serialization setting;
    // their IDs are explicit, independent of the native wallet capture's ID.
    for line in include_str!("../../planchet-consensus/tests/fixtures/wire-txids-vectors.txt")
        .lines()
        .take(2)
    {
        let mut result = wallet_transaction();
        let fields: Vec<_> = line.split_whitespace().collect();
        result["hex"] = json!(fields[1]);
        result["txid"] = json!(fields[2]);
        let node = Mock::results(&[&result.to_string()]);
        let txid = fields[2];
        let tx = Provider::new(node.clone())
            .get_wallet_transaction(txid.parse().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(tx.hex, fields[1]);
        assert_eq!(tx.txid.to_string(), fields[2]);
        assert_wallet_read(&node, txid, true, 64 * 1024 * 1024);
    }
}

#[tokio::test]
async fn wallet_transaction_respects_configured_response_bound() {
    let result = wallet_transaction();
    let node = Mock::results(&[&result.to_string()]);
    let rpc = Provider::from_client(Client::with_config(
        node.clone(),
        planchet_provider::ClientConfig {
            max_response_bytes: 64,
        },
    ));
    let txid = result["txid"].as_str().unwrap();
    assert!(matches!(
        rpc.get_wallet_transaction(txid.parse().unwrap(), true)
            .await,
        Err(Error::Transport(transport::Error::ResponseTooLarge {
            limit: 64
        }))
    ));
    assert_wallet_read(&node, txid, true, 64);
}
