#![cfg(feature = "http")]
mod support;
use planchet_primitives::{Network, OutPoint};
use planchet_provider::{
    BlockId, Client, ClientConfig, Error, Provider, TransactionStatus, UtxoStatus, UtxoUnknown,
    transport::{BasicAuth, Error as TransportError, HttpConfig, HttpTransport, reqwest},
    types::{BlockTransactions, BlockVerbosity, SpendView, TransactionInputKind},
};
use serde_json::json;
use std::{
    future::IntoFuture,
    io::Write,
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};
use support::*;
fn transport(server: &Server) -> HttpTransport {
    HttpTransport::new(
        &server.url,
        Some(BasicAuth::new("user", "pass")),
        HttpConfig::default(),
    )
    .unwrap()
}
fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}
fn tip() -> Step {
    Step::result("getbestblockhash", json!([]), &quote(GENESIS))
}
fn outpoint() -> OutPoint {
    OutPoint::new(TXID.parse().unwrap(), 0)
}
fn txout(value: &str) -> String {
    format!(
        r#"{{"bestblock":"{GENESIS}","confirmations":1,"value":{value},"scriptPubKey":{{"asm":"","hex":"","type":"nonstandard"}},"version":1,"coinbase":true}}"#
    )
}
fn parent(confirmations: i64, blockhash: Option<&str>) -> String {
    format!(
        r#"{{"txid":"{TXID}","version":1,"locktime":0,"confirmations":{confirmations},"blockhash":{},"vout":[{{"n":0,"value":88.00000000,"scriptPubKey":{{"asm":"","hex":"","type":"nonstandard"}}}}]}}"#,
        blockhash.map_or("null".into(), quote)
    )
}
fn parent_with_script(script: &str, confirmations: i64, blockhash: Option<&str>) -> String {
    parent(confirmations, blockhash).replace(r#""hex":"""#, &format!(r#""hex":{}"#, quote(script)))
}
fn txout_with_script(script: &str) -> String {
    txout("88.00000000").replace(r#""hex":"""#, &format!(r#""hex":{}"#, quote(script)))
}

const FULL_BLOCK: &str = include_str!("fixtures/regtest-115-verbose.json");
const FULL_HASH: &str = "47ea9ba351b01055d60266eeccefa10f38be653b82d186a3c087366a038eed18";
const COINBASE: &str = "5fd1843277d6785d2f0aabc5134275a08c0438033889270ed97b4cc0d0f7a1d1";
const PAYMENT: &str = "91ad35ec9a22b3d1c451fea8523c4152eb875f2b6543ca573ba685af9d1949df";
fn block_with_tx(tx: &str) -> String {
    // Preserve original number tokens and extra Core fields in derived mode samples.
    let mut fields: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_str(FULL_BLOCK).unwrap();
    fields.insert("tx".into(), serde_json::from_str(tx).unwrap());
    serde_json::to_string(&fields).unwrap()
}
fn block_hashes() -> String {
    block_with_tx(&format!(r#"["{COINBASE}","{PAYMENT}"]"#))
}

fn lookup_transactions() -> Vec<Box<serde_json::value::RawValue>> {
    #[derive(serde::Deserialize)]
    struct Transactions {
        tx: Vec<Box<serde_json::value::RawValue>>,
    }
    serde_json::from_str::<Transactions>(FULL_BLOCK).unwrap().tx
}

#[tokio::test]
async fn transaction_lookup_preserves_full_transactions_and_optional_metadata() {
    let transactions = lookup_transactions();
    // Synthetic hex checks Core-supplied field preservation, not wire validity or txid.
    let confirmed = format!(
        r#"{},"hex":"0102","blockhash":"{FULL_HASH}","confirmations":6,"time":1795769317,"blocktime":1795769317}}"#,
        transactions[0].get().trim_end().strip_suffix('}').unwrap()
    );
    // Synthetic tokens exercise precision beyond f64 and exponent preservation.
    let mempool = transactions[1]
        .get()
        .replace("2.75000000", "90071992.54740993")
        .replace("10.49774000", "1e-8");
    let server = Server::start(vec![
        Step::result("getrawtransaction", json!([COINBASE, true]), &confirmed),
        Step::result("getrawtransaction", json!([PAYMENT, true]), &mempool),
    ]);
    let p = Provider::new(transport(&server));
    let confirmed = p
        .get_transaction_by_hash(COINBASE.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(confirmed.blockhash, Some(FULL_HASH.parse().unwrap()));
    assert_eq!(confirmed.confirmations, Some(6));
    assert_eq!(confirmed.time, Some(1795769317));
    assert_eq!(confirmed.blocktime, Some(1795769317));
    let tx = confirmed.transaction;
    assert_eq!(tx.hex.as_deref(), Some("0102"));
    assert!(
        matches!(&tx.vin[0].kind, TransactionInputKind::Coinbase { coinbase } if coinbase == "01730101")
    );
    assert_eq!(tx.vout[0].value.source_text(), "500000.00226000");

    let mempool = p
        .get_transaction_by_hash(PAYMENT.parse().unwrap())
        .await
        .unwrap();
    assert!(mempool.blockhash.is_none());
    assert_eq!(
        (mempool.confirmations, mempool.time, mempool.blocktime),
        (None, None, None)
    );
    let tx = mempool.transaction;
    assert!(tx.hex.is_none());
    assert!(
        matches!(tx.vin[0].kind, TransactionInputKind::Spend { txid, vout: 1 } if txid.to_string() == "97fadce49693712ba823ee726dab962e1fc192c841411b8dd21611ea24ff746e")
    );
    assert_eq!(tx.vin[0].sequence, u32::MAX - 1);
    assert!(tx.vin[0].script_sig.as_ref().unwrap().asm.contains("[ALL]"));
    assert_eq!((tx.vout[0].n, tx.vout[1].n), (0, 1));
    assert_eq!(tx.vout[0].value.source_text(), "90071992.54740993");
    assert_eq!(tx.vout[0].value.koinu(), 9_007_199_254_740_993);
    assert_eq!(tx.vout[1].value.source_text(), "1e-8");
    assert_eq!(tx.vout[1].value.koinu(), 1);
    assert_eq!(server.finish().len(), 2);
}

#[tokio::test]
async fn transaction_lookup_rejects_a_different_txid() {
    let transactions = lookup_transactions();
    let server = Server::start(vec![Step::result(
        "getrawtransaction",
        json!([PAYMENT, true]),
        transactions[0].get(),
    )]);
    assert!(matches!(
        Provider::new(transport(&server)).get_transaction_by_hash(PAYMENT.parse().unwrap()).await,
        Err(Error::InvalidResponse { method, reason: "returned DTO has a different txid" })
            if method == "getrawtransaction"
    ));
    assert_eq!(server.finish().len(), 1);
}

#[tokio::test]
async fn transaction_lookup_retains_core_unavailable_error() {
    let message =
        "No such mempool transaction. Use -txindex to enable blockchain transaction queries.";
    let server = Server::start(vec![Step::body(
        "getrawtransaction",
        json!([PAYMENT, true]),
        500,
        &format!(
            r#"{{"result":null,"error":{{"code":-5,"message":"{message}","data":{{"amount":1.00000000}}}},"id":$ID}}"#
        ),
    )]);
    match Provider::new(transport(&server))
        .get_transaction_by_hash(PAYMENT.parse().unwrap())
        .await
    {
        Err(Error::Rpc {
            method,
            code,
            message: actual,
            data,
            status,
        }) => {
            assert_eq!(method, "getrawtransaction");
            assert_eq!((code, status), (-5, 500));
            assert_eq!(actual, message);
            assert_eq!(data.unwrap().get(), r#"{"amount":1.00000000}"#);
        }
        other => panic!("expected unchanged Core error, got {other:?}"),
    }
    assert_eq!(server.finish().len(), 1);
}

fn status_transaction(
    index: usize,
    confirmations: Option<i64>,
    block_hash: Option<&str>,
) -> String {
    let mut tx = lookup_transactions()[index]
        .get()
        .trim_end()
        .strip_suffix('}')
        .unwrap()
        .to_owned();
    if let Some(count) = confirmations {
        tx.push_str(&format!(r#", "confirmations":{count}"#));
    }
    if let Some(hash) = block_hash {
        tx.push_str(&format!(r#", "blockhash":"{hash}""#));
    }
    tx.push('}');
    tx
}
fn status_rpc_error(method: &'static str, params: serde_json::Value, code: i64) -> Step {
    Step::body(
        method,
        params,
        500,
        &format!(
            r#"{{"result":null,"error":{{"code":{code},"message":"Core failure"}},"id":$ID}}"#
        ),
    )
}

#[tokio::test]
async fn transaction_status_short_circuits_or_checks_the_reported_block() {
    let block_hash = FULL_HASH.parse().unwrap();
    for (tx_count, header_count, expected) in [
        (
            Some(3),
            None,
            TransactionStatus::Confirmed {
                block_hash,
                confirmations: 3,
            },
        ),
        (
            None,
            Some(4),
            TransactionStatus::Confirmed {
                block_hash,
                confirmations: 4,
            },
        ),
        (
            Some(0),
            Some(4),
            TransactionStatus::Confirmed {
                block_hash,
                confirmations: 4,
            },
        ),
        (Some(0), Some(-1), TransactionStatus::Stale { block_hash }),
        (None, Some(-1), TransactionStatus::Stale { block_hash }),
    ] {
        let mut steps = vec![Step::result(
            "getrawtransaction",
            json!([COINBASE, true]),
            &status_transaction(0, tx_count, Some(FULL_HASH)),
        )];
        if let Some(count) = header_count {
            let header = header(FULL_HASH)
                .replace("\"confirmations\":1", &format!("\"confirmations\":{count}"));
            steps.push(Step::result(
                "getblockheader",
                json!([FULL_HASH, true]),
                &header,
            ));
        }
        let server = Server::start(steps);
        assert_eq!(
            Provider::new(transport(&server))
                .get_transaction_status(COINBASE.parse().unwrap())
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            server.finish().len(),
            if header_count.is_some() { 2 } else { 1 }
        );
    }
}

#[tokio::test]
async fn transaction_status_probes_mempool_once_when_no_block_is_located() {
    for lookup in ["unavailable", "pending", "zero confirmations"] {
        for in_mempool in [true, false] {
            let first = if lookup == "unavailable" {
                status_rpc_error("getrawtransaction", json!([PAYMENT, true]), -5)
            } else {
                Step::result(
                    "getrawtransaction",
                    json!([PAYMENT, true]),
                    &status_transaction(1, (lookup == "zero confirmations").then_some(0), None),
                )
            };
            let entry = if in_mempool {
                Step::result(
                    "getmempoolentry",
                    json!([PAYMENT]),
                    r#"{"size":225,"fee":0.00226,"time":1795769317,"height":115}"#,
                )
            } else {
                status_rpc_error("getmempoolentry", json!([PAYMENT]), -5)
            };
            let server = Server::start(vec![first, entry]);
            let expected = if in_mempool {
                TransactionStatus::Mempool
            } else {
                TransactionStatus::NotObserved
            };
            assert_eq!(
                Provider::new(transport(&server))
                    .get_transaction_status(PAYMENT.parse().unwrap())
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(server.finish().len(), 2);
        }
    }
}

#[tokio::test]
async fn transaction_status_rejects_contradictory_transaction_and_header_counts() {
    for block_hash in [None, Some(FULL_HASH)] {
        for count in [-1, -2] {
            let server = Server::start(vec![Step::result(
                "getrawtransaction",
                json!([COINBASE, true]),
                &status_transaction(0, Some(count), block_hash),
            )]);
            assert!(
                matches!(Provider::new(transport(&server)).get_transaction_status(COINBASE.parse().unwrap()).await,
                Err(Error::InvalidResponse { method, reason: "transaction confirmations cannot be negative" }) if method == "getrawtransaction")
            );
            assert_eq!(server.finish().len(), 1);
        }
    }
    {
        let server = Server::start(vec![Step::result(
            "getrawtransaction",
            json!([PAYMENT, true]),
            &status_transaction(1, Some(1), None),
        )]);
        assert!(
            matches!(Provider::new(transport(&server)).get_transaction_status(PAYMENT.parse().unwrap()).await,
            Err(Error::InvalidResponse { method, reason: "nonzero confirmations require a block hash" }) if method == "getrawtransaction")
        );
        assert_eq!(server.finish().len(), 1);
    }
    for count in [0, -2] {
        let header =
            header(FULL_HASH).replace("\"confirmations\":1", &format!("\"confirmations\":{count}"));
        let server = Server::start(vec![
            Step::result(
                "getrawtransaction",
                json!([COINBASE, true]),
                &status_transaction(0, Some(0), Some(FULL_HASH)),
            ),
            Step::result("getblockheader", json!([FULL_HASH, true]), &header),
        ]);
        assert!(
            matches!(Provider::new(transport(&server)).get_transaction_status(COINBASE.parse().unwrap()).await,
            Err(Error::InvalidResponse { method, reason: "header confirmations must be positive or -1" }) if method == "getblockheader")
        );
        assert_eq!(server.finish().len(), 2);
    }
}

#[tokio::test]
async fn transaction_status_propagates_non_absence_errors_without_fallback() {
    for (method, code) in [
        ("getrawtransaction", Some(-8)),
        ("getblockheader", Some(-8)),
        ("getblockheader", Some(-5)),
        ("getmempoolentry", Some(-8)),
        ("getblockheader", None), // Representative HTTP fault, not absence.
    ] {
        let (txid, params, mut steps) = match method {
            "getblockheader" => (
                COINBASE,
                json!([FULL_HASH, true]),
                vec![Step::result(
                    "getrawtransaction",
                    json!([COINBASE, true]),
                    &status_transaction(0, Some(0), Some(FULL_HASH)),
                )],
            ),
            "getmempoolentry" => (
                PAYMENT,
                json!([PAYMENT]),
                vec![Step::result(
                    "getrawtransaction",
                    json!([PAYMENT, true]),
                    lookup_transactions()[1].get(),
                )],
            ),
            _ => (PAYMENT, json!([PAYMENT, true]), vec![]),
        };
        let calls = steps.len() + 1;
        steps.push(match code {
            Some(code) => status_rpc_error(method, params, code),
            None => Step::body(method, params, 503, "unavailable"),
        });
        let server = Server::start(steps);
        let error = Provider::new(transport(&server))
            .get_transaction_status(txid.parse().unwrap())
            .await
            .unwrap_err();
        match code {
            Some(code) => assert!(
                matches!(error, Error::Rpc { method: actual, code: actual_code, message, status: 500, .. } if actual == method && actual_code == code && message == "Core failure")
            ),
            None => assert!(matches!(error, Error::HttpStatus { status: 503 })),
        }
        assert_eq!(server.finish().len(), calls);
    }
}

#[tokio::test]
async fn transaction_status_limits_absence_to_success_or_core_http_status() {
    for method in ["getrawtransaction", "getmempoolentry"] {
        for (status, absence_allowed) in [(200, true), (500, true), (401, false), (502, false)] {
            let params = if method == "getrawtransaction" {
                json!([PAYMENT, true])
            } else {
                json!([PAYMENT])
            };
            let mut fault = status_rpc_error(method, params, -5);
            fault.status = status;
            let steps = if method == "getrawtransaction" {
                let mut steps = vec![fault];
                if absence_allowed {
                    steps.push(Step::result(
                        "getmempoolentry",
                        json!([PAYMENT]),
                        r#"{"size":225,"fee":0.00226,"time":1795769317,"height":115}"#,
                    ));
                }
                steps
            } else {
                vec![
                    Step::result(
                        "getrawtransaction",
                        json!([PAYMENT, true]),
                        lookup_transactions()[1].get(),
                    ),
                    fault,
                ]
            };
            let calls = steps.len();
            let server = Server::start(steps);
            let result = Provider::new(transport(&server))
                .get_transaction_status(PAYMENT.parse().unwrap())
                .await;
            if absence_allowed {
                let expected = if method == "getrawtransaction" {
                    TransactionStatus::Mempool
                } else {
                    TransactionStatus::NotObserved
                };
                assert_eq!(result.unwrap(), expected);
            } else {
                assert!(
                    matches!(result, Err(Error::Rpc { method: actual, code: -5, message, status: actual_status, .. })
                    if actual == method && message == "Core failure" && actual_status == status)
                );
            }
            assert_eq!(server.finish().len(), calls);
        }
    }
}

#[tokio::test]
async fn transaction_status_preserves_mempool_errors_after_verbose_absence() {
    for code in [Some(-8), None] {
        let mut unavailable = status_rpc_error("getrawtransaction", json!([PAYMENT, true]), -5);
        unavailable.status = 200; // Accepted ID-matched proxy response.
        let fault = match code {
            Some(code) => status_rpc_error("getmempoolentry", json!([PAYMENT]), code),
            None => Step::body("getmempoolentry", json!([PAYMENT]), 502, "gateway failure"),
        };
        let server = Server::start(vec![unavailable, fault]);
        let error = Provider::new(transport(&server))
            .get_transaction_status(PAYMENT.parse().unwrap())
            .await
            .unwrap_err();
        match code {
            Some(_) => assert!(
                matches!(error, Error::Rpc { method, code: -8, status: 500, .. } if method == "getmempoolentry")
            ),
            None => assert!(matches!(error, Error::HttpStatus { status: 502 })),
        }
        assert_eq!(server.finish().len(), 2);
    }
}

#[tokio::test]
async fn transaction_status_checks_transaction_and_header_identities() {
    let server = Server::start(vec![Step::result(
        "getrawtransaction",
        json!([PAYMENT, true]),
        &status_transaction(0, Some(1), Some(FULL_HASH)),
    )]);
    assert!(
        matches!(Provider::new(transport(&server)).get_transaction_status(PAYMENT.parse().unwrap()).await,
        Err(Error::InvalidResponse { method, reason: "returned DTO has a different txid" }) if method == "getrawtransaction")
    );
    assert_eq!(server.finish().len(), 1);

    let server = Server::start(vec![
        Step::result(
            "getrawtransaction",
            json!([COINBASE, true]),
            &status_transaction(0, Some(0), Some(FULL_HASH)),
        ),
        Step::result("getblockheader", json!([FULL_HASH, true]), &header(GENESIS)),
    ]);
    assert!(
        matches!(Provider::new(transport(&server)).get_transaction_status(COINBASE.parse().unwrap()).await,
        Err(Error::HashMismatch { expected, actual }) if expected.to_string() == FULL_HASH && actual.to_string() == GENESIS)
    );
    assert_eq!(server.finish().len(), 2);
}

#[tokio::test]
async fn block_selectors_resolve_height_full_and_latest_hashes_lazily() {
    let hashes = block_hashes();
    let server = Server::start(vec![
        Step::result("getblockhash", json!([115]), &quote(FULL_HASH)),
        Step::result("getblock", json!([FULL_HASH, 2]), FULL_BLOCK),
        Step::result("getbestblockhash", json!([]), &quote(FULL_HASH)),
        Step::result("getblock", json!([FULL_HASH, 1]), &hashes),
    ]);
    let p = Provider::new(transport(&server));
    // Unpolled selectors must leave the expected lookup/fetch sequence untouched.
    drop(p.get_block_by_height(115).full().into_future());
    drop(p.get_block(BlockId::Latest).into_future());
    let full = p.get_block_by_height(115).full().await.unwrap();
    assert_eq!(full.header.height, 115);
    assert_eq!(full.header.hash.to_string(), FULL_HASH);
    assert!(full.transactions.as_transactions().is_some());
    let latest = p.get_block(BlockId::Latest).await.unwrap();
    assert_eq!(latest.header.hash.to_string(), FULL_HASH);
    assert!(latest.transactions.as_hashes().is_some());
    assert_eq!(server.finish().len(), 4);
}

#[tokio::test]
async fn block_selectors_preflight_stop_on_lookup_error_and_check_height() {
    let server = Server::start(vec![
        Step::body(
            "getblockhash",
            json!([116]),
            500,
            r#"{"result":null,"error":{"code":-8,"message":"height out of range"},"id":$ID}"#,
        ),
        Step::result("getblockhash", json!([116]), &quote(FULL_HASH)),
        Step::result("getblock", json!([FULL_HASH, 2]), FULL_BLOCK),
        Step::result("getblockhash", json!([116]), &quote(FULL_HASH)),
        Step::result("getblock", json!([FULL_HASH, 1]), &block_hashes()),
    ]);
    let p = Provider::new(transport(&server));
    let legacy = p
        .clone()
        .with_block_verbosity(BlockVerbosity::LegacyBoolean);
    assert!(matches!(
        legacy.get_block_by_height(116).full().await,
        Err(Error::UnsupportedBlockVerbosity { .. })
    ));
    assert!(matches!(
        legacy.get_block(BlockId::Latest).full().await,
        Err(Error::UnsupportedBlockVerbosity { .. })
    ));
    assert!(matches!(
        p.get_block_by_height(116).full().await,
        Err(Error::Rpc { method, code: -8, .. }) if method == "getblockhash"
    ));
    // The resolved hash matches, but the returned header says height 115.
    assert!(matches!(
        p.get_block_by_height(116).full().await,
        Err(Error::InvalidResponse { method, .. }) if method == "getblock"
    ));
    assert!(matches!(
        p.get_block_by_height(116).await,
        Err(Error::InvalidResponse { method, .. }) if method == "getblock"
    ));
    assert_eq!(server.finish().len(), 5);
}

#[tokio::test]
async fn header_selectors_fetch_resolved_hashes_and_allow_stale_observations() {
    let stale = FULL_BLOCK.replace("\"confirmations\": 1", "\"confirmations\": -1");
    let server = Server::start(vec![
        Step::result("getblockheader", json!([FULL_HASH, true]), FULL_BLOCK),
        Step::result("getblockhash", json!([115]), &quote(FULL_HASH)),
        Step::result("getblockheader", json!([FULL_HASH, true]), FULL_BLOCK),
        Step::result("getbestblockhash", json!([]), &quote(FULL_HASH)),
        Step::result("getblockheader", json!([FULL_HASH, true]), &stale),
    ]);
    // Header verbosity stays boolean true even in legacy getblock mode.
    let p = Provider::new(transport(&server)).with_block_verbosity(BlockVerbosity::LegacyBoolean);
    let by_hash = p
        .get_header_by_hash(FULL_HASH.parse().unwrap())
        .await
        .unwrap();
    let by_height = p.get_header_by_height(115).await.unwrap();
    let latest = p.get_header(BlockId::Latest).await.unwrap();
    for header in [&by_hash, &by_height, &latest] {
        assert_eq!(header.hash.to_string(), FULL_HASH);
        assert_eq!(header.height, 115);
    }
    assert_eq!(latest.confirmations, -1);
    assert_eq!(server.finish().len(), 5); // No extra tip read or reorg retry.
}

#[tokio::test]
async fn header_selectors_validate_resolved_hash_and_explicit_height() {
    let hash = FULL_HASH.parse().unwrap();
    for id in [BlockId::Hash(hash), BlockId::Height(115), BlockId::Latest] {
        let mut steps = match id {
            BlockId::Hash(_) => vec![],
            BlockId::Height(height) => vec![Step::result(
                "getblockhash",
                json!([height]),
                &quote(FULL_HASH),
            )],
            BlockId::Latest => vec![Step::result(
                "getbestblockhash",
                json!([]),
                &quote(FULL_HASH),
            )],
        };
        steps.push(Step::result(
            "getblockheader",
            json!([FULL_HASH, true]),
            &header(GENESIS),
        ));
        let count = steps.len();
        let server = Server::start(steps);
        let p = Provider::new(transport(&server));
        assert!(matches!(
            p.get_header(id).await,
            Err(Error::HashMismatch { expected, actual })
                if expected == hash && actual == GENESIS.parse().unwrap()
        ));
        assert_eq!(server.finish().len(), count);
    }
    let server = Server::start(vec![
        Step::result("getblockhash", json!([116]), &quote(FULL_HASH)),
        Step::result("getblockheader", json!([FULL_HASH, true]), FULL_BLOCK),
    ]);
    let p = Provider::new(transport(&server));
    assert!(matches!(
        p.get_header_by_height(116).await,
        Err(Error::InvalidResponse { method, reason: "returned header has a different height" })
            if method == "getblockheader"
    ));
    assert_eq!(server.finish().len(), 2);
}

#[tokio::test]
async fn header_selectors_preserve_lookup_and_fetch_errors() {
    for (id, method, params) in [
        (BlockId::Height(116), "getblockhash", json!([116])),
        (BlockId::Latest, "getbestblockhash", json!([])),
    ] {
        let server = Server::start(vec![Step::body(
            method,
            params,
            500,
            r#"{"result":null,"error":{"code":-8,"message":"lookup failed"},"id":$ID}"#,
        )]);
        let p = Provider::new(transport(&server));
        assert!(matches!(
            p.get_header(id).await,
            Err(Error::Rpc { method: actual, code: -8, status: 500, .. }) if actual == method
        ));
        assert_eq!(server.finish().len(), 1);
    }
    let server = Server::start(vec![
        Step::result("getblockhash", json!([115]), &quote(FULL_HASH)),
        Step::body(
            "getblockheader",
            json!([FULL_HASH, true]),
            500,
            r#"{"result":null,"error":{"code":-5,"message":"Block not found"},"id":$ID}"#,
        ),
    ]);
    let p = Provider::new(transport(&server));
    assert!(matches!(
        p.get_header_by_height(115).await,
        Err(Error::Rpc { method, code: -5, message, status: 500, .. })
            if method == "getblockheader" && message == "Block not found"
    ));
    assert_eq!(server.finish().len(), 2);
}

#[tokio::test]
async fn block_builder_default_and_full_preserve_core_fixture() {
    fn require_send<T: Send>(value: T) -> T {
        value
    }
    let hashes = block_hashes();
    let server = Server::start(vec![
        Step::result("getblock", json!([FULL_HASH, 1]), &hashes),
        Step::result("getblock", json!([FULL_HASH, 2]), FULL_BLOCK),
    ]);
    let p = Provider::new(transport(&server));
    let hash = FULL_HASH.parse().unwrap();
    // Dropping either unpolled mode must leave the server's two expected calls untouched.
    for request in [p.get_block_by_hash(hash), p.get_block_by_hash(hash).full()] {
        drop(require_send(require_send(request).into_future()));
    }
    let block = p.get_block_by_hash(hash).await.unwrap();
    assert_eq!(
        block.transactions.as_hashes().unwrap(),
        &[COINBASE.parse().unwrap(), PAYMENT.parse().unwrap()]
    );
    assert!(block.transactions.as_transactions().is_none());
    let full = require_send(p.get_block_by_hash(hash).full().into_future())
        .await
        .unwrap();
    assert_eq!(full.size, 659);
    assert_eq!(full.header.difficulty.as_str(), "4.656542373906925e-10");
    assert_eq!(
        full.header.chainwork,
        "00000000000000000000000000000000000000000000000000000000000000e8"
    );
    assert_eq!(full.transactions.len(), 2);
    assert!(!full.transactions.is_empty());
    assert!(full.transactions.as_hashes().is_none());
    let tx = full.transactions.as_transactions().unwrap();
    assert_eq!(
        [tx[0].txid.to_string(), tx[1].txid.to_string()],
        [COINBASE, PAYMENT]
    );
    assert!(tx.iter().all(|tx| tx.hex.is_none() && tx.weight.is_none()));
    assert!(
        matches!(&tx[0].vin[0].kind, TransactionInputKind::Coinbase { coinbase } if coinbase == "01730101")
    );
    assert_eq!(tx[0].vin[0].sequence, u32::MAX);
    assert!(tx[0].vin[0].script_sig.is_none());
    assert!(
        matches!(tx[1].vin[0].kind, TransactionInputKind::Spend { txid, vout: 1 } if txid.to_string() == "97fadce49693712ba823ee726dab962e1fc192c841411b8dd21611ea24ff746e")
    );
    assert_eq!(tx[1].vin[0].sequence, u32::MAX - 1);
    assert!(
        tx[1].vin[0]
            .script_sig
            .as_ref()
            .unwrap()
            .asm
            .contains("[ALL]")
    );
    let outputs: Vec<_> = tx
        .iter()
        .flat_map(|tx| &tx.vout)
        .map(|o| (o.n, o.value.koinu(), o.value.source_text()))
        .collect();
    assert_eq!(
        outputs,
        [
            (0, 50_000_000_226_000, "500000.00226000"),
            (1, 0, "0.00000000"),
            (0, 275_000_000, "2.75000000"),
            (1, 1_049_774_000, "10.49774000")
        ]
    );
    assert_eq!(server.finish().len(), 2);
}

#[tokio::test]
async fn block_builder_keeps_empty_modes_and_rejects_wrong_shapes() {
    let empty = block_with_tx("[]");
    let hashes = block_hashes();
    let mixed = block_with_tx(&format!(r#"["{COINBASE}",{{}}]"#));
    for (full, response, valid) in [
        (false, empty.as_str(), true),
        (true, empty.as_str(), true),
        (false, FULL_BLOCK, false),
        (true, hashes.as_str(), false),
        (false, mixed.as_str(), false),
    ] {
        let server = Server::start(vec![Step::result(
            "getblock",
            json!([FULL_HASH, if full { 2 } else { 1 }]),
            response,
        )]);
        let p = Provider::new(transport(&server));
        let request = p.get_block_by_hash(FULL_HASH.parse().unwrap());
        let result = if full {
            request.full().await
        } else {
            request.await
        };
        if valid {
            let tx = result.unwrap().transactions;
            assert!(tx.is_empty());
            assert_eq!(tx.len(), 0);
            assert!(matches!(
                (&tx, full),
                (BlockTransactions::Hashes(_), false) | (BlockTransactions::Full(_), true)
            ));
        } else {
            assert!(matches!(result, Err(Error::InvalidResponse { .. })));
        }
        server.finish();
    }
}

#[tokio::test]
async fn block_builder_legacy_full_is_local_and_hashes_keep_old_contract() {
    let hashes = block_hashes();
    let server = Server::start(
        (0..3)
            .map(|_| Step::result("getblock", json!([FULL_HASH, true]), &hashes))
            .collect(),
    );
    let p = Provider::new(transport(&server)).with_block_verbosity(BlockVerbosity::LegacyBoolean);
    let hash = FULL_HASH.parse().unwrap();
    let error = p.get_block_by_hash(hash).full().await.unwrap_err();
    assert!(matches!(
        error,
        Error::UnsupportedBlockVerbosity {
            verbosity: 2,
            mode: BlockVerbosity::LegacyBoolean
        }
    ));
    assert!(
        error
            .to_string()
            .contains("getblock verbosity 2 is unsupported in legacy boolean mode")
    );
    let default = p.get_block_by_hash(hash).await.unwrap();
    let reset = p.get_block_by_hash(hash).full().hashes().await.unwrap();
    let old = p.block_info(hash).await.unwrap();
    assert_eq!(default.transactions.as_hashes(), Some(old.tx.as_slice()));
    assert_eq!(reset.transactions.as_hashes(), Some(old.tx.as_slice()));
    assert_eq!(server.finish().len(), 3);
}

#[tokio::test]
async fn block_builder_rejects_wrong_hash_and_ambiguous_coinbase() {
    let hashes = block_hashes();
    let ambiguous = FULL_BLOCK.replacen(
        r#""coinbase": "01730101""#,
        &format!(r#""coinbase": "01730101", "txid": "{PAYMENT}", "vout": 0"#),
        1,
    );
    let server = Server::start(vec![
        Step::result("getblock", json!([GENESIS, 1]), &hashes),
        Step::result("getblock", json!([GENESIS, 2]), FULL_BLOCK),
        Step::result("getblock", json!([FULL_HASH, 2]), &ambiguous),
    ]);
    let p = Provider::new(transport(&server));
    for result in [
        p.get_block_by_hash(GENESIS.parse().unwrap()).await,
        p.get_block_by_hash(GENESIS.parse().unwrap()).full().await,
    ] {
        assert!(
            matches!(result, Err(Error::HashMismatch { expected, actual }) if expected.to_string() == GENESIS && actual.to_string() == FULL_HASH)
        );
    }
    assert!(matches!(
        p.get_block_by_hash(FULL_HASH.parse().unwrap()).full().await,
        Err(Error::InvalidResponse { .. })
    ));
    server.finish();
}

#[tokio::test]
async fn real_http_read_path_and_basic_auth() {
    let block = quote(&hex(BLOCK));
    let server = Server::start(vec![
        Step::result("getblockchaininfo", json!([]), &chain_info("regtest")),
        Step::result("getblockhash", json!([0]), &quote(GENESIS)),
        Step::result("getblockhash", json!([0]), &quote(GENESIS)),
        Step::result("getblock", json!([GENESIS, 0]), &block),
        Step::result("getblockhash", json!([0]), &quote(GENESIS)),
    ]);
    let provider = Provider::new(transport(&server));
    let info = provider.validate_network(Network::Regtest).await.unwrap();
    assert_eq!(info.verificationprogress.as_str(), "0.99999999999999999");
    let check = provider.check_block_at_height(0).await.unwrap();
    assert_eq!(check.block_hash.to_string(), GENESIS);
    assert_eq!(check.byte_len, BLOCK.len());
    for (i, captured) in server.finish().iter().enumerate() {
        assert_eq!(captured["request"]["id"], i + 1);
        assert!(
            captured["headers"]
                .as_str()
                .unwrap()
                .contains("Basic dXNlcjpwYXNz")
        );
    }
}
#[tokio::test]
async fn raw_and_verbose_headers_and_blocks_are_distinct() {
    let verbose = header(GENESIS);
    let block_verbose = verbose.trim_end_matches('}').to_string()
        + &format!(r#", "size":{},"tx":["{TXID}"]}}"#, BLOCK.len());
    let server = Server::start(vec![
        Step::result(
            "getblockheader",
            json!([GENESIS, false]),
            &quote(&hex(&BLOCK[..80])),
        ),
        Step::result("getblockheader", json!([GENESIS, true]), &verbose),
        Step::result("getblock", json!([GENESIS, 1]), &block_verbose),
    ]);
    let p = Provider::new(transport(&server));
    assert_eq!(
        p.raw_block_header(GENESIS.parse().unwrap()).await.unwrap(),
        &BLOCK[..80]
    );
    assert_eq!(
        p.block_header(GENESIS.parse().unwrap())
            .await
            .unwrap()
            .difficulty
            .as_str(),
        "1.00000000000000001e-8"
    );
    let info = p.block_info(GENESIS.parse().unwrap()).await.unwrap();
    assert_eq!(info.tx[0].to_string(), TXID);
    assert_eq!(info.header.difficulty.as_str(), "1.00000000000000001e-8");
    server.finish();
}
#[tokio::test]
async fn auxpow_header_requires_complete_payload_but_base_remains_usable() {
    let server = Server::start(vec![
        Step::result(
            "getblockheader",
            json!([AUX_HASH, false]),
            &quote(&hex(&AUX_BLOCK[..80])),
        ),
        Step::result(
            "getblockheader",
            json!([AUX_HASH, false]),
            &quote(&hex(&AUX_BLOCK[..80])),
        ),
        Step::result(
            "getblockheader",
            json!([AUX_HASH, false]),
            &quote(&hex(&AUX_BLOCK[..297])),
        ),
    ]);
    let p = Provider::new(transport(&server));
    assert!(matches!(
        p.raw_block_header(AUX_HASH.parse().unwrap()).await,
        Err(Error::InvalidResponse { .. })
    ));
    assert_eq!(
        p.base_block_header(AUX_HASH.parse().unwrap())
            .await
            .unwrap()
            .block_id()
            .to_string(),
        AUX_HASH
    );
    assert_eq!(
        p.raw_block_header(AUX_HASH.parse().unwrap())
            .await
            .unwrap()
            .len(),
        297
    );
    server.finish();
}
#[tokio::test]
async fn legacy_boolean_is_explicit_and_never_replayed_on_error() {
    let server = Server::start(vec![
        Step::result("getblock", json!([GENESIS, false]), &quote(&hex(BLOCK))),
        Step::body(
            "getblock",
            json!([GENESIS, 0]),
            500,
            r#"{"result":null,"error":{"code":-8,"message":"unsupported verbosity"},"id":$ID}"#,
        ),
    ]);
    let p = Provider::new(transport(&server)).with_block_verbosity(BlockVerbosity::LegacyBoolean);
    assert_eq!(p.raw_block(GENESIS.parse().unwrap()).await.unwrap(), BLOCK);
    // Numeric mode reports the node's rejection; it must not guess a boolean fallback.
    let numeric = Provider::new(transport(&server));
    assert!(matches!(
        numeric.raw_block(GENESIS.parse().unwrap()).await,
        Err(Error::Rpc { code: -8, .. })
    ));
    assert_eq!(server.finish().len(), 2);
}
#[tokio::test]
async fn structured_core_errors_survive_non_success_statuses() {
    for (status, code, compatible) in [
        (200, -28, true),
        (299, -32601, true),
        (300, -28, false),
        (400, -32600, true),
        (404, -32601, true),
        (500, -28, true),
        (400, -32601, false),
        (404, -32600, false),
        (500, -32600, false),
        (500, -32601, false),
        (401, -32601, false),
        (503, -28, false),
        (504, -32601, false),
    ] {
        let server = Server::start(vec![Step::body(
            "getblockcount",
            json!([]),
            status,
            &format!(
                r#"{{"result":null,"error":{{"code":{code},"message":"RPC error","data":{{"attempt":9007199254740993}}}},"id":$ID}}"#
            ),
        )]);
        let error = Provider::new(transport(&server))
            .block_count()
            .await
            .unwrap_err();
        assert_eq!(
            error.is_core_compatible_rpc_error(),
            compatible,
            "HTTP {status}, code {code}"
        );
        match error {
            Error::Rpc {
                method,
                code: actual_code,
                message,
                data,
                status: s,
            } => {
                assert_eq!(method, "getblockcount");
                assert_eq!(actual_code, code);
                assert_eq!(message, "RPC error");
                assert_eq!(s, status);
                assert_eq!(data.unwrap().get(), r#"{"attempt":9007199254740993}"#);
            }
            other => panic!("{other:?}"),
        }
        server.finish();
    }
}
#[tokio::test]
async fn rejects_wrong_missing_duplicate_and_malformed_envelopes() {
    for body in [
        r#"{"result":1,"error":null,"id":99}"#,
        r#"{"result":null,"error":{"code":-32601,"message":"unknown method"},"id":99}"#,
        r#"{"result":1,"error":null,"id":"1"}"#,
        r#"{"result":1,"error":null,"id":null}"#,
        r#"{"result":1,"error":null}"#,
        r#"{"error":null,"id":$ID}"#,
        r#"{"result":1,"id":$ID}"#,
        r#"{"result":1,"error":null,"id":$ID,"id":$ID}"#,
        r#"{"result":1,"error":{"code":-1,"message":"bad"},"id":$ID}"#,
        r#"{"result":null,"error":{"code":"bad","message":"bad"},"id":$ID}"#,
        r#"{"result":"wrong type","error":null,"id":$ID}"#,
        "not json",
        "Work queue depth exceeded",
    ] {
        let server = Server::start(vec![Step::body("getblockcount", json!([]), 200, body)]);
        let error = Provider::new(transport(&server))
            .block_count()
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidResponse { .. }), "{body}");
        assert!(!error.is_core_compatible_rpc_error(), "{body}");
        server.finish();
    }
}
#[tokio::test]
async fn http_errors_without_envelopes_remain_http_errors() {
    for (status, body) in [
        (401, "Unauthorized"),
        (500, "proxy: Work queue depth exceeded"),
        (503, "Work queue depth exceeded: private details"),
        (503, r#""Work queue depth exceeded""#),
        (500, r#"{"result":1,"error":null,"id":$ID}"#),
    ] {
        let server = Server::start(vec![Step::body("getblockcount", json!([]), status, body)]);
        let error = Provider::new(transport(&server))
            .block_count()
            .await
            .unwrap_err();
        assert!(matches!(error, Error::HttpStatus { status: s } if s == status));
        assert!(!error.is_core_compatible_rpc_error());
        server.finish();
    }
}
#[tokio::test]
async fn work_queue_full_preserves_method_and_native_or_proxy_status() {
    for (status, body) in [
        (500, "Work queue depth exceeded"),
        (503, "\tWork queue depth exceeded\r\n"),
    ] {
        let server = Server::start(vec![Step::body("getblockcount", json!([]), status, body)]);
        assert!(matches!(
            Client::new(transport(&server))
                .call_with_response_limit::<_, u64>("getblockcount", json!([]), body.len()).await,
            Err(Error::WorkQueueFull { method, status: actual }) if method == "getblockcount" && actual == status
        ));
        assert_eq!(server.finish().len(), 1);
    }
}
#[tokio::test]
async fn queue_marker_cannot_override_response_budget_or_rpc_fault() {
    let body = "Work queue depth exceeded\n";
    let server = Server::start(vec![
        Step::body("getblockcount", json!([]), 500, body),
        Step::body(
            "getblockcount",
            json!([]),
            503,
            r#"{"result":null,"error":{"code":-28,"message":"Work queue depth exceeded"},"id":$ID}"#,
        ),
    ]);
    let client = Client::new(transport(&server));
    assert!(matches!(
        client.call_with_response_limit::<_, u64>("getblockcount", json!([]), body.len() - 1).await,
        Err(Error::Transport(TransportError::ResponseTooLarge { limit })) if limit == body.len() - 1
    ));
    assert!(
        matches!(client.call::<_, u64>("getblockcount", json!([])).await,
            Err(Error::Rpc { status: 503, code: -28, message, .. }) if message == "Work queue depth exceeded"
        )
    );
    assert_eq!(server.finish().len(), 2);
}
#[tokio::test]
async fn real_null_exact_money_and_mempool_responses() {
    let server = Server::start(vec![
        Step::result("gettxout", json!([TXID, 0, false]), "null"),
        Step::result("gettxout", json!([TXID, 0, true]), &txout("1e-8")),
        Step::result("getrawmempool", json!([false]), &format!(r#"["{TXID}"]"#)),
        Step::result(
            "getmempoolinfo",
            json!([]),
            r#"{"size":1,"bytes":100,"usage":200,"mempoolminfee":0.00000001}"#,
        ),
    ]);
    let p = Provider::new(transport(&server));
    assert!(
        p.tx_out(outpoint(), SpendView::ConfirmedOnly)
            .await
            .unwrap()
            .is_none()
    );
    let output = p
        .tx_out(outpoint(), SpendView::IncludeMempool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output.value.koinu(), 1);
    assert_eq!(output.value.source_text(), "1e-8");
    assert_eq!(p.raw_mempool().await.unwrap()[0].to_string(), TXID);
    assert_eq!(
        p.mempool_info()
            .await
            .unwrap()
            .mempoolminfee
            .unwrap()
            .koinu(),
        1
    );
    server.finish();
}
#[tokio::test]
async fn exact_money_rejection_occurs_at_real_http_boundary() {
    for value in [
        "0.0000000100",
        "184467440737.09551616",
        "1e2147483648",
        "0e-2147483649",
        "-0.1",
    ] {
        let server = Server::start(vec![Step::result(
            "gettxout",
            json!([TXID, 0, true]),
            &txout(value),
        )]);
        assert!(matches!(
            Provider::new(transport(&server))
                .tx_out(outpoint(), SpendView::IncludeMempool)
                .await,
            Err(Error::InvalidResponse { .. })
        ));
        server.finish();
    }
}
#[tokio::test]
async fn response_limit_checks_declared_chunked_and_exact_boundary() {
    let body = r#"{"result":7,"error":null,"id":1}"#;
    for (limit, chunked, declared, success) in [
        (body.len(), false, None, true),
        (body.len() - 1, false, None, false),
        (body.len() - 1, true, None, false),
        (32, false, Some(1_000_000), false),
    ] {
        let mut step = Step::body("getblockcount", json!([]), 200, body);
        step.chunked = chunked;
        step.declared_length = declared;
        let server = Server::start(vec![step]);
        let client = Client::with_config(
            transport(&server),
            ClientConfig {
                max_response_bytes: limit,
            },
        );
        let result = client.call::<_, u64>("getblockcount", json!([])).await;
        if success {
            assert_eq!(result.unwrap(), 7);
        } else {
            assert!(
                matches!(result,Err(Error::Transport(TransportError::ResponseTooLarge{limit:l})) if l==limit)
            );
        }
        server.finish();
    }
}
#[tokio::test]
async fn ids_are_shared_between_client_clones() {
    let server = Server::start(vec![
        Step::result("getblockcount", json!([]), "1"),
        Step::result("getblockcount", json!([]), "2"),
    ]);
    let first = Client::new(transport(&server));
    let second = first.clone();
    assert_eq!(
        first
            .call::<_, u64>("getblockcount", json!([]))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        second
            .call::<_, u64>("getblockcount", json!([]))
            .await
            .unwrap(),
        2
    );
    let requests = server.finish();
    assert_eq!(requests[0]["request"]["id"], 1);
    assert_eq!(requests[1]["request"]["id"], 2);
}
#[tokio::test]
async fn network_identity_checks_both_chain_name_and_genesis() {
    for (chain, genesis) in [("main", GENESIS), ("regtest", TXID)] {
        let server = Server::start(vec![
            Step::result("getblockchaininfo", json!([]), &chain_info(chain)),
            Step::result("getblockhash", json!([0]), &quote(genesis)),
        ]);
        assert!(matches!(
            Provider::new(transport(&server))
                .validate_network(Network::Regtest)
                .await,
            Err(Error::NetworkMismatch { .. })
        ));
        server.finish();
    }
}
#[tokio::test]
async fn changed_anchor_prevents_success() {
    let server = Server::start(vec![
        Step::result("getblockhash", json!([0]), &quote(GENESIS)),
        Step::result("getblock", json!([GENESIS, 0]), &quote(&hex(BLOCK))),
        Step::result("getblockhash", json!([0]), &quote(TXID)),
    ]);
    assert!(matches!(
        Provider::new(transport(&server))
            .check_block_at_height(0)
            .await,
        Err(Error::AnchorChanged { height: 0, .. })
    ));
    server.finish();
}
#[tokio::test]
async fn wrong_hash_and_bad_hex_are_rejected() {
    for result in [quote("nothex"), quote("0"), quote(&hex(BLOCK))] {
        let server = Server::start(vec![Step::result("getblock", json!([TXID, 0]), &result)]);
        assert!(
            Provider::new(transport(&server))
                .raw_block(TXID.parse().unwrap())
                .await
                .is_err()
        );
        server.finish();
    }
}
#[tokio::test]
async fn utxo_uses_selected_n_and_hex_in_both_views() {
    for view in [SpendView::ConfirmedOnly, SpendView::IncludeMempool] {
        for (selected, other, excluded) in [("51", "6a", false), ("6A", "zz", true)] {
            let mut parent: serde_json::Value =
                serde_json::from_str(&parent(1, Some(GENESIS))).unwrap();
            // Reverse the output order and contradict the selected output's labels.
            parent["vout"] = json!([
                {"n":7,"value":1,"scriptPubKey":{"asm":"","hex":other,"type":"nonstandard"}},
                {"n":0,"value":88,"scriptPubKey":{
                    "asm":if excluded { "OP_TRUE" } else { "OP_RETURN" },
                    "hex":selected,"type":if excluded { "pubkeyhash" } else { "nulldata" }
                }}
            ]);
            let mut steps = vec![
                tip(),
                Step::result("gettxout", json!([TXID, 0, view.include_mempool()]), "null"),
                Step::result(
                    "getrawtransaction",
                    json!([TXID, true]),
                    &parent.to_string(),
                ),
            ];
            if !excluded {
                steps.push(Step::result(
                    "getblockheader",
                    json!([GENESIS, true]),
                    &header(GENESIS),
                ));
                steps.push(Step::result("getblockhash", json!([0]), &quote(GENESIS)));
            }
            steps.push(tip());
            let server = Server::start(steps);
            let observation = Provider::new(transport(&server))
                .utxo_status(outpoint(), view)
                .await
                .unwrap();
            assert_eq!(observation.view, view);
            assert_eq!(observation.tip.to_string(), GENESIS);
            if excluded {
                assert!(matches!(observation.status, UtxoStatus::Unspendable));
            } else {
                assert!(
                    matches!(observation.status, UtxoStatus::Spent { parent_block: Some(hash) }
                    if hash.to_string() == GENESIS)
                );
            }
            server.finish();
        }
    }
}

#[tokio::test]
async fn utxo_rejects_inconsistent_positive_and_malformed_script_hex() {
    use planchet_consensus::script::MAX_SCRIPT_SIZE;
    let oversized = "51".repeat(MAX_SCRIPT_SIZE + 1);
    let malformed_tail = format!("{oversized}zz");
    for (positive, script, reason) in [
        (true, "6a", "gettxout returned an unspendable script"),
        (
            true,
            oversized.as_str(),
            "gettxout returned an unspendable script",
        ),
        (true, "0", "invalid scriptPubKey hexadecimal data"),
        (
            true,
            malformed_tail.as_str(),
            "invalid scriptPubKey hexadecimal data",
        ),
        (
            false,
            malformed_tail.as_str(),
            "invalid scriptPubKey hexadecimal data",
        ),
    ] {
        let mut steps = vec![tip()];
        let method = if positive {
            "gettxout"
        } else {
            "getrawtransaction"
        };
        if positive {
            steps.push(Step::result(
                "gettxout",
                json!([TXID, 0, true]),
                &txout_with_script(script),
            ));
        } else {
            steps.push(Step::result("gettxout", json!([TXID, 0, true]), "null"));
            steps.push(Step::result(
                "getrawtransaction",
                json!([TXID, true]),
                &parent_with_script(script, 1, Some(GENESIS)),
            ));
        }
        let server = Server::start(steps);
        let error = Provider::new(transport(&server))
            .utxo_status(outpoint(), SpendView::IncludeMempool)
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::InvalidResponse { method: actual_method, reason: actual_reason }
            if actual_method == method && actual_reason == reason)
        );
        server.finish();
    }
}

#[tokio::test]
async fn utxo_unspendable_still_requires_stable_tip() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, true]), "null"),
        Step::result(
            "getrawtransaction",
            json!([TXID, true]),
            &parent_with_script("6a", 1, Some(GENESIS)),
        ),
        Step::result("getbestblockhash", json!([]), &quote(TXID)),
    ]);
    assert!(matches!(
        Provider::new(transport(&server))
            .utxo_status(outpoint(), SpendView::IncludeMempool)
            .await,
        Err(Error::TipChanged { .. })
    ));
    server.finish();
}

#[tokio::test]
async fn utxo_availability_distinguishes_core_absence_from_failures() {
    for (method, params, unknown) in [
        (
            "getrawtransaction",
            json!([TXID, true]),
            UtxoUnknown::ParentUnavailable,
        ),
        (
            "getmempoolentry",
            json!([TXID]),
            UtxoUnknown::ParentNotObservedInMempool,
        ),
    ] {
        for (status, code, expected_absence) in [
            (200, -5, true),
            (500, -5, true),
            (401, -5, false),
            (502, -5, false),
            (500, -8, false),
        ] {
            let mut steps = vec![
                tip(),
                Step::result("gettxout", json!([TXID, 0, true]), "null"),
            ];
            if method == "getmempoolentry" {
                steps.push(Step::result(
                    "getrawtransaction",
                    json!([TXID, true]),
                    &parent(0, None),
                ));
            }
            let mut fault = status_rpc_error(method, params.clone(), code);
            fault.status = status;
            steps.push(fault);
            if expected_absence {
                steps.push(tip());
            }
            let server = Server::start(steps);
            let result = Provider::new(transport(&server))
                .utxo_status(outpoint(), SpendView::IncludeMempool)
                .await;
            if expected_absence {
                assert!(
                    matches!(result.unwrap().status, UtxoStatus::Unknown(actual) if actual == unknown)
                );
            } else {
                assert!(
                    matches!(result, Err(Error::Rpc { method: actual_method, code: actual_code, status: actual_status, .. })
                    if actual_method == method && actual_code == code && actual_status == status)
                );
            }
            server.finish();
        }
    }
}

#[tokio::test]
async fn utxo_null_is_unknown_when_parent_is_unavailable() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, false]), "null"),
        Step::body(
            "getrawtransaction",
            json!([TXID, true]),
            500,
            r#"{"result":null,"error":{"code":-5,"message":"No such transaction"},"id":$ID}"#,
        ),
        tip(),
    ]);
    let status = Provider::new(transport(&server))
        .utxo_status(outpoint(), SpendView::ConfirmedOnly)
        .await
        .unwrap();
    assert!(matches!(
        status.status,
        UtxoStatus::Unknown(UtxoUnknown::ParentUnavailable)
    ));
    server.finish();
}
#[tokio::test]
async fn confirmed_spent_requires_parent_active_chain_evidence() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, false]), "null"),
        Step::result(
            "getrawtransaction",
            json!([TXID, true]),
            &parent(1, Some(GENESIS)),
        ),
        Step::result("getblockheader", json!([GENESIS, true]), &header(GENESIS)),
        Step::result("getblockhash", json!([0]), &quote(GENESIS)),
        tip(),
    ]);
    let status = Provider::new(transport(&server))
        .utxo_status(outpoint(), SpendView::ConfirmedOnly)
        .await
        .unwrap();
    assert!(
        matches!(status.status,UtxoStatus::Spent{parent_block:Some(hash)} if hash.to_string()==GENESIS)
    );
    server.finish();
}
#[tokio::test]
async fn confirmed_view_does_not_classify_unconfirmed_parent_as_spent() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, false]), "null"),
        Step::result("getrawtransaction", json!([TXID, true]), &parent(0, None)),
        tip(),
    ]);
    let status = Provider::new(transport(&server))
        .utxo_status(outpoint(), SpendView::ConfirmedOnly)
        .await
        .unwrap();
    assert!(matches!(
        status.status,
        UtxoStatus::Unknown(UtxoUnknown::ParentNotActive)
    ));
    server.finish();
}
#[tokio::test]
async fn utxo_observation_rejects_tip_drift() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, true]), &txout("1")),
        Step::result("getbestblockhash", json!([]), &quote(TXID)),
    ]);
    assert!(matches!(
        Provider::new(transport(&server))
            .utxo_status(outpoint(), SpendView::IncludeMempool)
            .await,
        Err(Error::TipChanged { .. })
    ));
    server.finish();
}
#[test]
fn credentials_and_unsupported_endpoints_are_redacted() {
    let auth = BasicAuth::new("private-user", "private-password");
    let t = HttpTransport::new(
        "http://127.0.0.1/private-wallet",
        Some(auth.clone()),
        HttpConfig::default(),
    )
    .unwrap();
    let debug = format!("{auth:?} {t:?} {:?}", Client::new(t.clone()));
    for secret in ["private-user", "private-password", "private-wallet"] {
        assert!(!debug.contains(secret));
    }
    for url in [
        "https://secret:password@localhost",
        "ftp://localhost",
        "http://secret:password@localhost",
        "http://localhost/?token=secret",
    ] {
        let error = HttpTransport::new(url, None, HttpConfig::default()).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("secret"));
    }
}
#[tokio::test]
async fn redirects_are_not_followed_or_downgraded() {
    let mut step = Step::body("getblockcount", json!([]), 302, "redirect");
    step.extra_header = "Location: https://127.0.0.1:1/secret\r\n".into();
    let server = Server::start(vec![step]);
    assert!(matches!(
        Provider::new(transport(&server)).block_count().await,
        Err(Error::HttpStatus { status: 302 })
    ));
    server.finish();
}
#[tokio::test]
async fn broadcast_timeout_is_unknown_and_no_replay_occurs() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            if let Ok((s, _)) = listener.accept() {
                break s;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        };
        let (_, request) = read_request(&mut stream);
        assert_eq!(request["method"], "sendrawtransaction");
        let until = Instant::now() + Duration::from_millis(200);
        let mut count = 1;
        while Instant::now() < until {
            if listener.accept().is_ok() {
                count += 1
            }
            thread::sleep(Duration::from_millis(2));
        }
        let _ = stream.write_all(b"");
        count
    });
    let config = HttpConfig {
        request_timeout: Duration::from_millis(50),
        ..Default::default()
    };
    let p = Provider::new(HttpTransport::new(&url, None, config).unwrap());
    let error = p.broadcast(&BLOCK[81..]).await.unwrap_err();
    assert!(
        matches!(error,Error::SubmissionUnknown{txid,cause} if txid.to_string()==TXID && matches!(*cause,Error::Transport(TransportError::Timeout)))
    );
    assert_eq!(server.join().unwrap(), 1);
}
#[tokio::test]
async fn broadcast_queue_error_keeps_single_submission_and_canonical_txid() {
    let bytes = &BLOCK[81..];
    let server = Server::start(vec![Step::body(
        "sendrawtransaction",
        json!([hex(bytes)]),
        503,
        "Work queue depth exceeded",
    )]);
    assert!(matches!(
        Provider::new(transport(&server)).broadcast(bytes).await,
        Err(Error::SubmissionUnknown { txid, cause }) if txid.to_string() == TXID
            && matches!(cause.as_ref(), Error::WorkQueueFull { method, status: 503 } if method == "sendrawtransaction")
    ));
    assert_eq!(server.finish().len(), 1);
}
#[tokio::test]
async fn broadcast_rejection_with_wrong_response_id_is_ambiguous() {
    let bytes = &BLOCK[81..];
    let server = Server::start(vec![Step::body(
        "sendrawtransaction",
        json!([hex(bytes)]),
        500,
        r#"{"result":null,"error":{"code":-27,"message":"already in chain"},"id":0}"#,
    )]);
    let error = Provider::new(transport(&server))
        .broadcast(bytes)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::SubmissionUnknown { txid, cause }
        if txid.to_string() == TXID && matches!(*cause, Error::InvalidResponse {
            ref method, reason: "response id does not match request"
        } if method == "sendrawtransaction")));
    assert_eq!(server.finish().len(), 1);
}
#[tokio::test]
async fn broadcast_reconciles_returned_txid_and_preserves_rejections() {
    for (result, expected) in [(TXID, true), (GENESIS, false)] {
        let server = Server::start(vec![Step::result(
            "sendrawtransaction",
            json!([hex(&BLOCK[81..])]),
            &quote(result),
        )]);
        let response = Provider::new(transport(&server))
            .broadcast(&BLOCK[81..])
            .await;
        if expected {
            assert_eq!(response.unwrap().to_string(), TXID);
        } else {
            assert!(matches!(response, Err(Error::BroadcastTxidMismatch { .. })));
        }
        server.finish();
    }
    let server = Server::start(vec![Step::body(
        "sendrawtransaction",
        json!([hex(&BLOCK[81..])]),
        500,
        r#"{"result":null,"error":{"code":-26,"message":"rejected"},"id":$ID}"#,
    )]);
    assert!(matches!(
        Provider::new(transport(&server))
            .broadcast(&BLOCK[81..])
            .await,
        Err(Error::Rpc { code: -26, .. })
    ));
    server.finish();
}
#[tokio::test]
async fn typed_general_chain_and_transaction_reads_use_core_parameters() {
    let raw_tx = &BLOCK[81..];
    let server = Server::start(vec![
        Step::result(
            "getnetworkinfo",
            json!([]),
            r#"{"version":1140900,"subversion":"/Shibetoshi:1.14.9/","protocolversion":70015,"connections":0,"relayfee":0.00100000}"#,
        ),
        Step::result(
            "getchaintips",
            json!([]),
            &format!(r#"[{{"height":0,"hash":"{GENESIS}","branchlen":0,"status":"active"}}]"#),
        ),
        Step::result(
            "getrawtransaction",
            json!([TXID, false]),
            &quote(&hex(raw_tx)),
        ),
        Step::result(
            "getrawtransaction",
            json!([TXID, true]),
            &parent(1, Some(GENESIS)),
        ),
        Step::result(
            "decoderawtransaction",
            json!([hex(raw_tx)]),
            &parent(0, None),
        ),
        Step::result(
            "getmempoolentry",
            json!([TXID]),
            r#"{"size":123,"fee":0.00000001,"time":123456,"height":1,"depends":[]}"#,
        ),
    ]);
    let p = Provider::new(transport(&server));
    assert_eq!(p.network_info().await.unwrap().relayfee.koinu(), 100_000);
    assert_eq!(p.chain_tips().await.unwrap()[0].status, "active");
    assert_eq!(
        p.raw_transaction(TXID.parse().unwrap()).await.unwrap(),
        raw_tx
    );
    assert_eq!(
        p.transaction_info(TXID.parse().unwrap())
            .await
            .unwrap()
            .vout[0]
            .value
            .koinu(),
        8_800_000_000
    );
    assert_eq!(
        p.decode_transaction(raw_tx).await.unwrap().txid.to_string(),
        TXID
    );
    assert_eq!(
        p.mempool_entry(TXID.parse().unwrap())
            .await
            .unwrap()
            .fee
            .koinu(),
        1
    );
    server.finish();
}
#[tokio::test]
async fn null_with_invalid_output_index_stays_unknown() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 9, true]), "null"),
        Step::result(
            "getrawtransaction",
            json!([TXID, true]),
            &parent(1, Some(GENESIS)),
        ),
        tip(),
    ]);
    let status = Provider::new(transport(&server))
        .utxo_status(
            OutPoint::new(TXID.parse().unwrap(), 9),
            SpendView::IncludeMempool,
        )
        .await
        .unwrap();
    assert!(matches!(
        status.status,
        UtxoStatus::Unknown(UtxoUnknown::InvalidOutputIndex)
    ));
    server.finish();
}
#[tokio::test]
async fn mempool_parent_spend_and_eviction_remain_distinct() {
    for present in [true, false] {
        let entry = if present {
            Step::result(
                "getmempoolentry",
                json!([TXID]),
                r#"{"size":100,"fee":0.01,"time":1000,"height":1}"#,
            )
        } else {
            Step::body(
                "getmempoolentry",
                json!([TXID]),
                500,
                r#"{"result":null,"error":{"code":-5,"message":"not in mempool"},"id":$ID}"#,
            )
        };
        let server = Server::start(vec![
            tip(),
            Step::result("gettxout", json!([TXID, 0, true]), "null"),
            Step::result("getrawtransaction", json!([TXID, true]), &parent(0, None)),
            entry,
            tip(),
        ]);
        let status = Provider::new(transport(&server))
            .utxo_status(outpoint(), SpendView::IncludeMempool)
            .await
            .unwrap();
        if present {
            assert!(matches!(
                status.status,
                UtxoStatus::Spent { parent_block: None }
            ));
        } else {
            assert!(matches!(
                status.status,
                UtxoStatus::Unknown(UtxoUnknown::ParentNotObservedInMempool)
            ));
        }
        server.finish();
    }
}
#[tokio::test]
async fn stale_parent_is_not_classified_as_confirmed_spent() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, false]), "null"),
        Step::result(
            "getrawtransaction",
            json!([TXID, true]),
            &parent(-1, Some(GENESIS)),
        ),
        tip(),
    ]);
    let status = Provider::new(transport(&server))
        .utxo_status(outpoint(), SpendView::ConfirmedOnly)
        .await
        .unwrap();
    assert!(matches!(
        status.status,
        UtxoStatus::Unknown(UtxoUnknown::ParentNotActive)
    ));
    server.finish();
}
#[tokio::test]
async fn stable_tip_bracket_keeps_unspent_output_and_view() {
    let server = Server::start(vec![
        tip(),
        Step::result("gettxout", json!([TXID, 0, false]), &txout("88.00000000")),
        tip(),
    ]);
    let observation = Provider::new(transport(&server))
        .utxo_status(outpoint(), SpendView::ConfirmedOnly)
        .await
        .unwrap();
    assert_eq!(observation.view, SpendView::ConfirmedOnly);
    assert_eq!(observation.tip.to_string(), GENESIS);
    assert!(
        matches!(observation.status,UtxoStatus::Unspent(ref value) if value.value.koinu()==8_800_000_000)
    );
    server.finish();
}
#[tokio::test]
async fn transport_ceiling_still_applies_to_explicit_larger_call_budgets() {
    let server = Server::start(vec![Step::result("getblockcount", json!([]), "7")]);
    let transport = HttpTransport::new(
        &server.url,
        None,
        HttpConfig {
            max_response_bytes: 8,
            ..Default::default()
        },
    )
    .unwrap();
    let result = Client::new(transport)
        .call_with_response_limit::<_, u64>("getblockcount", json!([]), 1024)
        .await;
    assert!(matches!(
        result,
        Err(Error::Transport(TransportError::ResponseTooLarge {
            limit: 8
        }))
    ));
    server.finish();
}

#[tokio::test]
async fn configured_route_preserves_url_and_sends_exactly_one_authorization() {
    for (auth, expected) in [
        (None, "Basic dXJsOnVzZXI6dXJsOnBhc3M="),
        (
            Some(BasicAuth::new("explicit:user", "pass:\r\n")),
            "Basic ZXhwbGljaXQ6dXNlcjpwYXNzOg0K",
        ),
    ] {
        let target = "/wallet/private%20wallet/rpc?token=private-token&n=2";
        let server =
            Server::start_with_target(vec![Step::result("getblockcount", json!([]), "7")], target);
        let endpoint = server
            .url
            .replacen("http://", "http://url%3Auser:url%3Apass@", 1)
            + target
            + "#private-fragment";
        let transport = HttpTransport::with_client_builder(
            reqwest::Client::builder().no_proxy(),
            endpoint.parse().unwrap(),
            auth,
            HttpConfig::default(),
        )
        .unwrap();
        let debug = format!("{transport:?}");
        for secret in ["url%3Auser", "url%3Apass", "explicit", "private"] {
            assert!(!debug.contains(secret));
        }
        assert_eq!(Provider::new(transport).block_count().await.unwrap(), 7);
        let requests = server.finish();
        let headers = requests[0]["headers"].as_str().unwrap();
        let auth: Vec<_> = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.trim())
            .collect();
        assert_eq!(auth, [expected]);
        assert!(!headers.contains("private-fragment"));
        assert!(!headers.contains("url%3Auser"));
    }
}

#[tokio::test]
async fn configured_route_preserves_application_proxy_and_headers() {
    let endpoint = "http://configured-proxy.invalid/wallet/main?rpc=1";
    let proxy = Server::start_with_target(
        vec![Step::result("getblockcount", json!([]), "7")],
        endpoint,
    );
    let transport = HttpTransport::with_client_builder(
        reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::http(&proxy.url).unwrap())
            .user_agent("configured-application"),
        endpoint.parse().unwrap(),
        None,
        HttpConfig::default(),
    )
    .unwrap();
    assert_eq!(Provider::new(transport).block_count().await.unwrap(), 7);
    let requests = proxy.finish();
    assert!(
        requests[0]["headers"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("user-agent: configured-application\r\n")
    );
}

#[tokio::test]
async fn configured_route_overrides_redirect_and_retry_policies() {
    let destination = TcpListener::bind("127.0.0.1:0").unwrap();
    destination.set_nonblocking(true).unwrap();
    for status in [307, 503] {
        let mut step = Step::body("getblockcount", json!([]), status, "unavailable");
        step.extra_header = format!(
            "Location: http://{}/\r\n",
            destination.local_addr().unwrap()
        );
        let server = Server::start(vec![step]);
        let transport = HttpTransport::with_client_builder(
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::limited(10))
                .retry(
                    reqwest::retry::for_host("127.0.0.1")
                        .no_budget()
                        .classify_fn(|_| panic!("application retry policy must be overridden")),
                ),
            server.url.parse().unwrap(),
            None,
            HttpConfig::default(),
        )
        .unwrap();
        assert!(matches!(
            Provider::new(transport).block_count().await,
            Err(Error::HttpStatus { status: actual }) if actual == status
        ));
        assert_eq!(server.finish().len(), 1);
        assert_eq!(
            destination.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn wallet_transaction_uses_configured_http_client_once() {
    #[derive(serde::Deserialize)]
    struct Envelope<'a> {
        #[serde(borrow)]
        result: &'a serde_json::value::RawValue,
    }
    let capture =
        include_str!("../../planchet-rpc-types/tests/fixtures/wallet-read-native-watch-only.json");
    let result = serde_json::from_str::<Envelope<'_>>(capture)
        .unwrap()
        .result
        .get();
    let value: serde_json::Value = serde_json::from_str(result).unwrap();
    let txid = "752377a12ce09f9e1fc80d6d130c0fb7ca861998dd454997a2886c1471e3e0a3";
    let server = Server::start(vec![Step::result(
        "gettransaction",
        json!([txid, true]),
        result,
    )]);
    let tx = Provider::from_client(Client::with_config(
        transport(&server),
        ClientConfig {
            max_response_bytes: 4096,
        },
    ))
    .get_wallet_transaction(txid.parse().unwrap(), true)
    .await
    .unwrap();
    assert_eq!(tx.blockhash.unwrap().to_string(), value["blockhash"]);
    assert_eq!(tx.txid.to_string(), txid);
    assert_eq!(tx.hex, value["hex"]);
    assert_eq!(tx.amount.source_text(), "3.00000000");
    assert_eq!(tx.details[0].amount.source_text(), "3.00000000");
    assert_eq!(server.finish().len(), 1);
}

#[tokio::test]
async fn wallet_transaction_keeps_raw_rpc_error_even_on_gateway_http_status() {
    for status in [500, 503] {
        let server = Server::start(vec![Step::body(
            "gettransaction",
            json!([TXID, false]),
            status,
            r#"{"id":$ID,"result":null,"error":{"code":-5,"message":"Invalid or non-wallet transaction id","data":{"native":"retained"}}}"#,
        )]);
        match Provider::new(transport(&server))
            .get_wallet_transaction(TXID.parse().unwrap(), false)
            .await
            .unwrap_err()
        {
            Error::Rpc {
                method,
                code: -5,
                message,
                data,
                status: actual,
            } => {
                assert_eq!(method, "gettransaction");
                assert_eq!(actual, status);
                assert_eq!(message, "Invalid or non-wallet transaction id");
                assert_eq!(data.unwrap().get(), r#"{"native":"retained"}"#);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(server.finish().len(), 1);
    }
}
