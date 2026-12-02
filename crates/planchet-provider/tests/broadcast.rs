use planchet_primitives::Txid;
use planchet_provider::{
    Error, Provider,
    transport::{Error as TransportError, Request, Response, Transport, TransportFuture},
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// These identities were recorded independently with Core 1.14.9, rather than
// derived with the implementation under test. The witness is on input 1 of 2.
fn vector(name: &str) -> (Vec<u8>, Txid, String) {
    let line = include_str!("../../planchet-consensus/tests/fixtures/wire-txids-vectors.txt")
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap();
    let fields: Vec<_> = line.split_whitespace().collect();
    (
        unhex(fields[1]),
        fields[2].parse().unwrap(),
        fields[3].into(),
    )
}

struct Node {
    expected_bytes: String,
    result: Value,
    error: Value,
    status: u16,
    fault: Option<TransportError>,
    calls: AtomicUsize,
}
impl Node {
    fn ack(bytes: &[u8], txid: &str) -> Self {
        Self {
            expected_bytes: hex(bytes),
            result: json!(txid),
            error: Value::Null,
            status: 200,
            fault: None,
            calls: AtomicUsize::new(0),
        }
    }
}
impl Transport for Node {
    fn send(&self, request: Request) -> TransportFuture<'_> {
        assert_eq!(
            self.calls.fetch_add(1, Ordering::SeqCst),
            0,
            "broadcast must not retry"
        );
        let call: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(call["method"], "sendrawtransaction");
        assert_eq!(
            call["params"],
            json!([self.expected_bytes]),
            "send the exact original bytes"
        );
        let response = match &self.fault {
            Some(error) => Err(error.clone()),
            None => Ok(Response {
                status: self.status,
                body: serde_json::to_vec(&json!({
                    "id": call["id"], "result": self.result, "error": self.error,
                }))
                .unwrap(),
            }),
        };
        Box::pin(std::future::ready(response))
    }
}

#[tokio::test]
async fn broadcast_checks_canonical_txid_for_legacy_witness_and_empty_stacks() {
    for name in ["legacy", "witness", "empty-stacks"] {
        let (bytes, txid, wtxid) = vector(name);
        if name == "witness" {
            assert_ne!(txid.to_string(), wtxid);
        }
        let node = Arc::new(Node::ack(&bytes, &txid.to_string()));
        assert_eq!(
            Provider::new(node.clone()).broadcast(&bytes).await.unwrap(),
            txid,
            "{name}"
        );
        assert_eq!(node.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn witness_acknowledgement_cannot_substitute_wtxid_or_another_txid() {
    let (bytes, txid, wtxid) = vector("witness");
    for actual in [wtxid, "00".repeat(32)] {
        let node = Arc::new(Node::ack(&bytes, &actual));
        assert!(
            matches!(Provider::new(node.clone()).broadcast(&bytes).await,
            Err(Error::BroadcastTxidMismatch { expected, actual: returned })
                if expected == txid && returned.to_string() == actual)
        );
        assert_eq!(node.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn witness_ambiguous_delivery_keeps_canonical_id_and_sends_once() {
    let (bytes, txid, _) = vector("witness");
    for fault in [TransportError::Timeout, TransportError::Io] {
        let mut node = Node::ack(&bytes, &txid.to_string());
        node.fault = Some(fault.clone());
        let node = Arc::new(node);
        assert!(
            matches!(Provider::new(node.clone()).broadcast(&bytes).await,
            Err(Error::SubmissionUnknown { txid: local, cause })
                if local == txid && matches!(cause.as_ref(), Error::Transport(error) if error == &fault))
        );
        assert_eq!(node.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn witness_broadcast_preserves_rpc_fault_and_checks_its_http_status() {
    let (bytes, txid, _) = vector("witness");
    for (status, code, definitive) in [
        (500, -26, true),
        (500, -25, true),
        (500, -22, true),
        (500, -27, true),
        (400, -32600, true),
        (404, -32601, true),
        (200, -27, true),
        (202, -26, true),
        (401, -26, false),
        (504, -26, false),
        (502, -27, false),
        (503, -26, false),
        (400, -26, false),
        (404, -27, false),
        (500, -32600, false),
        (500, -32601, false),
    ] {
        let mut node = Node::ack(&bytes, &txid.to_string());
        node.status = status;
        node.result = Value::Null;
        node.error = json!({"code": code, "message": "64: non-mandatory-script-verify-flag",
            "data": {"policy": "witness", "detail": [1, 2]}});
        let node = Arc::new(node);
        let error = Provider::new(node.clone())
            .broadcast(&bytes)
            .await
            .unwrap_err();
        assert_eq!(node.calls.load(Ordering::SeqCst), 1);
        let fault = if definitive {
            error
        } else {
            let Error::SubmissionUnknown { txid: local, cause } = error else {
                panic!("HTTP {status}, RPC {code}: expected ambiguous submission, got {error:?}");
            };
            assert_eq!(local, txid);
            *cause
        };
        match fault {
            Error::Rpc {
                method,
                status: observed,
                code: actual,
                message,
                data,
            } => {
                assert_eq!(method, "sendrawtransaction");
                assert_eq!(observed, status);
                assert_eq!(actual, code);
                assert_eq!(message, "64: non-mandatory-script-verify-flag");
                assert_eq!(
                    serde_json::from_str::<Value>(data.unwrap().get()).unwrap(),
                    json!({"policy": "witness", "detail": [1, 2]})
                );
            }
            error => panic!("node rejection changed classification: {error:?}"),
        }
    }
}

#[tokio::test]
async fn malformed_or_unsupported_input_is_local_and_never_claims_delivery() {
    use planchet_consensus::DecodeError;
    use std::error::Error as _;

    let (legacy, _, _) = vector("legacy");
    let (mut unknown_flags, _, _) = vector("witness");
    unknown_flags[5] = 2;
    let mut trailing = legacy.clone();
    trailing.push(0);
    let mut nonminimal = legacy.clone();
    nonminimal.splice(4..5, [0xfd, 2, 0]);
    for bytes in [
        vec![],
        legacy[..legacy.len() - 1].to_vec(),
        unknown_flags,
        trailing,
        nonminimal,
    ] {
        let node = Arc::new(Node::ack(&bytes, &"00".repeat(32)));
        let error = Provider::new(node.clone())
            .broadcast(&bytes)
            .await
            .unwrap_err();
        match &error {
            Error::InvalidTransactionEncoding { cause } => {
                assert_eq!(
                    error.source().unwrap().downcast_ref::<DecodeError>(),
                    Some(cause)
                );
                assert!(error.to_string().contains("not submitted"));
            }
            other => panic!(
                "local input must not become a node rejection or unknown delivery: {other:?}"
            ),
        }
        assert_eq!(node.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn invalid_acknowledgements_keep_canonical_identity_without_replay() {
    let (bytes, txid, _) = vector("witness");
    for (status, result) in [
        (200, Value::Null),
        (200, json!("invalid-hash")),
        (503, Value::Null),
    ] {
        let mut node = Node::ack(&bytes, &txid.to_string());
        node.status = status;
        node.result = result;
        let node = Arc::new(node);
        assert!(
            matches!(Provider::new(node.clone()).broadcast(&bytes).await,
            Err(Error::SubmissionUnknown { txid: local, .. }) if local == txid)
        );
        assert_eq!(node.calls.load(Ordering::SeqCst), 1);
    }
}

// Author wire structure only. This deliberately does not claim valid signatures,
// money or relay policy: the submission boundary must leave those checks to Core.
fn legacy_with(inputs: u64, outputs: u64, script_bytes: usize) -> Vec<u8> {
    use planchet_consensus::transaction::encode_compact_size;
    let mut bytes = 1u32.to_le_bytes().to_vec();
    encode_compact_size(inputs, &mut bytes);
    for input in 0..inputs {
        bytes.extend_from_slice(&[0x11; 32]);
        bytes.extend_from_slice(&(input as u32).to_le_bytes());
        bytes.push(0); // empty scriptSig
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    encode_compact_size(outputs, &mut bytes);
    for _ in 0..outputs {
        bytes.extend_from_slice(&0u64.to_le_bytes());
        encode_compact_size(script_bytes as u64, &mut bytes);
        bytes.resize(bytes.len() + script_bytes, 0x51);
    }
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes
}

#[tokio::test]
async fn broadcast_does_not_apply_read_decoder_default_byte_script_or_count_caps() {
    for (inputs, outputs, script) in [(25_001, 1, 0), (1, 100_001, 0), (1, 1, 1_000_001)] {
        let bytes = legacy_with(inputs, outputs, script);
        let expected = Txid::from_legacy_bytes(&bytes);
        let node = Arc::new(Node::ack(&bytes, &expected.to_string()));
        assert_eq!(
            Provider::new(node.clone()).broadcast(&bytes).await.unwrap(),
            expected
        );
        assert_eq!(node.calls.load(Ordering::SeqCst), 1);
    }
    let (legacy, expected, _) = vector("legacy");
    let mut extended = legacy[..4].to_vec();
    extended.extend_from_slice(&[0, 1]);
    extended.extend_from_slice(&legacy[4..legacy.len() - 4]);
    planchet_consensus::transaction::encode_compact_size(100_001, &mut extended);
    extended.resize(extended.len() + 100_001, 0); // one hundred thousand and one empty items
    extended.push(0); // input 1 has no witness items
    extended.extend_from_slice(&legacy[legacy.len() - 4..]);
    let node = Arc::new(Node::ack(&extended, &expected.to_string()));
    assert_eq!(
        Provider::new(node.clone())
            .broadcast(&extended)
            .await
            .unwrap(),
        expected
    );
    assert_eq!(node.calls.load(Ordering::SeqCst), 1);
}
