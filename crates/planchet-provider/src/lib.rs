//! Dogecoin Core JSON-RPC 1.0 reader. Nothing retries or broadcasts implicitly.
#![forbid(unsafe_code)]
pub mod client;
mod provider;
mod verify;
pub mod wallet;
pub use client::{Client, ClientConfig};
use planchet_primitives::{BlockHash, Network, Txid};
pub use planchet_rpc_types as types;
pub use planchet_transport as transport;
pub use provider::{
    GetBlock, Provider, TransactionStatus, UtxoObservation, UtxoStatus, UtxoUnknown,
};
use serde_json::value::RawValue;
use std::fmt;
pub use types::BlockId;
pub use verify::{BlockCheck, check_raw_block};
pub use wallet::{SnapshotLimits, UnspentSnapshot};

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Transport(transport::Error),
    Rpc {
        method: String,
        code: i64,
        message: String,
        data: Option<Box<RawValue>>,
        status: u16,
    },
    HttpStatus {
        status: u16,
    },
    /// A non-success HTTP response carried Core's fixed work-queue exhaustion message.
    WorkQueueFull {
        method: String,
        status: u16,
    },
    InvalidResponse {
        method: String,
        reason: &'static str,
    },
    /// A read returned malformed, noncanonical or identity-inconsistent wire bytes.
    InvalidTransactionBytes {
        method: String,
        cause: types::TransactionBytesError,
    },
    RequestIdExhausted,
    /// The configured getblock mode cannot express the requested verbosity; no RPC was sent.
    UnsupportedBlockVerbosity {
        verbosity: u8,
        mode: types::BlockVerbosity,
    },
    NetworkMismatch {
        expected: Network,
        chain: String,
        genesis: BlockHash,
    },
    HashMismatch {
        expected: BlockHash,
        actual: BlockHash,
    },
    AnchorChanged {
        height: u64,
        before: BlockHash,
        after: BlockHash,
    },
    TipChanged {
        before: BlockHash,
        after: BlockHash,
    },
    InvalidBlock {
        reason: &'static str,
    },
    /// Local wire decoding failed; no submission was attempted and no txid is claimed.
    InvalidTransactionEncoding {
        cause: planchet_consensus::DecodeError,
    },
    BroadcastTxidMismatch {
        expected: Txid,
        actual: Txid,
    },
    /// Bytes may have reached the node. Reconcile by txid; no replay has been attempted.
    SubmissionUnknown {
        txid: Txid,
        cause: Box<Error>,
    },
}
impl Error {
    /// Whether this is an RPC error whose HTTP status is compatible with its JSON-RPC code.
    ///
    /// The client checks the response ID before returning [`Error::Rpc`].
    /// Dogecoin Core 1.14.9 uses 400 for -32600, 404 for -32601, and 500 for
    /// other codes. HTTP 2xx is also accepted for RPC-compatible endpoints.
    /// This checks response shape only. An intermediary can produce the same
    /// status and code, so a match does not authenticate the response's origin.
    pub fn is_core_compatible_rpc_error(&self) -> bool {
        let Self::Rpc { status, code, .. } = self else {
            return false;
        };
        let core_status = match code {
            -32600 => 400,
            -32601 => 404,
            _ => 500,
        };
        (200..300).contains(status) || *status == core_status
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => e.fmt(f),
            Self::Rpc {
                method,
                code,
                message,
                ..
            } => write!(f, "{method}: Core error {code}: {message}"),
            Self::HttpStatus { status } => write!(f, "RPC HTTP status {status}"),
            Self::WorkQueueFull { method, status } => {
                write!(f, "{method}: Core RPC work queue is full (HTTP {status})")
            }
            Self::InvalidResponse { method, reason } => write!(f, "{method}: {reason}"),
            Self::InvalidTransactionBytes { method, cause } => write!(f, "{method}: {cause}"),
            Self::RequestIdExhausted => f.write_str("RPC request IDs exhausted"),
            Self::UnsupportedBlockVerbosity { verbosity, mode } => {
                let mode = match mode {
                    types::BlockVerbosity::Numeric => "numeric",
                    types::BlockVerbosity::LegacyBoolean => "legacy boolean",
                };
                write!(
                    f,
                    "getblock verbosity {verbosity} is unsupported in {mode} mode"
                )
            }
            Self::NetworkMismatch {
                expected,
                chain,
                genesis,
            } => write!(
                f,
                "expected {expected}, node reports chain {chain} with genesis {genesis}"
            ),
            Self::HashMismatch { expected, actual } => {
                write!(f, "requested block {expected}, decoded {actual}")
            }
            Self::AnchorChanged {
                height,
                before,
                after,
            } => write!(f, "height {height} changed from {before} to {after}"),
            Self::TipChanged { before, after } => {
                write!(f, "chain tip changed from {before} to {after}")
            }
            Self::InvalidBlock { reason } => write!(f, "block check failed: {reason}"),
            Self::InvalidTransactionEncoding { cause } => {
                write!(f, "invalid transaction encoding; not submitted: {cause}")
            }
            Self::BroadcastTxidMismatch { expected, actual } => {
                write!(f, "submitted {expected}, node returned {actual}")
            }
            Self::SubmissionUnknown { txid, cause } => {
                write!(f, "submission outcome unknown for {txid}: {cause}")
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::InvalidTransactionEncoding { cause } => Some(cause),
            Self::InvalidTransactionBytes { cause, .. } => Some(cause),
            Self::SubmissionUnknown { cause, .. } => Some(cause),
            _ => None,
        }
    }
}
