use crate::{
    BlockCheck, BlockId, Client, Error, check_raw_block,
    types::{self, BlockVerbosity, RpcBlockHash, RpcTxid},
};
use planchet_consensus::{
    BaseHeader, DecodeLimits, TransactionIds, WireHeader,
    script::{MAX_SCRIPT_SIZE, is_unspendable},
};
use planchet_primitives::{BlockHash, Network, OutPoint, Txid, sha256d};
use planchet_transport::Transport;
use serde::Deserialize;
use std::{future::IntoFuture, pin::Pin};

#[derive(Clone, Debug)]
pub struct Provider<T> {
    client: Client<T>,
    verbosity: BlockVerbosity,
}
impl<T: Transport> Provider<T> {
    pub fn new(transport: T) -> Self {
        Self::from_client(Client::new(transport))
    }
    pub fn from_client(client: Client<T>) -> Self {
        Self {
            client,
            verbosity: BlockVerbosity::Numeric,
        }
    }
    pub fn with_block_verbosity(mut self, verbosity: BlockVerbosity) -> Self {
        self.verbosity = verbosity;
        self
    }
    pub fn client(&self) -> &Client<T> {
        &self.client
    }
    pub async fn blockchain_info(&self) -> Result<types::BlockchainInfo, Error> {
        self.client.call("getblockchaininfo", [] as [u8; 0]).await
    }
    pub async fn block_count(&self) -> Result<u64, Error> {
        self.client.call("getblockcount", [] as [u8; 0]).await
    }
    pub async fn best_block_hash(&self) -> Result<BlockHash, Error> {
        self.client
            .call::<_, RpcBlockHash>("getbestblockhash", [] as [u8; 0])
            .await
            .map(|v| v.0)
    }
    pub async fn block_hash(&self, height: u64) -> Result<BlockHash, Error> {
        self.client
            .call::<_, RpcBlockHash>("getblockhash", [height])
            .await
            .map(|v| v.0)
    }
    async fn resolve_block_hash(&self, id: BlockId) -> Result<BlockHash, Error> {
        match id {
            BlockId::Hash(hash) => Ok(hash),
            BlockId::Height(height) => self.block_hash(height).await,
            BlockId::Latest => self.best_block_hash().await,
        }
    }
    pub async fn network_info(&self) -> Result<types::NetworkInfo, Error> {
        self.client.call("getnetworkinfo", [] as [u8; 0]).await
    }
    pub async fn chain_tips(&self) -> Result<Vec<types::ChainTip>, Error> {
        self.client.call("getchaintips", [] as [u8; 0]).await
    }
    /// Checks both independent node identity observations. Does not infer identity from prefixes.
    pub async fn validate_network(
        &self,
        expected: Network,
    ) -> Result<types::BlockchainInfo, Error> {
        let info = self.blockchain_info().await?;
        let genesis = self.block_hash(0).await?;
        if info.chain != expected.core_name() || genesis != expected.genesis_hash() {
            return Err(Error::NetworkMismatch {
                expected,
                chain: info.chain,
                genesis,
            });
        }
        Ok(info)
    }
    pub async fn raw_block(&self, hash: BlockHash) -> Result<Vec<u8>, Error> {
        let text: String = match self.verbosity {
            BlockVerbosity::Numeric => self.client.call("getblock", (hash.to_string(), 0)).await?,
            BlockVerbosity::LegacyBoolean => {
                self.client
                    .call("getblock", (hash.to_string(), false))
                    .await?
            }
        };
        let bytes = decode_hex(&text, "getblock")?;
        check_header_id(&bytes, hash, "getblock")?;
        Ok(bytes)
    }
    pub async fn block_info(&self, hash: BlockHash) -> Result<types::BlockInfo, Error> {
        let info: types::BlockInfo = match self.verbosity {
            BlockVerbosity::Numeric => self.client.call("getblock", (hash.to_string(), 1)).await?,
            BlockVerbosity::LegacyBoolean => {
                self.client
                    .call("getblock", (hash.to_string(), true))
                    .await?
            }
        };
        ensure_hash(hash, info.header.hash)?;
        Ok(info)
    }
    /// Builds a lazy block read, returning transaction hashes by default.
    /// Use `.full()` for full transactions or `.hashes()` to restore the default.
    ///
    /// Hash selectors send one `getblock` RPC. Height and latest selectors first
    /// resolve a hash with `getblockhash` or `getbestblockhash`, then fetch that
    /// hash with `getblock`. These two RPCs observe the resolved hash even if a
    /// reorg occurs afterwards; the returned block may be stale. No extra tip
    /// read or automatic retry is performed. For a stronger bracketed raw check,
    /// use [`Self::check_block_at_height`]. Height selectors also validate the
    /// returned header's height, and all selectors validate its hash.
    ///
    /// Legacy boolean mode rejects `.full()` locally before any lookup RPC.
    ///
    /// ```
    /// use planchet_provider::{BlockId, Error, Provider, transport::Transport};
    ///
    /// async fn read<T: Transport>(provider: &Provider<T>) -> Result<(), Error> {
    ///     let latest = provider.get_block(BlockId::Latest).await?;
    ///     let full = provider.get_block_by_height(106).full().await?;
    ///     assert!(latest.transactions.as_hashes().is_some());
    ///     assert!(full.transactions.as_transactions().is_some());
    ///     Ok(())
    /// }
    /// ```
    pub fn get_block(&self, id: BlockId) -> GetBlock<'_, T> {
        GetBlock {
            provider: self,
            id,
            full: false,
        }
    }
    /// Builds a lazy height read. See [`Self::get_block`] for reorg semantics.
    pub fn get_block_by_height(&self, height: u64) -> GetBlock<'_, T> {
        self.get_block(BlockId::Height(height))
    }
    /// Builds a lazy block read, returning transaction hashes by default.
    /// Use `.full().await` for full transactions, or `.hashes()` to restore the default.
    /// In [`BlockVerbosity::LegacyBoolean`] mode, awaiting `.full()` returns
    /// [`Error::UnsupportedBlockVerbosity`] locally without sending an RPC.
    ///
    /// ```
    /// use planchet_primitives::BlockHash;
    /// use planchet_provider::{Error, Provider, transport::Transport};
    ///
    /// async fn read<T: Transport>(provider: &Provider<T>, hash: BlockHash) -> Result<(), Error> {
    ///     let block = provider.get_block_by_hash(hash).await?; // verbosity 1
    ///     assert!(block.transactions.as_hashes().is_some());
    ///     let full = provider.get_block_by_hash(hash).full().await?; // verbosity 2
    ///     assert!(full.transactions.as_transactions().is_some());
    ///     let reset = provider.get_block_by_hash(hash).full().hashes().await?;
    ///     assert!(reset.transactions.as_hashes().is_some());
    ///     Ok(())
    /// }
    /// ```
    pub fn get_block_by_hash(&self, hash: BlockHash) -> GetBlock<'_, T> {
        self.get_block(BlockId::Hash(hash))
    }
    /// Complete serialized native/AuxPoW wire header, with exact decoding and ID checking.
    /// Some Core builds return only the 80-byte base for AuxPoW. That incomplete response
    /// is rejected here; use `base_block_header` for just the base, or `raw_block` to
    /// obtain the full AuxPoW payload. No second request is sent automatically.
    pub async fn raw_block_header(&self, hash: BlockHash) -> Result<Vec<u8>, Error> {
        let text: String = self
            .client
            .call("getblockheader", (hash.to_string(), false))
            .await?;
        let bytes = decode_hex(&text, "getblockheader")?;
        let header = WireHeader::decode_exact(&bytes, DecodeLimits::default()).map_err(|_| {
            Error::InvalidResponse {
                method: "getblockheader".into(),
                reason: "invalid or incomplete wire header; an AuxPoW base alone is not complete",
            }
        })?;
        ensure_hash(hash, header.block_id())?;
        Ok(bytes)
    }
    /// The 80-byte child/native header only; makes no claim about an AuxPoW payload.
    pub async fn base_block_header(&self, hash: BlockHash) -> Result<BaseHeader, Error> {
        let text: String = self
            .client
            .call("getblockheader", (hash.to_string(), false))
            .await?;
        let bytes = decode_hex(&text, "getblockheader")?;
        let (header, _) =
            BaseHeader::decode_prefix(&bytes).map_err(|_| Error::InvalidResponse {
                method: "getblockheader".into(),
                reason: "invalid base header",
            })?;
        ensure_hash(hash, header.block_id())?;
        Ok(header)
    }
    /// Gets a typed verbose header by hash, active-chain height, or latest tip.
    ///
    /// Follows [Alloy's header lookup API](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_header),
    /// adapted to Core's existing [`types::BlockHeader`] and error semantics.
    /// Hash selectors send one `getblockheader(hash, true)` RPC. Height selectors
    /// first resolve with `getblockhash(height)`; latest resolves with
    /// `getbestblockhash()`. Both then fetch the resolved hash, for two RPCs.
    /// All selectors check the returned hash; explicit heights also check the
    /// returned height. Lookup and fetch errors propagate unchanged.
    /// A missing block yields a Core RPC error.
    ///
    /// A reorg can make the resolved header stale (including confirmations of
    /// -1). There is no extra tip read, active-chain guarantee, fallback, or
    /// automatic retry. The `getblock` verbosity setting does not affect headers.
    /// Creating or dropping an unpolled future sends no RPCs.
    ///
    /// Pin a subsequent block read to the header's observed hash, even if the
    /// tip changes between calls:
    ///
    /// ```
    /// use planchet_provider::{BlockId, Error, Provider, transport::Transport, types};
    ///
    /// async fn read_tip<T: Transport>(
    ///     provider: &Provider<T>,
    /// ) -> Result<(types::BlockHeader, types::Block), Error> {
    ///     let header = provider.get_header(BlockId::Latest).await?;
    ///     let block = provider.get_block_by_hash(header.hash).await?;
    ///     // Both refer to the same hash, but neither proves ongoing active-chain inclusion.
    ///     Ok((header, block))
    /// }
    /// ```
    pub async fn get_header(&self, id: BlockId) -> Result<types::BlockHeader, Error> {
        let hash = self.resolve_block_hash(id).await?;
        let header = self.block_header(hash).await?;
        if let BlockId::Height(height) = id
            && header.height != height
        {
            return Err(Error::InvalidResponse {
                method: "getblockheader".into(),
                reason: "returned header has a different height",
            });
        }
        Ok(header)
    }
    /// Gets a verbose header by hash. See [`Self::get_header`] for semantics.
    pub async fn get_header_by_hash(&self, hash: BlockHash) -> Result<types::BlockHeader, Error> {
        self.get_header(BlockId::Hash(hash)).await
    }
    /// Gets a verbose header by height. See [`Self::get_header`] for reorg semantics.
    pub async fn get_header_by_height(&self, height: u64) -> Result<types::BlockHeader, Error> {
        self.get_header(BlockId::Height(height)).await
    }
    pub async fn block_header(&self, hash: BlockHash) -> Result<types::BlockHeader, Error> {
        let header: types::BlockHeader = self
            .client
            .call("getblockheader", (hash.to_string(), true))
            .await?;
        ensure_hash(hash, header.hash)?;
        Ok(header)
    }
    /// Returns a checked block observation bracketed by reads of the same height.
    /// This is ID/Merkle checking, not PoW, script, or full-chain consensus validation.
    pub async fn check_block_at_height(&self, height: u64) -> Result<BlockCheck, Error> {
        let anchor = self.block_hash(height).await?;
        let bytes = self.raw_block(anchor).await?;
        let check = check_raw_block(&bytes, Some(anchor))?;
        let after = self.block_hash(height).await?;
        if anchor != after {
            return Err(Error::AnchorChanged {
                height,
                before: anchor,
                after,
            });
        }
        Ok(check)
    }
    pub async fn raw_mempool(&self) -> Result<Vec<Txid>, Error> {
        let ids: Vec<RpcTxid> = self.client.call("getrawmempool", [false]).await?;
        Ok(ids.into_iter().map(|v| v.0).collect())
    }
    pub async fn mempool_info(&self) -> Result<types::MempoolInfo, Error> {
        self.client.call("getmempoolinfo", [] as [u8; 0]).await
    }
    /// Null means this output was not observed in the selected view. It is not classified as spent.
    pub async fn tx_out(
        &self,
        outpoint: OutPoint,
        view: types::SpendView,
    ) -> Result<Option<types::TxOut>, Error> {
        self.client
            .call(
                "gettxout",
                (
                    outpoint.txid.to_string(),
                    outpoint.vout,
                    view.include_mempool(),
                ),
            )
            .await
    }
    pub async fn raw_transaction(&self, txid: Txid) -> Result<Vec<u8>, Error> {
        let text: String = self
            .client
            .call("getrawtransaction", (txid.to_string(), false))
            .await?;
        let bytes = decode_hex(&text, "getrawtransaction")?;
        if Txid::from_legacy_bytes(&bytes) != txid {
            return Err(Error::InvalidResponse {
                method: "getrawtransaction".into(),
                reason: "returned transaction has a different txid",
            });
        }
        Ok(bytes)
    }
    /// Looks up a full transaction with one `getrawtransaction(txid, true)` call.
    ///
    /// Follows [Alloy's lookup API](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_by_hash),
    /// retaining Core errors instead of converting them to absence. In particular,
    /// `-5` can mean unavailable transaction data or missing txindex; it is not proof
    /// of absence. No retries or additional calls are made. Inclusion metadata is
    /// optional and does not establish active-chain inclusion or finality.
    /// `transaction.hex` optionally contains Core-supplied serialized bytes in hex;
    /// no local reconstruction is performed.
    ///
    /// ```no_run
    /// use planchet_provider::{Error, Provider, transport::Transport, types::TransactionResponse};
    /// use planchet_primitives::Txid;
    ///
    /// async fn lookup<T: Transport>(
    ///     provider: &Provider<T>, txid: Txid,
    /// ) -> Result<TransactionResponse, Error> {
    ///     let response = provider.get_transaction_by_hash(txid).await?;
    ///     assert_eq!(response.transaction.txid, txid);
    ///     // None means Core did not report a confirmation count.
    ///     let _confirmations: Option<i64> = response.confirmations;
    ///     Ok(response)
    /// }
    /// ```
    pub async fn get_transaction_by_hash(
        &self,
        txid: Txid,
    ) -> Result<types::TransactionResponse, Error> {
        let response: types::TransactionResponse = self
            .client
            .call("getrawtransaction", (txid.to_string(), true))
            .await?;
        if response.transaction.txid != txid {
            return Err(Error::InvalidResponse {
                method: "getrawtransaction".into(),
                reason: "returned DTO has a different txid",
            });
        }
        Ok(response)
    }
    /// Observe a transaction's location through this node, without watching or retrying.
    ///
    /// Complements Alloy's
    /// [transaction lookup](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_by_hash)
    /// and [receipt lookup](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_receipt),
    /// adapted to Dogecoin transaction location rather than EVM execution receipts.
    /// Reuses [`Self::get_transaction_by_hash`] and its txid check. A positive
    /// confirmation count with a block hash returns in one RPC. Negative
    /// transaction counts are invalid, even with a block hash, before any further
    /// RPC. With a block hash and absent/zero count, [`Self::get_header_by_hash`]
    /// checks the reported block: positive header confirmations mean confirmed,
    /// -1 means stale, and zero or less than -1 is an invalid response. A positive
    /// transaction count without a block hash is also invalid.
    ///
    /// Without a reported block, an absent count or a compatibility zero count
    /// establishes no location until the mempool probe. These cases, or an
    /// accepted Core RPC -5 from the transaction lookup, trigger one
    /// [`Self::mempool_entry`] call to distinguish mempool presence from
    /// [`TransactionStatus::NotObserved`]. Only Core RPC -5 from that probe means
    /// not observed. At both stages, -5 is accepted only in a well-formed,
    /// ID-matched envelope with HTTP success (2xx) or Core's native HTTP 500.
    /// Other statuses retain the original RPC error, including its HTTP status.
    /// Header errors, other RPC errors, transport/HTTP failures,
    /// malformed responses and identity mismatches propagate unchanged.
    ///
    /// These are single-node observations across non-atomic RPCs. Historical
    /// lookups require suitable node indexing/data availability; pruning and
    /// races can hide transactions or change their location between calls.
    /// Not observed does not prove absence, and confirmed is not a finality
    /// guarantee. There are no extra tip reads or application policy decisions.
    pub async fn get_transaction_status(&self, txid: Txid) -> Result<TransactionStatus, Error> {
        match self.get_transaction_by_hash(txid).await {
            Ok(transaction) if transaction.confirmations.is_some_and(|count| count < 0) => {
                return Err(Error::InvalidResponse {
                    method: "getrawtransaction".into(),
                    reason: "transaction confirmations cannot be negative",
                });
            }
            Ok(transaction) => match (transaction.blockhash, transaction.confirmations) {
                (Some(block_hash), Some(confirmations)) if confirmations > 0 => {
                    return Ok(TransactionStatus::Confirmed {
                        block_hash,
                        confirmations: confirmations as u64,
                    });
                }
                (Some(block_hash), _) => {
                    let header = self.get_header_by_hash(block_hash).await?;
                    return match header.confirmations {
                        confirmations if confirmations > 0 => Ok(TransactionStatus::Confirmed {
                            block_hash,
                            confirmations: confirmations as u64,
                        }),
                        -1 => Ok(TransactionStatus::Stale { block_hash }),
                        _ => Err(Error::InvalidResponse {
                            method: "getblockheader".into(),
                            reason: "header confirmations must be positive or -1",
                        }),
                    };
                }
                (None, Some(confirmations)) if confirmations != 0 => {
                    return Err(Error::InvalidResponse {
                        method: "getrawtransaction".into(),
                        reason: "nonzero confirmations require a block hash",
                    });
                }
                (None, _) => {}
            },
            Err(error) if is_status_absence(&error) => {}
            Err(error) => return Err(error),
        }
        match self.mempool_entry(txid).await {
            Ok(_) => Ok(TransactionStatus::Mempool),
            Err(error) if is_status_absence(&error) => Ok(TransactionStatus::NotObserved),
            Err(error) => Err(error),
        }
    }
    pub async fn transaction_info(&self, txid: Txid) -> Result<types::TransactionInfo, Error> {
        let info: types::TransactionInfo = self
            .client
            .call("getrawtransaction", (txid.to_string(), true))
            .await?;
        if info.txid != txid {
            return Err(Error::InvalidResponse {
                method: "getrawtransaction".into(),
                reason: "returned DTO has a different txid",
            });
        }
        Ok(info)
    }
    pub async fn decode_transaction(&self, bytes: &[u8]) -> Result<types::TransactionInfo, Error> {
        let info: types::TransactionInfo = self
            .client
            .call("decoderawtransaction", [encode_hex(bytes)])
            .await?;
        if info.txid != Txid::from_legacy_bytes(bytes) {
            return Err(Error::InvalidResponse {
                method: "decoderawtransaction".into(),
                reason: "returned DTO has a different txid",
            });
        }
        Ok(info)
    }
    pub async fn mempool_entry(&self, txid: Txid) -> Result<types::MempoolEntry, Error> {
        self.client
            .call("getmempoolentry", [txid.to_string()])
            .await
    }
    /// Brackets chain observations with the best tip. Mempool observations remain ephemeral:
    /// a stable chain tip cannot prove that the mempool remained unchanged.
    ///
    /// A null `gettxout` requires a known parent and valid output index. The
    /// selected output's validated script hex determines [`UtxoStatus::Unspendable`]
    /// before location checks; this script property does not establish active-chain
    /// or mempool inclusion. Other scripts require active-chain or mempool evidence
    /// before inferring a spend. RPC -5 means unavailable only for parent/mempool
    /// lookups over HTTP 2xx or 500; other errors, including header errors, propagate.
    /// A positive `gettxout` with an unspendable script is an invalid response.
    pub async fn utxo_status(
        &self,
        outpoint: OutPoint,
        view: types::SpendView,
    ) -> Result<UtxoObservation, Error> {
        let before = self.best_block_hash().await?;
        let status = self.observe_utxo(outpoint, view, before).await?;
        let after = self.best_block_hash().await?;
        if before != after {
            return Err(Error::TipChanged { before, after });
        }
        Ok(UtxoObservation {
            view,
            tip: after,
            status,
        })
    }
    async fn observe_utxo(
        &self,
        outpoint: OutPoint,
        view: types::SpendView,
        tip: BlockHash,
    ) -> Result<UtxoStatus, Error> {
        if let Some(output) = self.tx_out(outpoint, view).await? {
            if script_hex_is_unspendable(&output.script_pub_key.hex, "gettxout")? {
                return Err(Error::InvalidResponse {
                    method: "gettxout".into(),
                    reason: "gettxout returned an unspendable script",
                });
            }
            if output.bestblock != tip {
                return Err(Error::TipChanged {
                    before: tip,
                    after: output.bestblock,
                });
            }
            if view == types::SpendView::ConfirmedOnly && output.confirmations == 0 {
                return Ok(UtxoStatus::Unknown(UtxoUnknown::ParentNotActive));
            }
            return Ok(UtxoStatus::Unspent(Box::new(output)));
        }
        let parent = match self.transaction_info(outpoint.txid).await {
            Ok(parent) => parent,
            Err(error) if is_status_absence(&error) => {
                return Ok(UtxoStatus::Unknown(UtxoUnknown::ParentUnavailable));
            }
            Err(error) => return Err(error),
        };
        let Some(output) = parent.vout.iter().find(|o| o.n == outpoint.vout) else {
            return Ok(UtxoStatus::Unknown(UtxoUnknown::InvalidOutputIndex));
        };
        if script_hex_is_unspendable(&output.script_pub_key.hex, "getrawtransaction")? {
            return Ok(UtxoStatus::Unspendable);
        }
        if parent.confirmations.is_some_and(|n| n > 0) {
            if let Some(blockhash) = parent.blockhash {
                let header = self.block_header(blockhash).await?;
                if header.confirmations > 0 && self.block_hash(header.height).await? == blockhash {
                    return Ok(UtxoStatus::Spent {
                        parent_block: Some(blockhash),
                    });
                }
            }
            return Ok(UtxoStatus::Unknown(UtxoUnknown::ParentNotActive));
        }
        if view == types::SpendView::ConfirmedOnly || parent.blockhash.is_some() {
            return Ok(UtxoStatus::Unknown(UtxoUnknown::ParentNotActive));
        }
        match self.mempool_entry(outpoint.txid).await {
            Ok(_) => Ok(UtxoStatus::Spent { parent_block: None }),
            Err(error) if is_status_absence(&error) => {
                Ok(UtxoStatus::Unknown(UtxoUnknown::ParentNotObservedInMempool))
            }
            Err(error) => Err(error),
        }
    }
    /// Submit these exact signed bytes once, checking Core's canonical txid acknowledgement.
    ///
    /// Like Alloy's [`Provider::send_raw_transaction`](https://docs.rs/alloy-provider/1.8.3/alloy_provider/trait.Provider.html#method.send_raw_transaction),
    /// this boundary sends an already encoded transaction without filling or signing it.
    /// Unlike an unchecked raw-byte hash, the local ID excludes marker/flag and witness
    /// data. Core-supported all-empty witness stacks retain their stripped txid too;
    /// the original submitted bytes are never normalized or replaced.
    ///
    /// Exact input decoding uses only the supplied buffer length as its byte/count
    /// budget, not the consensus decoder's application defaults. This establishes
    /// wire identity, not signatures, amounts, relay policy or chain validity.
    /// Caller owns reconciliation and any later retry; this method never retries.
    ///
    /// # Errors
    ///
    /// Malformed, unsupported or suffixed encodings return
    /// [`Error::InvalidTransactionEncoding`] before any RPC, without inventing a txid.
    /// A decodable input is sent once: success and [`Error::BroadcastTxidMismatch`]
    /// use the local canonical txid, as does [`Error::SubmissionUnknown`] when
    /// delivery or acknowledgement is uncertain. An ID-matched [`Error::Rpc`]
    /// is returned directly on HTTP 2xx or Core's status for its code (400 for
    /// -32600, 404 for -32601, 500 otherwise). Any other pairing preserves the
    /// original RPC error as the cause of [`Error::SubmissionUnknown`].
    pub async fn broadcast(&self, signed_bytes: &[u8]) -> Result<Txid, Error> {
        let len = signed_bytes.len();
        let limits = DecodeLimits {
            max_tx_bytes: len,
            max_inputs: len,
            max_outputs: len,
            max_script_bytes: len,
            max_witness_items: len,
            max_witness_item_bytes: len,
            max_witness_bytes: len,
            ..DecodeLimits::default()
        };
        // Match Core's input identity semantics, including accepted all-empty
        // extended stacks. Retained-byte canonicality is a different boundary.
        let txid = TransactionIds::decode_exact(signed_bytes, limits)
            .map_err(|cause| Error::InvalidTransactionEncoding { cause })?
            .txid;
        match self
            .client
            .call::<_, RpcTxid>("sendrawtransaction", [encode_hex(signed_bytes)])
            .await
        {
            Ok(actual) if actual.0 == txid => Ok(txid),
            Ok(actual) => Err(Error::BroadcastTxidMismatch {
                expected: txid,
                actual: actual.0,
            }),
            Err(error @ Error::Rpc { status, code, .. })
                if is_broadcast_rejection(status, code) =>
            {
                Err(error)
            }
            Err(error) => Err(Error::SubmissionUnknown {
                txid,
                cause: Box::new(error),
            }),
        }
    }
}

/// A lazy `getblock` request. Construction and mode changes do not send RPCs.
#[derive(Debug)]
#[must_use = "block requests do nothing until awaited"]
pub struct GetBlock<'a, T> {
    provider: &'a Provider<T>,
    id: BlockId,
    full: bool,
}
impl<T> GetBlock<'_, T> {
    /// Request full transaction observations (`getblock(hash, 2)`).
    /// In [`BlockVerbosity::LegacyBoolean`] mode, awaiting this request returns
    /// [`Error::UnsupportedBlockVerbosity`] locally without sending an RPC.
    pub fn full(mut self) -> Self {
        self.full = true;
        self
    }
    /// Request transaction hashes (numeric verbosity 1, or legacy boolean true).
    pub fn hashes(mut self) -> Self {
        self.full = false;
        self
    }
}
impl<'a, T: Transport> IntoFuture for GetBlock<'a, T> {
    type Output = Result<types::Block, Error>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            if self.full && self.provider.verbosity == BlockVerbosity::LegacyBoolean {
                return Err(Error::UnsupportedBlockVerbosity {
                    verbosity: 2,
                    mode: self.provider.verbosity,
                });
            }
            let hash = self.provider.resolve_block_hash(self.id).await?;
            let block = if !self.full {
                // Preserve the existing numeric/boolean wire contract and typed decoder.
                self.provider.block_info(hash).await?.into()
            } else {
                // The request selects the decoder; never infer a mode from the first tx.
                #[derive(Deserialize)]
                struct FullBlock(
                    #[serde(deserialize_with = "types::Block::deserialize_full")] types::Block,
                );
                let FullBlock(block) = self
                    .provider
                    .client
                    .call("getblock", (hash.to_string(), 2))
                    .await?;
                ensure_hash(hash, block.header.hash)?;
                block
            };
            if let BlockId::Height(height) = self.id
                && block.header.height != height
            {
                return Err(Error::InvalidResponse {
                    method: "getblock".into(),
                    reason: "returned block has a different height",
                });
            }
            Ok(block)
        })
    }
}

fn is_broadcast_rejection(status: u16, code: i64) -> bool {
    // Dogecoin Core 1.14.9, httprpc.cpp: JSONErrorReply.
    let core_status = match code {
        -32600 => 400,
        -32601 => 404,
        _ => 500,
    };
    (200..300).contains(&status) || status == core_status
}

// Client has already validated the envelope and request ID. Only this classifier
// interprets -5 as absence, accepting proxy success or Core's native error status.
fn is_status_absence(error: &Error) -> bool {
    matches!(error, Error::Rpc { code: -5, status, .. }
        if (200..300).contains(status) || *status == 500)
}

fn script_hex_is_unspendable(text: &str, method: &str) -> Result<bool, Error> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidResponse {
            method: method.into(),
            reason: "invalid scriptPubKey hexadecimal data",
        });
    }
    // Validate the entire string, but decode at most 10,001 bytes: beyond that
    // Core's length predicate is already true. ASCII validation makes slicing safe.
    let prefix_len = text.len().min((MAX_SCRIPT_SIZE + 1) * 2);
    let script = decode_hex(&text[..prefix_len], method)?;
    Ok(is_unspendable(&script))
}

fn ensure_hash(expected: BlockHash, actual: BlockHash) -> Result<(), Error> {
    if expected != actual {
        Err(Error::HashMismatch { expected, actual })
    } else {
        Ok(())
    }
}
fn check_header_id(bytes: &[u8], expected: BlockHash, method: &str) -> Result<(), Error> {
    let header = bytes.get(..80).ok_or_else(|| Error::InvalidResponse {
        method: method.into(),
        reason: "raw data is shorter than a base block header",
    })?;
    ensure_hash(expected, BlockHash::from_wire_bytes(sha256d(header)))
}
pub(crate) fn decode_hex(text: &str, method: &str) -> Result<Vec<u8>, Error> {
    let invalid = || Error::InvalidResponse {
        method: method.into(),
        reason: "invalid raw hexadecimal data",
    };
    if !text.len().is_multiple_of(2) {
        return Err(invalid());
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let nibble = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            Ok(nibble(pair[0]).ok_or_else(invalid)? * 16 + nibble(pair[1]).ok_or_else(invalid)?)
        })
        .collect()
}
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        text.push(HEX[(b >> 4) as usize] as char);
        text.push(HEX[(b & 15) as usize] as char);
    }
    text
}

/// Derived transaction location observed by one node. See
/// [`Provider::get_transaction_status`] for RPC, indexing and race limitations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionStatus {
    /// Reported active-chain inclusion at the time of observation, not finality.
    Confirmed {
        block_hash: BlockHash,
        confirmations: u64,
    },
    /// The reported block's checked header has confirmations of -1.
    Stale { block_hash: BlockHash },
    /// A successful `getmempoolentry` observation.
    Mempool,
    /// No block was located and Core returned -5 from `getmempoolentry`
    /// with HTTP success or 500.
    /// This does not prove that the transaction never existed or cannot be mined.
    NotObserved,
}

#[derive(Clone, Debug)]
pub struct UtxoObservation {
    pub view: types::SpendView,
    pub tip: BlockHash,
    pub status: UtxoStatus,
}
/// A single-node output observation. Adding `Unspendable` requires downstream
/// exhaustive matches to handle it separately from `Spent`.
#[derive(Clone, Debug)]
pub enum UtxoStatus {
    Unspent(Box<types::TxOut>),
    /// The known parent's selected script is excluded from Core's coins view:
    /// leading `OP_RETURN` or more than 10,000 bytes. No spend or location is inferred.
    Unspendable,
    /// Null coins entry with a known output not excluded by `IsUnspendable`,
    /// and active-chain or mempool evidence for its parent in the requested view.
    Spent {
        parent_block: Option<BlockHash>,
    },
    Unknown(UtxoUnknown),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtxoUnknown {
    ParentUnavailable,
    InvalidOutputIndex,
    ParentNotActive,
    ParentNotObservedInMempool,
}
