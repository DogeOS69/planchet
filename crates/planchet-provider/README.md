# planchet-provider

Rust 2024 / MSRV 1.91. Licensed under MIT OR Apache-2.0. Default features are empty;
`http` enables the optional `planchet-transport` HTTP implementation. An injected
`Transport` works without HTTP dependencies. DTOs are owned by `planchet-rpc-types`.

## Read-only block check

From the workspace root, with an existing node (no wallet required):

```sh
PLANCHET_RPC_USER=rpcuser PLANCHET_RPC_PASSWORD=rpcpassword \
cargo +1.91.0 run -p planchet-provider --features http --example verify-block -- \
  node http://127.0.0.1:18443 regtest 106
```

Both authentication environment variables must be supplied together, or omitted.
The endpoint must use explicit HTTP on a trusted/local connection. This build
rejects HTTPS, and never downgrades or follows a redirect. Configure an application
transport to use an independently vetted TLS implementation if needed.

The example checks `getblockchaininfo.chain` and `getblockhash(0)` against the
selected primitives `Network`, reads the requested height's anchor, retrieves
raw bytes, calls `BlockRef::decode_exact(&bytes, DecodeLimits::default())`, compares
`.header().block_id()` with the anchor, calls `.check_tx_merkle_root()`, and reads
`getblockhash(height)` again. A changed anchor fails the operation. Output is a
block ID, byte count, and successful Merkle/anchor checks. The example sends only
read RPCs. No signing, wallet import, rescan, broadcast, or block generation occurs.

Offline binary wire data uses the same supported `check_raw_block` library API:

```sh
cargo +1.91.0 run -p planchet-provider --features http --example verify-block -- \
  offline /absolute/path/block.bin [expected-block-hash]
```

Omit the optional bracketed argument if no external block ID is available. The
file reader rejects more than 64 MiB. The offline library API itself needs no
HTTP feature. These checks establish structural decoding, ID, and transaction
Merkle integrity. They do not verify scripts, PoW/AuxPoW commitments, difficulty,
best-chain selection, or finality.

## Typed calls and observations

`Client<T>` handles Core JSON-RPC 1.0 envelopes, matching monotonically allocated
IDs shared by clones, required result/error fields, structured Core errors even
on HTTP 500/503, and method-specific deserialization. Null is accepted only when
the requested result type allows it. It does not retry. Raw numeric tokens are
parsed directly, without an intermediate floating-point JSON value.

`Provider<T>` exposes:

- Chain reads: blockchain/network info, block count, best hash, height-to-hash,
  chain tips, raw block, hashes/full verbose block, raw/base/verbose headers.
- Transactions/mempool: raw/verbose transaction, decoderawtransaction,
  raw mempool txids, mempool info/entry, nullable gettxout.
- `get_transaction_by_hash(txid).await`: one `getrawtransaction(txid, true)` call,
  returning `types::TransactionResponse` after checking the requested txid.
  Its public `transaction: BlockTransaction` includes full ordered inputs/outputs,
  Core's `Wtxid`, size fields and optional hex of Core-supplied serialized bytes;
  no local reconstruction is performed. `blockhash`, signed `confirmations`,
  `time` and `blocktime` are optional observations, not guarantees of active-chain
  inclusion or finality. All Core errors are retained, including `-5`: unavailable
  data or missing txindex is not proof of absence. There are no retries or extra
  calls. The name follows [Alloy's lookup API](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_by_hash),
  adapted to Core error semantics rather than an optional absence result.
  Existing `transaction_info`, `decode_transaction`, `raw_transaction` and their
  lightweight callers keep their contracts.
- `utxo_status`: Unspent / Unspendable / Spent / Unknown, selected confirmed-only or mempool
  view, and a best-tip bracket. Null requires a known parent and valid output
  index before any spend inference. The selected output's validated `scriptPubKey.hex`
  yields `Unspendable` for Core's coins exclusion rule: leading `OP_RETURN` or more
  than 10,000 bytes. This is a script property, not evidence of a spend or parent
  location; exactly 10,000 bytes and pushed `OP_RETURN` alone do not qualify.
  Downstream exhaustive `UtxoStatus` matches must add an `Unspendable` arm.
  Positive `gettxout` with such a script, or malformed selected script hex, is an error.
  For other scripts, confirmed parents require positive active
  confirmations and a matching canonical hash at their reported block height.
  Missing txindex, unseen/pruned parents, stale parents, invalid indices and
  mempool eviction remain Unknown. Parent/mempool RPC -5 is absence only over
  HTTP 2xx or 500; auth/gateway errors, other RPC codes and header failures propagate.
  A tip change fails the observation.
- `broadcast`: follows Alloy's
  [already-encoded submission boundary](https://docs.rs/alloy-provider/1.8.3/alloy_provider/trait.Provider.html#method.send_raw_transaction),
  decodes the exact input with `TransactionIds::decode_exact`, and sends the
  unchanged bytes once. Core acknowledges the stripped canonical **txid**, not
  the witness hash; that local txid is retained in success, acknowledgement
  mismatch, and `SubmissionUnknown { txid, cause }`. Core-supported all-empty
  extended witness stacks are accepted at this input boundary even though strict
  retained-byte canonical decoding rejects them. No witness activation or relay
  support is inferred from wire decoding.
  Malformed, unsupported or trailing-byte encodings fail locally as
  `InvalidTransactionEncoding { cause }`, with no RPC and no claimed identity.
  This is an explicit tightening from the old unchecked byte hash; there is no
  legacy-hash fallback. Decode byte, script and count budgets come from the
  supplied buffer length, so no new application-default size cap is imposed.
  Structural identity checks do not validate signatures, amounts or relay policy:
  decodable transactions still reach Core. Broadcast returns an ID-matched RPC
  error directly on HTTP 2xx or Core's native status for the code (400 for
  -32600, 404 for -32601, 500 otherwise). Other pairings yield
  `SubmissionUnknown` with the complete RPC error as the cause. The raw
  `Client::call` retains method, status, code, message and data for either pairing.
  Ambiguous transport/response failures retain the canonical txid without a
  retry. Reconciliation and any later resubmission belong to the caller.
- Basic wallet operations are isolated in `wallet.rs`, including complete
  capped `listunspent` and ordered per-request `importmulti` results. They mutate
  only when explicitly called. Wallet tests and DTOs are maintained separately.

### Native wallet transaction read

`get_wallet_transaction(txid, include_watchonly).await` returns
`types::wallet::WalletTransaction` via exactly one native
`gettransaction(txid, include_watchonly)` call on the configured Client/Transport.
Following [Alloy's transaction lookup](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_by_hash)
and [separate RPC namespaces](https://alloy.rs/rpc-providers/rpc-namespaces/),
it uses a typed response in `planchet-rpc-types` and the existing separate
`planchet-provider::wallet` implementation. It needs no new feature; injected
transports work without `http`, and the DTO needs no `consensus` feature.

The contract follows [Core 1.14.9's wallet RPC](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/wallet/rpcwallet.cpp#L2024-L2028):
`include_watchonly` controls balance calculations and `details`; both owned and
watch-only wallet transactions can report a native `blockhash` without txindex.
The response preserves signed confirmations (including negative conflicts),
optional block hash/index/time, conflict txids, exact signed amount/fee, per-output
wallet details and the node's returned `hex`. Core serializes it using
`RPCSerializationFlags`: `-rpcserialversion=0` may strip witness data, so the hex
is not guaranteed to be the complete original broadcast serialization. Missing
block fields remain missing; no creation height is inferred from confirmations.
Raw Core errors, including `-5` for an invalid/non-wallet transaction ID, retain their code,
message, data and HTTP status rather than becoming `None`.

The provider checks the requested txid and exact canonical returned wire bytes
against that txid, reusing the consensus decoder. There is no witness-hash field
in this RPC. The ordinary configurable Client response budget (64 MiB by default)
bounds the result; wire byte/count budgets derive from the returned hex length,
without another RPC or a new application-default transaction size limit.
Direct DTO deserialization retains unverified data; its `verified_bytes(limits)`
helper is available with `consensus` for explicit offline checks. The transaction
validation module is feature gated, so the DTO remains usable without consensus.
The wire identity scanner streams input/output counts without allocating a Vec
from those counts; the decoded hex buffer is bounded by the response evidence.
The returned DTO remains the native observation, matching the other provider
reads. Malformed hex, wire decoding/budget errors, noncanonical bytes and computed
txid mismatches retain their distinct `TransactionBytesError` as the source of
`Error::InvalidTransactionBytes { method, cause }`. A root txid different from the
requested ID remains `InvalidResponse`, before checking its bytes.

This read makes no raw-transaction fallback, chain query, scan or retry. It
verifies wire identity, not signatures, wallet amounts or active-chain inclusion.
A reported block hash is a node observation; the caller owns any canonical-chain
check, reconciliation or historical scan policy. No wallet discovery completeness
or chain proof is implied.

The block reader follows Alloy's single-entry request builder and transaction
representation patterns: [Provider::get_block](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_block),
[Provider::get_block_by_hash](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_block_by_hash)
and [BlockTransactions](https://docs.rs/alloy-network-primitives/2.6.1/alloy_network_primitives/enum.BlockTransactions.html).
It uses Dogecoin Core RPC and UTXO DTOs without an Alloy dependency:

```rust
use planchet_provider::BlockId;

let latest = provider.get_block(BlockId::Latest).await?;
let at_height = provider.get_block_by_height(106).full().await?;
let block = provider.get_block_by_hash(hash).await?; // getblock(hash, 1)
let full = provider.get_block_by_hash(hash).full().await?; // getblock(hash, 2)
let reset = provider.get_block_by_hash(hash).full().hashes().await?;
```

`GetBlock` is a lazy, Send `IntoFuture`; building, changing modes, or dropping an
unpolled request sends nothing. Hash selectors send one RPC through the same
Client. `BlockId::Height(height)` (also `get_block_by_height(height)`) resolves
with `getblockhash(height)`; `BlockId::Latest` resolves with `getbestblockhash()`.
Each then fetches the resolved hash with `getblock`, for two RPCs total. These
reads observe that resolved hash even if the chain reorgs afterwards, so the
returned block may be stale. There is no extra tip read or automatic retry;
lookup and fetch errors propagate unchanged. Callers needing a stronger
bracketed raw block check can use `check_block_at_height(height)`.
Height selectors also verify that the returned header height matches the request.
Both modes return `types::Block { header, size, transactions }`. The request
selects `BlockTransactions::Hashes` or `Full`, including for empty arrays;
responses in the wrong mode fail decoding. Both modes check the returned block
hash. `block_info` retains its existing signature and `header`, `size`, `tx`
fields, sharing the default builder's execution and decoding path.

`get_header(BlockId)` follows [Alloy's async header lookup API](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_header),
returning the existing verbose `types::BlockHeader`, with `get_header_by_hash`
and `get_header_by_height` conveniences. It uses the same selector resolution
and reorg semantics as the block reader, then calls `getblockheader(hash, true)`
and validates the hash and any explicit height. `block_header(hash)` is unchanged;
block verbosity settings do not affect headers. See `Provider::get_header`'s
rustdoc for the usage sample and full selector contract.

Verbose reads never construct a serialized transaction/block from incomplete
verbose JSON. `raw_block_header` exact-decodes a complete native/AuxPoW
`WireHeader`; an 80-byte AuxPoW base is rejected. `base_block_header` supports
that narrower observation. For nodes exposing only the base through
`getblockheader(false)`, callers can explicitly fetch `raw_block` for the complete
header. No fallback RPC is automatically replayed. Legacy boolean `getblock`
verbosity is explicit `with_block_verbosity(BlockVerbosity::LegacyBoolean)`.
Hashes then use `true`; full transactions fail locally with
`Error::UnsupportedBlockVerbosity` before any hash lookup and send no RPC.
No mode automatically retries.

Best-tip bracketing is an observation, not an atomic node snapshot. It cannot
exclude a tip changing away and back, or a mempool change within a stable tip.
Applications retain their own reconciliation/finality and database policies.

## Transaction location

`get_transaction_status(txid)` returns the provider-derived `TransactionStatus`:
`Confirmed { block_hash, confirmations }`, `Stale { block_hash }`, `Mempool`, or
`NotObserved`. Like Alloy's
[transaction lookup](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_by_hash)
and [receipt lookup](https://docs.rs/alloy-provider/2.6.1/alloy_provider/trait.Provider.html#method.get_transaction_receipt),
it observes a transaction by hash; Dogecoin location has no EVM execution receipt.

The method reuses the txid-checked `get_transaction_by_hash`. Positive
confirmations plus a block hash short-circuit in one `getrawtransaction(txid,
true)` RPC. Negative transaction confirmation counts are invalid even with a
block hash, and fail before any other RPC. With a block hash and absent/zero
count, a hash-checked `getblockheader(hash, true)` returns confirmed for a positive
count, stale for -1, or `InvalidResponse` for zero/less than -1. Positive confirmations
without a block hash are contradictory and fail before any other call.

Zero without a block is explicitly accepted for compatibility, but establishes
no location until the mempool probe, just like an absent count. In either case,
or on an accepted Core RPC -5 from the transaction lookup,
one `getmempoolentry(txid)` probe returns `Mempool` on success and `NotObserved`
only on an accepted Core RPC -5. For both stages, only a well-formed, ID-matched
-5 envelope at HTTP success (2xx) or Core's native HTTP 500 permits absence
classification. At other non-success statuses (for example 401 or 502), the
original RPC error and its status propagate unchanged. A known stale block does
not trigger a mempool probe.
Header-not-found, other RPC codes (including -8), HTTP/transport/parse failures,
and wrong identities propagate as errors, never as absence.

This is a single-node observation across RPCs, not an atomic snapshot or a
finality guarantee. Historical lookups require suitable node indexing (normally
`-txindex`) and available transaction data. Pruning, eviction and reorg races can
change or hide results; `NotObserved` is not proof of absence. There is no watch,
automatic retry, rebroadcast, or application-specific reconciliation decision.
Node-independent HTTP tests reuse the recorded Core 1.14.9 coinbase/payment fixture.

## Limits and errors

Default response limit is 64 MiB. `Client::call_with_response_limit(method,
params, cap)` permits an explicit per-method budget; `HttpConfig` still imposes
its separate hard ceiling. Raise that ceiling explicitly to use a wallet's
1 GiB migration profile. Streaming bodies and declared content lengths are
checked, with an additional check in Client for injected transports. Complete
snapshots fail on any cap; no prefix is returned as complete.

The HTTP transport has a concurrency budget, connect timeout, and a total
request deadline covering queueing and body reading. Dropping a future cancels
observation, not a node operation already received. Error variants retain RPC
method/code/message/data and HTTP status, distinguish malformed responses,
HTTP failures, transport timeout/size/I/O, network mismatch, hash mismatch,
anchor/tip changes, and ambiguous submissions. No request bodies or credentials
appear in transport/request/client Debug output; raw reqwest URL errors are
intentionally not exposed.

On a non-2xx response, the exact plain-text body `Work queue depth exceeded`
(ignoring surrounding ASCII whitespace) produces `Error::WorkQueueFull` with
the method and observed HTTP status. For broadcasts it is the cause of
`Error::SubmissionUnknown`, which retains the transaction ID for reconciliation.

## Executed verification

```sh
cargo +1.91.0 test -p planchet-rpc-types -p planchet-transport -p planchet-provider --all-features
cargo +1.91.0 test -p planchet-rpc-types -p planchet-transport -p planchet-provider --no-default-features
cargo +1.91.0 clippy -p planchet-rpc-types -p planchet-transport -p planchet-provider --all-features --all-targets --no-deps -- -D warnings
```

The general suite includes real localhost HTTP tests, offline block checks,
exact-number DTO tests, and request-builder contracts in `tests/http.rs`. The latter
cover default/full/reset modes, laziness and Send, empty variants, legacy behavior,
wrong modes/hashes, and the complete Core 1.14.9 recording with coinbase/payment
ordering and exact amounts. Separate tests in that file cover Core errors across
HTTP statuses (`structured_core_errors_survive_non_success_statuses`) and rejection
without a boolean fallback/replay on the raw-block path
(`legacy_boolean_is_explicit_and_never_replayed_on_error`). HTTP checks include raw/verbose data,
complete versus base-only AuxPoW headers, null, non-2xx Core errors, malformed or
missing envelopes, mismatched/string/null/duplicate IDs, exact body-size boundary,
chunked/declared oversize bodies, per-call versus transport limits, Basic auth,
redacted Debug/errors, unsupported schemes/redirects, network/genesis identity,
anchor/tip drift, confirmed/mempool/unknown UTXO evidence, raw transaction IDs,
and broadcast timeout/rejection/returned-ID mismatch without replay. Accepted
fake-server sockets are explicitly blocking with finite I/O deadlines on macOS.

Expected genesis IDs/txids and AuxPoW bytes come from independent Core recordings;
amount expectations use fixed decimal-place integer values. Offline cases reject
trailing/truncated bytes, wrong IDs, and corrupt Merkle roots. Wallet coverage is
in `tests/wallet.rs`; its live isolated-regtest test is opt-in and ignored by the
ordinary suite. This is behavioral coverage, not a measured line/branch percentage.

CI runs `python3 scripts/test-provider-wallet-regtest.py` from the workspace root
in the existing Linux job, using a disposable official Core 1.14.9 node at genesis
(no mining). It requires exactly one passing live test and cleans up its node.
Against your own isolated regtest node, set
`PLANCHET_WALLET_RPC_URL`, `PLANCHET_WALLET_RPC_USER`, and
`PLANCHET_WALLET_RPC_PASSWORD`, then run
`cargo +1.91.0 test --locked -p planchet-provider --features http --test wallet isolated_regtest_watch_import_read_and_rescan -- --exact --ignored`.
This imports watch addresses and rescans that wallet.

The parent also reported successful live read-only checks on Core 1.14.9 regtest
heights 0, 105, 106 (AuxPoW), and 107 plus invalid/unknown UTXO observations.
