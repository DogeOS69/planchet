The regtest genesis block is the public Dogecoin genesis transaction and header,
serialized according to Dogecoin Core v1.14.9 `src/chainparams.cpp`:
https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/chainparams.cpp
Expected genesis ID: 3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5
Expected coinbase txid/Merkle root: 5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69

The regtest height-106 AuxPoW block is the same fixed sample used by this
workspace's planchet-consensus tests (regtest-106-auxpow.bin). It is test data,
not a dependency on the old nintondo implementation. Expected block ID:
76c8c746788452725dec232c8897bf56f0dab9e50c5cfe97ef105134b4a5a666;
complete header is 297 bytes. These expectations were frozen separately from
provider/transport code. Generated during qualification with **Dogecoin Core
1.14.9** on 2026-11-24: regtest `getblockhash 106` selects the block;
`getblock <block-hash> 0` supplies its raw hex-decoded bytes, and
`getblockheader <block-hash> false` supplies the complete header. The consensus
fixture provenance records these RPC identities and the independent Core/Python
hash expectations.

`regtest-115-verbose.json` is the complete, unmodified Dogecoin Core **1.14.9**
response for the regtest AuxPoW block at height **115**, block hash
`47ea9ba351b01055d60266eeccefa10f38be653b82d186a3c087366a038eed18`, obtained with
`getblock 47ea9ba351b01055d60266eeccefa10f38be653b82d186a3c087366a038eed18 2`.
It includes the child coinbase and payment transactions, difficulty, chainwork,
and AuxPoW fields. Child transactions omit hex and weight. Original decimal
tokens are retained verbatim.

No Core implementation code is copied here. Dogecoin Core source retains its MIT
license; newly written tests and fake-server code are licensed under the
project's MIT OR Apache-2.0 terms.


## Canonical broadcast qualification

`broadcast-core-1.14.9.json` records a fresh, temporary, disconnected Dogecoin
Core **1.14.9** regtest using the native `placement_native.node` fixture. Only
that temporary node was mined, signed against, or submitted to; it was stopped
and its data directory removed afterward. The recorded signed bytes contain
public ephemeral transactions, not private keys, credentials, or reusable funds.

The ordinary funded legacy transaction was sent once through `Provider::broadcast`,
acknowledged with its canonical txid, observed in the mempool, and mined. The
all-zero-element extended witness encoding was also accepted once and served as
stripped legacy bytes. Each case's `forwarded_submissions` and provider transport
`attempts` count is one; the original bytes were asserted at the forwarding proxy.

The nonempty witness case has independently recorded `decoderawtransaction`
`txid` and `hash` values that differ. On this ordinary regtest at height 111,
SegWit's BIP9 status was **defined**, and its actual single submission was
rejected with HTTP 500, RPC **-26**, **`64: no-witness-yet`**. The provider retained
that structured rejection. This is decoder/identity and rejection evidence, not
accepted witness relay, activation, or mainnet support. The single-request unit
fixtures independently test successful witness acknowledgement against the
existing Core wire/hash oracle and reject a returned wtxid as a txid substitute.

For `accepted-reply-lost`, the proxy forwarded the exact funded legacy bytes,
recorded Core's successful acknowledgement, then closed without delivering it.
The provider returned `SubmissionUnknown` with the same canonical txid and no
retry; Core's accepted transaction was subsequently mined. For
`accepted-wrong-ack`, Core also accepted the exact bytes, but the proxy deliberately
substituted an all-zero acknowledgement: the provider reported the expected
canonical txid and substituted ID in `BroadcastTxidMismatch`, with no retry.
The fixture distinguishes original `core_reply` from `provider_result` for these
injected response faults.
