# Native wallet transaction captures

`wallet-read-native-owned.json` and `wallet-read-native-watch-only.json` are exact
JSON-RPC envelopes recorded from an isolated Dogecoin Core **1.14.9** regtest
node with **txindex disabled**, supplied during #29 native qualification. They
contain public signed transactions, wallet observations and public addresses;
no private keys or credentials. The original fixed-decimal numeric tokens are
retained byte for byte, including `2.00000000` and `3.00000000` at the root and
in `details`. Tests extract `result` as raw JSON before typed deserialization.

Both transactions were mined in the same block:
`5d6a951e10b113cd701bba676ed5701b86784a7a1a0b71fe53554da8cd660070`.
The owned receive has txid
`28cfa11a9744c5ae9a107e41eed8b95ab8d4b919eb93547224dd1ccf889181ed`,
2 DOGE, one confirmation, and block index 1. The watch-only receive has txid
`752377a12ce09f9e1fc80d6d130c0fb7ca861998dd454997a2886c1471e3e0a3`,
3 DOGE, one confirmation, block index 2, and `involvesWatchonly: true` in its
detail. These are frozen native observations, not proof of current chain state.

The native response follows Core's `gettransaction`, `WalletTxToJSON`, and
`ListTransactions` in [rpcwallet.cpp](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/wallet/rpcwallet.cpp#L2024-L2028).
There is no native `blockheight` or witness-hash field. Synthetic mutations in
the test source exercise malformed responses, missing block fields and signed
confirmation boundaries; their values are not native oracle assertions.

Witness/canonicality tests separately use the independently Core-checked wire
vectors documented in [consensus fixture provenance](../../../planchet-consensus/tests/fixtures/README.md).
Those vectors supply both their own hex and explicit txid; their metadata is
not substituted into the native capture assertions.
