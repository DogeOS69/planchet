# Wallet transaction observation

`wallet-transaction.json` is a synthetic native-shaped `gettransaction` response,
following Dogecoin Core v1.14.9's `gettransaction`, `WalletTxToJSON`, and
`ListTransactions` in [rpcwallet.cpp](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/wallet/rpcwallet.cpp).
It is not a captured chain-inclusion assertion. Block/time/address/wallet fields
are test metadata. Its signed transaction hex and expected txid are the frozen
`legacy` vector independently checked by Core 1.14.9; provenance is recorded in
[consensus fixture provenance](../../../planchet-consensus/tests/fixtures/README.md).
Core's root `hex`, signed `confirmations`, `walletconflicts`, and per-output
`details` are retained; there is no native `blockheight` or witness-hash field.
