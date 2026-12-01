# Fixture provenance

`wycheproof.json` contains all 476 cases from
<https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ecdsa_secp256k1_sha256_test.json>,
retrieved 2026-11-24. Each key, DER signature, tcId, classification, comment and
flag is copied from upstream. The stored digest is SHA256(upstream message),
computed independently using Python hashlib when freezing the fixtures.
This lets tests call the prehash API without depending on its own hashing path.
Upstream's Apache-2.0 license is included as `LICENSE-wycheproof`.

The deterministic signing test in `src/signing.rs` copies the DER expectation
and public test secret from
<https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/test/key_tests.cpp>.
That source is MIT licensed, Copyright (c) 2012-2015 The Bitcoin Core developers;
see <https://github.com/dogecoin/dogecoin/blob/v1.14.9/COPYING>.
The scalar is decoded from the source's public `strSecret1` WIF; the stored
prehash is SHA256d of its literal `Very deterministic message` example.

The twelve signing digests in `tests/payment.rs` were computed independently
using Python `hashlib` and `struct`, without calling Planchet. They are raw
SHA256d bytes (not RPC-reversed), one per input for each of the six modes.
The fixture is `setup()`'s two-input/two-output payment: version 1, locktime 0,
sequences 123/456, outputs of 100,000,000 koinu each, and the compressed
scalar-one P2PKH script. The outpoints reference outputs 0/1 of the parent
transaction (version 1, locktime 0, null coinbase outpoint, scriptSig `51`,
sequence `ffffffff`, two 200,000,000-koinu outputs to that same script).
Independent serialization substitutes the selected scriptCode, blanks other
scripts and NONE/SINGLE sequences, and selects NONE/SINGLE/ALL outputs before
appending the little-endian 32-bit mode. SINGLE's preceding outputs are
`ffffffffffffffff00`, and ANYONECANPAY keeps the original output index.
Tests compare both owned APIs and borrowed unsigned/actually signed views to
these literals, including both nonempty finalized scriptSigs.
