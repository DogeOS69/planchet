# Wire fixture provenance

These files contain public test-chain wire data, no private keys or credentials.
The project release license is pending. No DogeOS or Dogecoin Core implementation
source was copied into these tests. The independently written parser uses Core
as a format reference; Core's source remains under its MIT license.

## Core 1.14.9 recordings

Generated during qualification with **Dogecoin Core 1.14.9** on 2026-11-24.
Regtest block IDs are selected with `getblockhash <height>`; raw block bytes are
the hex-decoded result of `getblock <block-hash> 0`, and full header bytes are
obtained with `getblockheader <block-hash> false`. These RPC identities and the
fixed expectations in `blocks.tsv` define the provenance independently of any
local qualification directory.

| Retained file | Chain / height | Bytes | Description |
| --- | --- | ---: | --- |
| `regtest-genesis.bin` | regtest / 0 | 224 | Regtest genesis |
| `regtest-1.bin` | regtest / 1 | 226 | Node-mined native block |
| `regtest-105.bin` | regtest / 105 | 418 | Node-mined native block, coinbase and real transfer |
| `regtest-106-auxpow.bin` | regtest / 106 | 434 | Core-accepted AuxPoW block, 297-byte full header |
| `mainnet-genesis.bin` | mainnet / 0 | 224 | Core mainnet genesis serialization |
| `testnet-genesis.bin` | testnet / 0 | 224 | Core testnet genesis serialization |

Block 106's independently recorded Core block ID is
`76c8c746788452725dec232c8897bf56f0dab9e50c5cfe97ef105134b4a5a666`.
Its 95-byte parent coinbase has **zero outputs**; this is the minimal parent
construction in upstream
[`scrypt_auxpow.py`](https://github.com/dogecoin/dogecoin/blob/v1.14.9/qa/rpc-tests/test_framework/scrypt_auxpow.py).
The parent txid is frozen in `parent-txid.txt`. The AuxPoW parent coinbase does
not appear in the child's ordered transaction list. This fixture demonstrates
acceptance by that node; our structural decoder does not validate AuxPoW PoW.

Three genesis IDs and their common transaction Merkle root agree with the
assertions in
[`chainparams.cpp`](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/chainparams.cpp).
These constants are independent of planchet.

## Exact wire identity oracle

`wire-txids-vectors.txt` retains independent Dogecoin Core 1.14.9 wire/hash
observations. Each exact wire hex was passed to `decoderawtransaction`; its
reported `txid` and `hash` were recorded alongside the input bytes.
Each row is a label, exact wire hex, RPC-order txid, and RPC-order witness hash.
The three two-input fixtures are legacy, extended with the second input's
one-byte witness item `aa`, and extended with both stacks having zero elements.
Both extended forms retain the legacy txid; Core accepts the all-empty form
and reports the stripped txid as its witness hash. These are wire reader/hash
oracle observations, not claims of valid signatures or native block admission.
No Core process is run by these regression tests.

In a separate real Core 1.14.9 regtest check, a fresh signed one-input transaction
was submitted only in all-empty extended form (161 bytes). Core accepted it.
`getrawtransaction <txid> true` was then used first while it was in the mempool
and again after mining. Both lookups returned exactly the stripped legacy hex
(158 bytes), with equal `txid` and `hash`. This distinguishes the input encodings
accepted by `decoderawtransaction` from the serialization served by
`getrawtransaction`. The signed regtest observation is separate from the
two-input wire/hash vectors above. Tests retain the reader's permissive behavior,
while the canonical decoder and RPC retained-byte helper exclude all-empty
extended encoding. Neither regression suite runs a Core node.

The separate one-empty-item regression inserts witness bytes `01 00 00` into
the extended form of that legacy fixture. Its frozen witness hash was computed
independently with Python `hashlib.sha256(sha256(raw).digest()).digest()[::-1]`.
It differs from all-zero-element stacks because its first stack has an element.

## Existing DogeOS native fixtures

`dogeos-regtest-{429..434}.bin` are the six raw block strings extracted from
`crates/circuits/common/dogecoin/src/fixtures.rs`, `pub mod block`, in the supplied
DogeOS checkout at commit `7faa5e687ee9205ed3eab520e4b31ffa1538811d`.
Only the public wire bytes were retained. Their origin is the existing regtest
corpus, not a new claim of mainnet acceptance. Block 429's signed deposit txid
also agrees with that source's independently recorded `TX_ID`:
`7abbaa262bcad1b2701f9baf2e7e072aee4ca6a1b55a51fbf290736f0b3b22a0`.
Block IDs for 429..433 are cross-checked by the following block's previous hash.

## Structural parent witness fixture

`structural-witness-header.bin` is **synthetic structural data**, derived from
the accepted block 106 header. It retains the native fields and parent header,
inserts marker/flag `00 01` into the parent, and puts a two-item witness after
its outputs: bytes `00..1f` and `de ad`. The coinbase branch is two hashes
`00..1f` and `20..3f`, with index 3. The chain branch is one hash `40..5f`, with
index 1. It is 432 bytes. The parent txid must remain the same as in 106 because
witness is excluded. These altered branches are not claimed to constitute a
valid mining commitment.

## Independent expected values

`blocks.tsv` freezes the block ID, header Merkle root, full header byte length,
ordered txids, and each transaction's output values for every full-block file.
An independent Python `struct`/`int.from_bytes` cursor located transaction
boundaries and read values; Python `hashlib.sha256` computed hashes, without
loading or invoking planchet or the old Rust decoder. Hash columns use RPC
order (the reverse of raw SHA256d bytes). The tests consume these fixed values,
not an implementation of the decoder in assertions.

The synthetic signed transaction's txid and fixed Merkle roots in `wire.rs`
were similarly computed with Python `hashlib`. Merkle leaves are `[n;32]`,
`n=1..count`. Independent reference pseudocode for generating expected roots:

```python
from hashlib import sha256
def h(raw): return sha256(sha256(raw).digest()).digest()
nodes = [bytes([n]) * 32 for n in range(1, count + 1)]
while len(nodes) > 1:
    if len(nodes) % 2: nodes.append(nodes[-1])
    nodes = [h(nodes[i] + nodes[i+1]) for i in range(0, len(nodes), 2)]
print(nodes[0].hex())  # wire/digest order, not RPC order
```

This independent, allocating level algorithm is only a provenance description;
production uses a bounded streaming stack. Malformed-count, truncation,
nonminimal CompactSize, witness flag, resource-limit, script-range, and mutation
tests assert explicit contracts and fixed errors without copying production
logic into mocks.

## Legacy signing scriptCode regressions

`signable-sighash.tsv` contains independent SHA256d expectations in digest order
for both inputs and all six typed modes. The transaction has version -2,
locktime 0xfedcba98, inputs (txid bytes 01 repeated 32 times, vout 7, sequence 123)
and (02 repeated 32 times, vout 9, sequence 456), and outputs (123456789, empty
script) and (987654321, script 51). Supplied scriptCode `ab01ab51ab` cleans to
`01ab51`: the pushed `ab` is retained. Values were generated independently using
Python `struct` and `hashlib`, without calling Planchet: replace input scripts,
zero other sequences for NONE/SINGLE, select outputs (including SINGLE's null
prefix), select the ANYONECANPAY input, serialize with little-endian fields and
canonical CompactSize, append the full four-byte mode, then double SHA-256.
Both native paths and a third-party newtype check these literals.

`malformed-sighash.tsv` contains sixteen literal scriptCode cases for the
synthetic two-input transaction defined by `transaction()` in `tests/sighash.rs`.
The rules were checked against Dogecoin Core v1.14.9
[`CTransactionSignatureSerializer::SerializeScriptCode`](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/script/interpreter.cpp#L1072-L1091)
and [`CScript::GetOp2`](https://github.com/dogecoin/dogecoin/blob/v1.14.9/src/script/script.h#L502-L549).
The full cleaned and emitted byte columns were hand-derived from those cursor
rules. Python `struct` serialized the transaction fields and `hashlib` computed
SHA256d independently of Planchet. Digest columns are raw bytes (not reversed)
for input 1 with typed mode `0x83` and historical raw mode `0xdeadbee3`.
Both modes use SINGLE|ANYONECANPAY; the latter retains arbitrary high mode bits.

Each preimage is version `feffffff`, input count `01`, outpoint `02` repeated
32 times followed by vout `09000000`, CompactSize of the **full cleaned** byte
count, the **emitted** bytes, sequence `c8010000`, output count `02`, blank output
`ffffffffffffffff00`, output value `b168de3a00000000` with script `0151`,
locktime `98badcfe`, and the four-byte little-endian hash type. The last case
has declared length 253 (CompactSize `fdfd00`) but emits only `4dff7f`.

Cases cover truncated direct pushes, missing and partial PUSHDATA1/2/4 length
fields, complete length fields with truncated data, maximum PUSHDATA4 length,
pushed separator bytes, preceding separator instructions, and valid suffixes.
Core counts only successfully decoded separator instructions. On failure it
consumes the opcode and any complete length field, but no partial length field
or partial pushed data. Thus the declared count can exceed the emitted bytes.
For example, `ab4c02ab` declares 3 bytes but emits `4c02`. Earlier expectations
incorrectly emitted `4c02ab`; the regression now covers Core's actual behavior
through both owned APIs and the borrowed typed API. Public byte cleaning still
returns the full `4c02ab`, and the public instruction iterator is unchanged.

The separate eight-row Dogecoin Core historical corpus in planchet-psbt has
no typed mode words, so it remains a historical-path check. Existing independent
six-mode payment vectors continue to cover typed modes and signed scriptSigs.
