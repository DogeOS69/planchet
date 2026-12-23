# Verification vectors

`wycheproof.json` contains all 476 cases from
<https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ecdsa_secp256k1_sha256_test.json>,
retrieved 2026-11-24. Each key, DER signature, tcId, classification, comment and
flag is copied from upstream. The stored digest is SHA256(upstream message),
computed independently using Python hashlib when freezing the fixtures.
This lets tests call the prehash API without depending on its own hashing path.
The vectors retain their [Apache-2.0 license](../../LICENSE-APACHE).
