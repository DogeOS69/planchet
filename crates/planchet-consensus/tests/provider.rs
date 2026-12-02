#![cfg(feature = "crypto-backend")]

use planchet_consensus::{BlockRef, DecodeLimits, merkle_root_checked};
use planchet_crypto::{CryptoProvider, SoftwareCrypto, install_default_provider};
use planchet_primitives::Txid;
use std::sync::atomic::{AtomicUsize, Ordering};

static SHA_CALLS: AtomicUsize = AtomicUsize::new(0);
static PARTS_CALLS: AtomicUsize = AtomicUsize::new(0);
struct Provider;
static PROVIDER: Provider = Provider;
impl CryptoProvider for Provider {
    fn sha256_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        PARTS_CALLS.fetch_add(1, Ordering::Relaxed);
        SoftwareCrypto.sha256_parts(parts)
    }
    fn sha256(&self, input: &[u8]) -> [u8; 32] {
        SHA_CALLS.fetch_add(1, Ordering::Relaxed);
        SoftwareCrypto.sha256(input)
    }
}

#[test]
fn consensus_ids_and_merkle_pairs_use_the_application_provider() {
    assert!(install_default_provider(&PROVIDER).is_ok());
    let root = merkle_root_checked([
        Txid::from_wire_bytes([1; 32]),
        Txid::from_wire_bytes([2; 32]),
    ])
    .unwrap();
    // Python hashlib.sha256(sha256(bytes([1])*32+bytes([2])*32).digest()).
    assert_eq!(
        root.to_wire_bytes(),
        [
            57, 206, 32, 190, 222, 130, 201, 107, 137, 8, 190, 196, 161, 87, 176, 156, 84, 155, 61,
            185, 11, 155, 71, 75, 218, 154, 233, 185, 3, 3, 16, 180,
        ]
    );
    assert_eq!(SHA_CALLS.load(Ordering::Relaxed), 2);
    let block = BlockRef::decode_exact(
        include_bytes!("fixtures/regtest-genesis.bin"),
        DecodeLimits::default(),
    )
    .unwrap();
    block.header().block_id();
    assert_eq!(SHA_CALLS.load(Ordering::Relaxed), 4);
    let before = SHA_CALLS.load(Ordering::Relaxed);
    let hash = block.check_integrity(None).unwrap();
    // One child header and one transaction, each using two SHA-256 calls.
    assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, 4);
    let before = SHA_CALLS.load(Ordering::Relaxed);
    assert_eq!(block.check_integrity(Some(hash)), Ok(hash));
    assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, 4);
    let before = SHA_CALLS.load(Ordering::Relaxed);
    assert!(
        block
            .check_integrity(Some(planchet_primitives::BlockHash::ZERO))
            .is_err()
    );
    assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, 2);

    for (line, (sha_calls, parts_calls)) in include_str!("fixtures/wire-txids-vectors.txt")
        .lines()
        .zip([(2, 0), (3, 1), (1, 1)])
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        let bytes: Vec<_> = fields[1]
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let before = SHA_CALLS.load(Ordering::Relaxed);
        let before_parts = PARTS_CALLS.load(Ordering::Relaxed);
        let ids = planchet_consensus::TransactionIds::decode_exact(&bytes, DecodeLimits::default())
            .unwrap();
        assert_eq!(ids.txid.to_string(), fields[2]);
        assert_eq!(ids.wtxid.to_string(), fields[3]);
        assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, sha_calls);
        assert_eq!(
            PARTS_CALLS.load(Ordering::Relaxed) - before_parts,
            parts_calls
        );
        let before = SHA_CALLS.load(Ordering::Relaxed);
        let before_parts = PARTS_CALLS.load(Ordering::Relaxed);
        let canonical = planchet_consensus::TransactionIds::decode_canonical_exact(
            &bytes,
            DecodeLimits::default(),
        );
        if fields[0] == "empty-stacks" {
            assert_eq!(
                canonical,
                Err(planchet_consensus::CanonicalTransactionError::SuperfluousWitness)
            );
            assert_eq!(SHA_CALLS.load(Ordering::Relaxed), before);
            assert_eq!(PARTS_CALLS.load(Ordering::Relaxed), before_parts);
        } else {
            assert_eq!(canonical, Ok(ids));
            assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, sha_calls);
            assert_eq!(
                PARTS_CALLS.load(Ordering::Relaxed) - before_parts,
                parts_calls
            );
        }
    }

    #[cfg(feature = "alloc")]
    {
        use planchet_consensus::{
            sighash::{SighashError, SighashType, legacy_sighash, legacy_sighash_for_signing},
            transaction::Transaction,
        };
        let tx = block.transactions().next().unwrap();
        let owned = Transaction::from_ref(tx);
        let before = SHA_CALLS.load(Ordering::Relaxed);
        let digest = tx.signature_hash(0, &[0x51], SighashType::All).unwrap();
        assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, 2);
        let before = SHA_CALLS.load(Ordering::Relaxed);
        assert_eq!(legacy_sighash(&owned, 0, &[0x51], 1), digest);
        assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, 2);
        let before = SHA_CALLS.load(Ordering::Relaxed);
        assert_eq!(
            legacy_sighash_for_signing(&owned, 0, &[0x51], SighashType::All),
            Ok(digest)
        );
        assert_eq!(SHA_CALLS.load(Ordering::Relaxed) - before, 2);
        let before = SHA_CALLS.load(Ordering::Relaxed);
        assert_eq!(
            tx.signature_hash(usize::MAX, &[], SighashType::All),
            Err(SighashError::InputIndex)
        );
        assert_eq!(SHA_CALLS.load(Ordering::Relaxed), before);
    }
}
