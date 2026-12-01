use planchet_rpc_types::{BlockHeader, BlockNumHash, BlockchainInfo};

const TIP_HASH: &str = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
const HEADER_HASH: &str = "3f3e3d3c3b3a393837363534333231302f2e2d2c2b2a29282726252423222120";

#[test]
fn tip_uses_blocks_and_bestblockhash_even_when_headers_are_ahead() {
    let info: BlockchainInfo = serde_json::from_str(&format!(
        r#"{{
            "chain":"regtest","blocks":105,"headers":113,
            "bestblockhash":"{TIP_HASH}","difficulty":1.0000,
            "verificationprogress":9.5e-1,"chainwork":"00","pruned":false
        }}"#
    ))
    .unwrap();
    let observed: planchet_primitives::BlockNumHash = info.tip();
    assert_eq!(observed.number, 105);
    assert_eq!(
        observed.hash.to_wire_bytes(),
        core::array::from_fn(|i| i as u8)
    );
    assert_eq!(observed.hash.to_string(), TIP_HASH);
}

#[test]
fn header_pair_preserves_stale_observation() {
    let header: BlockHeader = serde_json::from_str(&format!(
        r#"{{
            "hash":"{HEADER_HASH}","confirmations":-1,"height":104,
            "version":6422532,"merkleroot":"{TIP_HASH}","time":1795584253,
            "nonce":0,"bits":"207fffff","difficulty":1,"chainwork":"00",
            "previousblockhash":"{TIP_HASH}"
        }}"#
    ))
    .unwrap();
    let observed: BlockNumHash = header.num_hash();
    assert_eq!(observed.number, 104);
    assert_eq!(
        observed.hash.to_wire_bytes(),
        core::array::from_fn(|i| 32 + i as u8)
    );
    assert_eq!(observed.hash.to_string(), HEADER_HASH);
}
