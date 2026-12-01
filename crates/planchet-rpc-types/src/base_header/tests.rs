use super::*;
use alloc::{string::ToString, vec::Vec};

// Core-recorded values and bytes; provenance and independently frozen block IDs
// live in planchet-consensus/tests/fixtures/{README.md,blocks.tsv}. Inputs do not
// use BaseHeader decoding, encoding, or hashing to construct their expectations.
const GENESIS: &str = r#"{
    "hash":"1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691",
    "confirmations":1,"height":0,"version":1,
    "merkleroot":"5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69",
    "time":1386325540,"nonce":99943,"bits":"1e0ffff0",
    "difficulty":1,"chainwork":"00"
}"#;
const ORDINARY: &str = r#"{
    "hash":"76189b4a0ef2e424c6a45972da5636733c60972e52f21944948d0332cfda707c",
    "confirmations":-1,"height":105,"version":6422532,
    "merkleroot":"0647c3ec026bb2a89c3698ac9f881cc81f49fd4f4042e56bf96cf120f793fef3",
    "time":1795584253,"nonce":0,"bits":"207fffff",
    "previousblockhash":"d9684d545257ec150810ca9642ea0dce03d6d21ccb38c6fda9ab869cc44fe35b",
    "difficulty":1,"chainwork":"00"
}"#;
const AUXPOW: &str = r#"{
    "hash":"76c8c746788452725dec232c8897bf56f0dab9e50c5cfe97ef105134b4a5a666",
    "confirmations":1,"height":106,"version":6422788,
    "merkleroot":"8cf60a360b55af212794fcb0de6957145d5afc897137b28dfe44e02c678f0b90",
    "time":1795584253,"nonce":0,"bits":"207fffff",
    "previousblockhash":"76189b4a0ef2e424c6a45972da5636733c60972e52f21944948d0332cfda707c",
    "difficulty":1,"chainwork":"00"
}"#;
const GENESIS_BYTES: &[u8] =
    include_bytes!("../../../planchet-consensus/tests/fixtures/mainnet-genesis.bin");
const ORDINARY_BYTES: &[u8] =
    include_bytes!("../../../planchet-consensus/tests/fixtures/regtest-105.bin");
const AUXPOW_BYTES: &[u8] =
    include_bytes!("../../../planchet-consensus/tests/fixtures/regtest-106-auxpow.bin");

fn rpc(json: &str) -> BlockHeader {
    serde_json::from_str(json).unwrap()
}

#[test]
fn recorded_headers_match_wire_bytes_and_independent_ids() {
    for (json, bytes, auxpow) in [
        (GENESIS, GENESIS_BYTES, false),
        (ORDINARY, ORDINARY_BYTES, false),
        (AUXPOW, AUXPOW_BYTES, true),
    ] {
        let dto = rpc(json);
        let header = dto.try_to_base_header().unwrap();
        assert_eq!(header.encode(), bytes[..80]);
        assert_eq!(header.block_id(), dto.hash);
        assert_eq!(header.is_auxpow(), auxpow);
        assert_eq!(header.version, dto.version);
        assert_eq!(header.nonce, dto.nonce);
        assert_eq!(header.merkle_root, dto.merkleroot);
        // The borrowed DTO is still usable, including its raw bits string.
        assert_eq!(dto.try_to_base_header().unwrap(), header);
    }
}

#[test]
fn genesis_accepts_absent_or_zero_parent() {
    let mut dto = rpc(GENESIS);
    assert_eq!(
        dto.try_to_base_header().unwrap().prev_blockhash,
        BlockHash::ZERO
    );
    dto.previousblockhash = Some(BlockHash::ZERO);
    assert_eq!(
        dto.try_to_base_header().unwrap().encode(),
        GENESIS_BYTES[..80]
    );
}

#[test]
fn parent_errors_are_distinct() {
    let mut dto = rpc(GENESIS);
    let parent = rpc(ORDINARY).hash;
    dto.previousblockhash = Some(parent);
    assert_eq!(
        dto.try_to_base_header(),
        Err(BaseHeaderConversionError::NonzeroGenesisParent { parent })
    );
    for height in [1, u64::MAX] {
        dto.height = height;
        dto.previousblockhash = None;
        assert_eq!(
            dto.try_to_base_header(),
            Err(BaseHeaderConversionError::MissingParent)
        );
        dto.previousblockhash = Some(BlockHash::ZERO);
        assert_eq!(
            dto.try_to_base_header(),
            Err(BaseHeaderConversionError::ZeroParent)
        );
    }
}

#[test]
fn timestamp_overflow_is_checked() {
    let mut dto = rpc(ORDINARY);
    for time in [u64::from(u32::MAX) + 1, u64::MAX] {
        dto.time = time;
        assert_eq!(
            dto.try_to_base_header(),
            Err(BaseHeaderConversionError::TimeOutOfRange { time })
        );
    }
}

#[test]
fn compact_bits_aliases_keep_the_same_wire_value() {
    let mut dto = rpc(GENESIS);
    for text in ["1e0ffff0", "1E0fFfF0", "0x1e0ffff0", "0x1E0FFFF0"] {
        dto.bits = text.into();
        let header = dto.try_to_base_header().unwrap();
        assert_eq!(header.bits, 0x1e0ffff0);
        assert_eq!(header.encode(), GENESIS_BYTES[..80]);
    }
    // Length limits refer to hex digits, not the optional prefix. Every length
    // is accepted and leading zeroes do not change the compact integer.
    for (text, expected) in [
        ("0", 0),
        ("01", 1),
        ("0aB", 0xab),
        ("1234", 0x1234),
        ("12345", 0x12345),
        ("abcdef", 0xabcdef),
        ("1234567", 0x1234567),
        ("ffffffff", u32::MAX),
    ] {
        assert_eq!(parse_bits(text), Ok(expected));
        assert_eq!(parse_bits(&alloc::format!("0x{text}")), Ok(expected));
    }
}

#[test]
fn invalid_compact_bits_share_one_error() {
    let mut dto = rpc(ORDINARY);
    for text in [
        "",
        "0x",
        "000000000",
        "0x100000000",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1\n",
        "\t1",
        "0X1",
        "0x0x1",
        "0x+1",
        "0x 1",
        "1g",
        "0xg",
        "é",
        "１",
    ] {
        dto.bits = text.into();
        assert_eq!(
            dto.try_to_base_header(),
            Err(BaseHeaderConversionError::InvalidBits),
            "{text:?}"
        );
    }
    let error: &dyn core::error::Error = &BaseHeaderConversionError::InvalidBits;
    assert!(error.source().is_none());
    assert_eq!(
        error.to_string(),
        "compact bits need 1..=8 ASCII hex digits with an optional 0x prefix"
    );
}

#[test]
fn reported_hash_must_match_including_byte_order() {
    let mut dto = rpc(ORDINARY);
    let computed = dto.hash;
    let mut reversed = computed.to_wire_bytes();
    reversed.reverse();
    for reported in [BlockHash::ZERO, BlockHash::from_wire_bytes(reversed)] {
        dto.hash = reported;
        assert_eq!(
            dto.try_to_base_header(),
            Err(BaseHeaderConversionError::HashMismatch { reported, computed })
        );
    }
}

#[test]
fn signed_version_max_time_high_nonce_and_raw_compact_are_preserved() {
    // Synthetic expectations frozen with Python struct.pack('<i', version),
    // ascending parent/merkle bytes, struct.pack('<III', time, bits, nonce),
    // and hashlib.sha256 twice. This compact value has its sign bit set and
    // an overflowing target exponent; conversion must not validate its target.
    let dto = rpc(r#"{
        "hash":"7522c36182e2de5cd951b0a5f6beec6e4ea71c6c14aab975b04139b38506aa9e",
        "confirmations":0,"height":1,"version":-2147417597,
        "previousblockhash":"1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        "merkleroot":"3f3e3d3c3b3a393837363534333231302f2e2d2c2b2a29282726252423222120",
        "time":4294967295,"nonce":4275878552,"bits":"ff800001",
        "difficulty":0,"chainwork":""
    }"#);
    let header = dto.try_to_base_header().unwrap();
    let expected_hex = concat!(
        "03020180",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "ffffffff010080ff98badcfe"
    );
    let expected: Vec<_> = expected_hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(header.encode().as_slice(), expected);
    assert_eq!(header.version, -2147417597);
    assert_eq!(header.time, u32::MAX);
    assert_eq!(header.nonce, 0xfedcba98);
    assert_eq!(header.bits, 0xff800001);
    assert!(!header.is_auxpow());
}
